#!/usr/bin/env python3
"""
CyberShield DFIR v4.8 — Detection daemon, tamper-evident audit vault and DFIR triage console (Linux)
License: MIT | Purpose: Educational & lab use only (provided as-is, no warranties or liability)

Usage (the installer creates the `cybershield` wrapper):
  sudo cybershield --daemon      run the detection daemon (started by systemd)
  sudo cybershield --verify      verify the audit vault (needs the root-only HMAC key)
  cybershield --list [N]         list the N most recent queued alerts
  cybershield --triage [N]       open the triage console for the N-th most recent alert (run as a normal user)
  cybershield --demo             open the console with a sample alert (nothing is written to the vault)
  sudo cybershield --block IP    block a public IPv4/IPv6 address with UFW and record it in the vault
  cybershield --notify           desktop notifications for new alerts (started automatically at login);
                                 the console opens by itself for scores >= auto_open_min_cvss (default 7.5)
"""
import argparse
import errno
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
from collections import deque
from datetime import datetime, timezone

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None

__version__ = "4.8.2"

CONFIG_FILE = os.environ.get("CYBERSHIELD_CONFIG", "/etc/cybershield/config.json")
VAULT_DIR = "/var/lib/cybershield-vault"
VAULT_LOG = os.path.join(VAULT_DIR, "cybershield-audit.log")
GENESIS = "0" * 64
HERE = os.path.dirname(os.path.abspath(__file__))
RULE_PATHS = ["/etc/cybershield/sigma_rules.json", os.path.join(os.path.dirname(HERE), "rules", "sigma_rules.json")]
LAYER_PATHS = ["/etc/cybershield/attack_layer.json",
               os.path.join(os.path.dirname(HERE), "integrations", "attack", "cybershield_layer.json")]
SIGMA_PATHS = RULE_PATHS  # backwards-compatible name
DEFAULT_AUTO_OPEN = 7.5
MAX_READ = 1024 * 1024
MAX_PARTIAL = 64 * 1024


def utc_stamp(fmt="%Y-%m-%dT%H:%M:%SZ"):
    return datetime.now(timezone.utc).strftime(fmt)


def warn(msg):
    print(f"[cybershield] {msg}", file=sys.stderr, flush=True)


def sanitize_field(val, max_len=240):
    """Single-line, pipe-free text so a log line cannot forge vault entries (CRLF / log injection)."""
    clean = str(val).encode("utf-8", errors="replace").decode("utf-8")
    return re.sub(r"[\r\n\x00-\x1f\x7f|]", " ", clean).strip()[:max_len]


def _x(text):
    """Escape text for ReportLab paragraphs."""
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


# --------------------------------------------------------------------------- configuration

def load_config(path=None):
    cfg = {"lang": "EN", "min_cvss": 0.0, "net_log_dir": "", "vault_log": VAULT_LOG,
           "key_file": "", "tlp": "TLP:AMBER", "evidence_dir": "", "watch_paths": [],
           "auto_open_min_cvss": DEFAULT_AUTO_OPEN}
    try:
        with open(path or CONFIG_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            cfg.update(data)
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as e:
        warn(f"ignoring unreadable config: {e}")
    return cfg


def vault_paths(cfg):
    log = cfg.get("vault_log") or VAULT_LOG
    d = os.path.dirname(os.path.abspath(log))
    return {"log": log, "dir": d, "head": log + ".head",
            "siem": os.path.join(d, "cybershield-siem.jsonl"),
            "alerts": os.path.join(d, "cybershield-alerts.jsonl"),
            "key": cfg.get("key_file") or os.path.join(d, ".vault.key")}


def load_vault_key(cfg):
    """Returns (key_bytes_or_None, status) with status in {'ok', 'absent', 'denied'}."""
    try:
        with open(vault_paths(cfg)["key"], "rb") as f:
            key = f.read().strip()
        return (key, "ok") if key else (None, "absent")
    except FileNotFoundError:
        return None, "absent"
    except PermissionError:
        return None, "denied"


def chain_digest(line, key=None):
    data = (line + "\n").encode("utf-8")
    if key:
        return hmac.new(key, data, hashlib.sha256).hexdigest()
    return hashlib.sha256(data).hexdigest()


# --------------------------------------------------------------------------- tamper-evident vault

def _append_private(path, text, mode=0o640):
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, mode)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(text)


def _read_vault_lines(path):
    with open(path, "r", encoding="utf-8") as f:
        return [l.rstrip("\n") for l in f if l.strip()]


def _write_head(path, count, digest, ts):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"count": count, "last_digest": digest, "updated": ts}, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _read_head(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            h = json.load(f)
        return {"count": int(h["count"]), "last_digest": str(h["last_digest"])}
    except (OSError, ValueError, KeyError, TypeError):
        return None


def append_tamper_evident_log(cfg, cvss, severity, mitre, title, alert=None, queue=True):
    """Appends one chained entry. `alert` names the rule in the SIEM export and, if `queue`, goes to the triage queue."""
    p = vault_paths(cfg)
    os.makedirs(p["dir"], exist_ok=True)
    key, kstat = load_vault_key(cfg)
    if kstat == "denied":
        raise PermissionError("the vault key is readable by root only; run this as root")
    ts = utc_stamp()
    host = sanitize_field(os.uname().nodename, 64)
    try:
        cvss_f = float(cvss)
    except (TypeError, ValueError):
        cvss_f = 0.0
    sev_s, mit_s, tit_s = sanitize_field(severity, 24), sanitize_field(mitre, 48), sanitize_field(title, 180)

    fd = os.open(p["log"], os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o640)
    with os.fdopen(fd, "a+", encoding="utf-8") as f:
        if fcntl:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        try:
            f.seek(0)
            lines = [l.rstrip("\n") for l in f if l.strip()]
            prev = chain_digest(lines[-1], key) if lines else GENESIS
            entry = f"[{ts}] [HOST:{host}] [CVSS:{cvss_f:.1f}] [{sev_s}] [{mit_s}] {tit_s} | PREV_HASH:{prev}"
            f.write(entry + "\n")
            f.flush()
            os.fsync(f.fileno())
            digest = chain_digest(entry, key)
            _write_head(p["head"], len(lines) + 1, digest, ts)
        finally:
            if fcntl:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)

    record = {"timestamp": ts, "host": host, "rule_id": (alert or {}).get("id"), "cvss": cvss_f, "severity": sev_s,
              "mitre": mit_s, "title": tit_s, "prev_hash": prev, "entry_digest": digest}
    try:
        _append_private(p["siem"], json.dumps(record) + "\n")
    except OSError as e:
        warn(f"SIEM export failed: {e}")
    if alert is not None and queue:
        queued = {k: v for k, v in alert.items() if isinstance(v, (str, int, float, bool))}
        queued.update({"timestamp": ts, "host": host, "entry_digest": digest})
        try:
            _append_private(p["alerts"], json.dumps(queued) + "\n")
        except OSError as e:
            warn(f"alert queue write failed: {e}")
    mpath = mirror_path(cfg)
    if mpath and os.path.isdir(os.path.dirname(mpath)):
        try:
            _append_private(mpath, entry + "\n")
        except OSError as e:
            warn(f"remote mirror write failed ({mpath}): {e}; it will be caught up when writable")
    return entry


def check_vault(cfg):
    """Returns (code, message): 0 intact, 2 tampering detected, 3 cannot verify."""
    p = vault_paths(cfg)
    key, kstat = load_vault_key(cfg)
    if kstat == "denied":
        return 3, "[UNVERIFIED] The vault key is root-only. Run: sudo cybershield --verify"
    head = _read_head(p["head"])
    if not os.path.exists(p["log"]):
        if head and head["count"] > 0:
            return 2, f"[TAMPER] Audit log is missing but the head records {head['count']} entries."
        return 0, "[OK] Vault is empty and ready."
    try:
        lines = _read_vault_lines(p["log"])
    except PermissionError:
        return 3, "[UNVERIFIED] No read access to the audit log. Run: sudo cybershield --verify"

    expected = GENESIS
    for idx, line in enumerate(lines, 1):
        if " | PREV_HASH:" not in line:
            return 2, f"[TAMPER] Missing chain value at line {idx}."
        recorded = line.rsplit(" | PREV_HASH:", 1)[1].strip()
        if not hmac.compare_digest(recorded, expected):
            return 2, f"[TAMPER] Broken chain at line {idx}."
        expected = chain_digest(line, key)

    if lines or head:
        if head is None:
            return 2, "[TAMPER] Head file missing or unreadable: removal of the newest entries cannot be ruled out."
        if head["count"] != len(lines) or not hmac.compare_digest(head["last_digest"], expected):
            return 2, (f"[TAMPER] The log has {len(lines)} entries but the head records {head['count']}: "
                       "entries were removed or written outside CyberShield.")

    net_dir = str(cfg.get("net_log_dir", "") or "").strip()
    mirror_note = ""
    if net_dir:
        host = sanitize_field(os.uname().nodename, 64)
        mpath = os.path.join(net_dir, f"cybershield-{host}-audit.log")
        try:
            remote = _read_vault_lines(mpath)
            local = set(lines)
            missing = [i for i, l in enumerate(remote, 1) if l not in local]
            if missing:
                return 2, (f"[TAMPER] {len(missing)} entries in the remote mirror are missing from the local "
                           f"vault (first at mirror line {missing[0]}).")
            mirror_note = f" Remote mirror cross-checked ({len(remote)} entries)."
        except FileNotFoundError:
            mirror_note = (" Remote mirror folder is empty: nothing mirrored yet." if os.path.isdir(net_dir)
                           else " Remote mirror folder not found (volume not mounted?): cross-check skipped.")
        except OSError as e:
            mirror_note = f" Remote mirror not readable ({e.strerror}): cross-check skipped."
    mode = "HMAC-SHA256" if key else "plain SHA-256, no key: anyone with write access could rebuild the chain"
    return 0, f"[VERIFIED] All {len(lines)} audit entries intact ({mode}).{mirror_note}"


def verify_vault(vault_path=None, cfg=None):
    cfg = dict(cfg or load_config())
    if vault_path:
        cfg["vault_log"] = vault_path
    code, msg = check_vault(cfg)
    print(msg)
    return code


# --------------------------------------------------------------------------- IoCs & containment

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_RE = re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")


# Target account: the account being logged into / switched to.
TARGET_RE = re.compile(r"(?:(?<![A-Za-z])user=|\bUSER=|for invalid user |for user |\bfor |\(to |Account Name:\s*)([A-Za-z0-9._-]+)")
# Acting account: who ran sudo/su or requested the authentication.
ACTOR_RE = re.compile(r"(?:\bruser=|\blogname=)([A-Za-z0-9._-]+)|(?:\bsudo(?:\[\d+\])?:\s+|\(to [A-Za-z0-9._-]+\) )([A-Za-z0-9._-]+)")


def extract_iocs(text):
    ips = []
    for match in IPV4_RE.findall(text) + IPV6_RE.findall(text):
        try:
            ip_obj = ipaddress.ip_address(match)
        except ValueError:
            continue
        if not ip_obj.is_loopback and not ip_obj.is_unspecified and str(ip_obj) not in ips:
            ips.append(str(ip_obj))
    targets = [m for m in TARGET_RE.findall(text) if m not in ("invalid", "user")]
    actors = [a or b for a, b in ACTOR_RE.findall(text)]
    cmds = list(dict.fromkeys(re.findall(r"COMMAND=([^\n;]+)", text)))
    return {"ips": ips, "users": list(dict.fromkeys(targets)), "actors": list(dict.fromkeys(actors)),
            "commands": [c.strip()[:120] for c in cmds]}


def blockable_ip(value):
    """Returns an ip_address only if it is a valid, globally routable unicast address."""
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if not ip.is_global or ip.is_multicast:
        return None
    return ip


def block_ip_safely(ip_str, cfg, runner=subprocess.run):
    ip = blockable_ip(ip_str)
    if ip is None:
        return False, f"Safety guardrail: refused to block a non-public or invalid address ({sanitize_field(ip_str, 64)})."
    if os.geteuid() != 0:
        return False, f"Containment needs root. Run: sudo cybershield --block {ip}"
    if not shutil.which("ufw"):
        return False, "UFW is not installed; no rule was added."
    try:
        # 'prepend' puts the deny before existing allow rules (e.g. 'allow 22'), so it actually takes effect.
        runner(["ufw", "prepend", "deny", "from", str(ip), "to", "any"], check=True,
               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=15)
    except Exception as e:  # noqa: BLE001 - report any failure to the analyst
        return False, f"Containment failed: {e}"
    append_tamper_evident_log(cfg, 7.0, "CONTAINED", "M1037 Filter Network Traffic", f"UFW containment applied: blocked {ip}")
    return True, f"{ip} blocked in UFW (prepended deny rule) and recorded in the audit vault."


# --------------------------------------------------------------------------- detection rules

def load_sigma_rules(platform="linux", paths=None):
    for sp in paths or RULE_PATHS:
        if not os.path.exists(sp):
            continue
        try:
            with open(sp, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError) as e:
            warn(f"cannot load rules from {sp}: {e}")
            continue
        rules = [r for r in data if isinstance(r, dict) and r.get("platform") == platform]
        for r in list(rules):
            if r.get("pattern"):
                try:
                    _compiled(r["pattern"])
                except re.error as e:
                    warn(f"rule {r.get('id')}: invalid pattern ({e}); rule disabled")
                    rules.remove(r)
        return rules
    warn("no detection rules found; nothing will be detected")
    return []


load_detection_rules = load_sigma_rules


_PATTERN_CACHE = {}


def _compiled(pattern):
    rx = _PATTERN_CACHE.get(pattern)
    if rx is None:
        rx = _PATTERN_CACHE[pattern] = re.compile(pattern)
    return rx


def rule_matches(rule, line, source=None):
    logsource = rule.get("logsource")
    if source and logsource and os.path.abspath(logsource) != os.path.abspath(source):
        return False
    kw_all, kw_any = rule.get("keywords_all") or [], rule.get("keywords_any") or []
    pattern, groups = rule.get("pattern"), rule.get("keyword_groups") or []
    if not kw_all and not kw_any and not pattern and not groups:
        return False
    if groups or rule.get("keywords_exclude"):
        # Compiled Sigma: AND of keyword lists (OR inside each list), case-insensitive like Sigma itself.
        low = line.lower()
        if not all(any(k.lower() in low for k in group) for group in groups):
            return False
        if any(k.lower() in low for k in rule.get("keywords_exclude") or []):
            return False
    if pattern and not _compiled(pattern).search(line):
        return False
    if kw_all and not all(k in line for k in kw_all):
        return False
    if kw_any and not any(k in line for k in kw_any):
        return False
    return not any(k in line for k in rule.get("keywords_none") or [])


def evaluate_sigma_line(line, rules, source=None):
    """When several rules match one line, the most severe wins (a specific rule beats a generic one).

    Escalation rules (`correlation_of`) are left out here: see evaluate_sigma_alerts."""
    best = None
    for r in rules:
        if r.get("correlation_of"):
            continue
        if rule_matches(r, line, source) and (best is None or _score(r) > _score(best)):
            best = r
    if best is None:
        return None
    al = dict(best)
    al["details"] = sanitize_field(line, 240)
    return al


def evaluate_sigma_alerts(line, rules, source=None):
    """Every candidate alert for one line: the most severe ordinary rule, plus each matching escalation rule
    (a correlation with its own id, e.g. three password failures for one account), which the correlator counts."""
    out = []
    al = evaluate_sigma_line(line, rules, source)
    if al:
        out.append(al)
    for r in rules:
        if r.get("correlation_of") and rule_matches(r, line, source):
            esc = dict(r)
            esc["details"] = sanitize_field(line, 240)
            out.append(esc)
    return out


class AlertCorrelator:
    """Applies per-rule `threshold` ({count, window_sec, group_by}) and `suppress_sec`."""

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.windows = {}
        self.last_fire = {}

    @staticmethod
    def _group(alert, group_by):
        iocs = extract_iocs(alert.get("details", ""))
        if group_by == "ip":
            return iocs["ips"][0] if iocs["ips"] else "-"
        if group_by == "user":
            return iocs["users"][0] if iocs["users"] else "-"
        if group_by == "actor":
            return iocs["actors"][0] if iocs["actors"] else "-"
        return "*"

    def submit(self, alert):
        thr = alert.get("threshold") or {}
        count = max(1, int(thr.get("count", 1) or 1))
        window = float(thr.get("window_sec", 60) or 60)
        group = self._group(alert, thr.get("group_by") or alert.get("group_by"))
        key = (alert.get("id"), group)
        now = self.clock()
        if len(self.windows) > 5000:
            self.windows = {k: q for k, q in self.windows.items() if q and now - q[-1] <= window}
        if count > 1:
            q = self.windows.setdefault(key, deque())
            q.append(now)
            while q and now - q[0] > window:
                q.popleft()
            if len(q) < count:
                return None
            q.clear()
            alert = dict(alert)
            alert["occurrences"] = count
            alert["details"] = sanitize_field(f"{count} events within {int(window)}s (group: {group}). Last: {alert.get('details', '')}", 240)
        suppress = float(alert.get("suppress_sec", 0) or 0)
        if suppress > 0:
            last = self.last_fire.get(key)
            if last is not None and now - last < suppress:
                return None
            self.last_fire[key] = now
        return alert


class LogFollower:
    """Tails several log files, surviving rotation, truncation, late creation and partial lines."""

    def __init__(self, paths, from_end=True):
        self.state = {}
        for p in paths:
            self.add(p, from_end)

    @staticmethod
    def _stat(path):
        try:
            return os.stat(path)
        except OSError:
            return None

    def add(self, path, from_end=False):
        if path in self.state:
            return
        st = self._stat(path)
        self.state[path] = {"ino": st.st_ino if st else None, "pos": st.st_size if (st and from_end) else 0, "buf": b""}

    def poll(self):
        out = []
        for path, s in self.state.items():
            st = self._stat(path)
            if st is None:
                s.update(ino=None, pos=0, buf=b"")
                continue
            if s["ino"] != st.st_ino or st.st_size < s["pos"]:
                s.update(ino=st.st_ino, pos=0, buf=b"")
            if st.st_size == s["pos"]:
                continue
            try:
                with open(path, "rb") as f:
                    f.seek(s["pos"])
                    chunk = f.read(MAX_READ)
                    s["pos"] = f.tell()
            except OSError as e:
                warn(f"cannot read {path}: {e}")
                continue
            parts = (s["buf"] + chunk).split(b"\n")
            s["buf"] = parts.pop()
            if len(s["buf"]) > MAX_PARTIAL:
                parts.append(s["buf"])
                s["buf"] = b""
            for raw in parts:
                line = raw.decode("utf-8", errors="replace").rstrip("\r")
                if line.strip():
                    out.append((path, line))
        return out


def watch_paths(rules, cfg):
    paths = [r["logsource"] for r in rules if r.get("logsource")] + list(cfg.get("watch_paths") or [])
    return list(dict.fromkeys(paths))


def process_alert(cfg, alert):
    try:
        queue = float(alert.get("cvss", 0)) >= float(cfg.get("min_cvss", 0.0))
    except (TypeError, ValueError):
        queue = True
    return append_tamper_evident_log(cfg, alert.get("cvss", 0), alert.get("severity", "INFO"),
                                     alert.get("mitre", ""), alert.get("title", "Security event"),
                                     alert=alert, queue=queue)


def mirror_path(cfg):
    net_dir = str(cfg.get("net_log_dir", "") or "").strip()
    if not net_dir:
        return None
    return os.path.join(net_dir, f"cybershield-{sanitize_field(os.uname().nodename, 64)}-audit.log")


def sync_mirror(cfg):
    """Appends to the mirror every vault entry it does not have yet (e.g. written while the volume was
    unmounted). Returns the number of entries copied; 0 when no mirror is configured or its folder is absent."""
    path = mirror_path(cfg)
    if not path or not os.path.isdir(os.path.dirname(path)):
        return 0
    try:
        local = _read_vault_lines(vault_paths(cfg)["log"])
    except FileNotFoundError:
        return 0
    try:
        present = set(_read_vault_lines(path))
    except FileNotFoundError:
        present = set()
    missing = [l for l in local if l not in present]
    if missing:
        _append_private(path, "\n".join(missing) + "\n")
    return len(missing)


def maintain_mirror(cfg, present_at_start):
    """Run by the daemon every reload cycle. A volume mounted after the service started can stay read-only
    inside the systemd sandbox; then the daemon exits once (status 75) so systemd restarts it with write access.
    It never exits when the folder was already there at start, so a genuinely read-only volume cannot loop."""
    try:
        copied = sync_mirror(cfg)
    except OSError as e:
        if e.errno == errno.EROFS and not present_at_start:
            warn("mirror folder appeared after start but is read-only inside the service sandbox; restarting to get write access")
            raise SystemExit(75)
        warn(f"mirror sync failed: {e}")
        return 0
    if copied:
        print(f"[cybershield] mirror caught up: {copied} entries copied to {mirror_path(cfg)}", flush=True)
    return copied


def run_daemon(cfg=None, poll_sec=3.0, reload_sec=30.0):
    cfg = cfg or load_config()
    mp = mirror_path(cfg)
    mirror_present_at_start = bool(mp) and os.path.isdir(os.path.dirname(mp))
    maintain_mirror(cfg, mirror_present_at_start)
    rules = load_sigma_rules("linux")
    follower = LogFollower(watch_paths(rules, cfg), from_end=True)
    correlator = AlertCorrelator()
    last_reload = time.monotonic()
    print(f"[cybershield] daemon {__version__} watching: {', '.join(follower.state) or 'nothing'}", flush=True)
    while True:
        try:
            if time.monotonic() - last_reload >= reload_sec:
                cfg, rules = load_config(), load_sigma_rules("linux")
                for p in watch_paths(rules, cfg):
                    follower.add(p, from_end=True)
                maintain_mirror(cfg, mirror_present_at_start)
                last_reload = time.monotonic()
            for source, line in follower.poll():
                for al in evaluate_sigma_alerts(line, rules, source):
                    al = correlator.submit(al)
                    if al:
                        al["source"] = source
                        process_alert(cfg, al)
        except Exception as e:  # noqa: BLE001 - keep the daemon alive, systemd restarts on fatal errors
            warn(f"loop error: {e}")
        time.sleep(poll_sec)


def read_alerts(cfg, limit=10):
    path = vault_paths(cfg)["alerts"]
    try:
        with open(path, "r", encoding="utf-8") as f:
            tail = deque((l for l in f if l.strip()), maxlen=max(1, limit))
    except FileNotFoundError:
        return []
    out = []
    for l in reversed(tail):
        try:
            out.append(json.loads(l))
        except ValueError:
            continue
    return out


# --------------------------------------------------------------------------- desktop notifications

NOTIFY_TEXT = {
    "EN": {"many": "CyberShield: {n} new alerts", "highest": "Highest: [{sev}] {title}", "list": "Run: cybershield --list",
           "open": "Open triage", "score": "score"},
    "PT": {"many": "CyberShield: {n} novos alertas", "highest": "Mais grave: [{sev}] {title}", "list": "Execute: cybershield --list",
           "open": "Abrir triagem", "score": "score"},
}


def _score(alert):
    try:
        return float(alert.get("cvss", 0))
    except (TypeError, ValueError):
        return 0.0


def auto_open_threshold(cfg):
    """Score at or above which the notifier opens the console by itself; None when disabled."""
    value = cfg.get("auto_open_min_cvss", DEFAULT_AUTO_OPEN)
    if value is None or str(value).strip().lower() in ("", "off", "false", "none", "no"):
        return None
    try:
        value = float(value)
    except (TypeError, ValueError):
        return DEFAULT_AUTO_OPEN
    return value if 0.0 <= value <= 10.0 else None


def pick_auto_open(alerts, threshold):
    """The most severe alert at or above the threshold (the console opens for at most one at a time)."""
    if threshold is None:
        return None
    candidates = [a for a in alerts if _score(a) >= threshold]
    return max(candidates, key=_score) if candidates else None


# CVSS v3.1 qualitative bands (FIRST) with the colours most scanners and SIEMs use: critical red, high orange,
# medium yellow, low green. Dark shades keep the badge text readable (contrast >= 4.5:1). Keep in sync with
# $script:CsSeverityBands in windows/cybershield_win.ps1 (a test compares them).
SEVERITY_BANDS = (  # (lowest score, label, badge background, badge text)
    (9.0, "CRITICAL", "#b91c1c", "#ffffff"),
    (7.0, "HIGH", "#c2410c", "#ffffff"),
    (4.0, "MEDIUM", "#facc15", "#111827"),
    (0.1, "LOW", "#15803d", "#ffffff"),
    (0.0, "NONE", "#475569", "#ffffff"),
)


def severity_band(score):
    """(label, background, text colour) for a 0-10 score, following the CVSS v3.1 bands."""
    try:
        value = float(score)
    except (TypeError, ValueError):
        value = 0.0
    for low, label, bg, fg in SEVERITY_BANDS:
        if value >= low:
            return label, bg, fg
    return SEVERITY_BANDS[-1][1:]


def _urgency(alert):
    label = severity_band(alert.get("cvss"))[0]
    return "critical" if label in ("CRITICAL", "HIGH") else "normal" if label == "MEDIUM" else "low"


def _markup_safe(text):
    # Most notification servers interpret a small HTML subset in the body.
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def known_false_positives(alert):
    """The rule's Sigma `falsepositives`, joined for display ("" when the rule lists none)."""
    fps = alert.get("falsepositives") or []
    if isinstance(fps, str):
        fps = [fps]
    return "; ".join(sanitize_field(str(f), 120) for f in fps if str(f).strip())


def build_notifications(alerts, lang="EN", burst=3):
    """Returns [(summary, body, urgency, entry_digest_or_None)]. More than `burst` alerts become one summary."""
    t = NOTIFY_TEXT.get(lang, NOTIFY_TEXT["EN"])
    if not alerts:
        return []
    if len(alerts) > burst:
        worst = max(alerts, key=_score)
        body = t["highest"].format(sev=worst.get("severity", "?"), title=worst.get("title", "")) + "\n" + t["list"]
        return [(t["many"].format(n=len(alerts)), _markup_safe(body), _urgency(worst), None)]
    out = []
    for a in alerts:
        iocs = extract_iocs(a.get("details", ""))
        who = f"{', '.join(iocs['actors']) or '?'} → {', '.join(iocs['users']) or '?'}"
        src = ", ".join(iocs["ips"]) or a.get("host", "local")
        body = f"{a.get('id', '?')} | {t['score']} {a.get('cvss', '?')} [{a.get('severity', '?')}]\n{who} | {src}"
        out.append((f"CyberShield: {a.get('title', 'Security event')}", _markup_safe(body), _urgency(a), a.get("entry_digest")))
    return out


def find_alert(cfg, digest):
    """Finds a queued alert by its vault entry digest (alert numbers shift as new alerts arrive)."""
    with open(vault_paths(cfg)["alerts"], "r", encoding="utf-8") as f:
        for line in f:
            if digest not in line:
                continue
            try:
                al = json.loads(line)
            except ValueError:
                continue
            if al.get("entry_digest") == digest:
                return al
    return None


def open_console(digest=None):
    args = ["--triage-digest", digest] if digest else ["--triage"]
    return subprocess.Popen([sys.executable, os.path.abspath(__file__)] + args, start_new_session=True,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _send_notification(notify_send, summary, body, urgency, digest, label, with_actions):
    cmd = [notify_send, "--app-name=CyberShield DFIR", f"--urgency={urgency}", "--icon=security-high"]
    if not with_actions:
        subprocess.Popen(cmd + [summary, body], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return

    def wait_for_click():
        try:
            r = subprocess.run(cmd + [f"--action=open={label}", "--wait", summary, body], capture_output=True, text=True)
        except Exception:  # noqa: BLE001 - a lost notification must not stop the notifier
            return
        if r.stdout.strip() == "open":
            open_console(digest)

    threading.Thread(target=wait_for_click, daemon=True).start()


def run_notifier(cfg=None, poll_sec=2.0, reload_sec=30.0, opener=None):
    cfg = cfg or load_config()
    if os.geteuid() == 0:
        print("Notifications run in the desktop session of a normal user, not as root.", file=sys.stderr)
        return 1
    notify_send = shutil.which("notify-send")
    if not notify_send:
        print("notify-send not found. Install it with: sudo apt install libnotify-bin", file=sys.stderr)
        return 1
    path = vault_paths(cfg)["alerts"]
    try:
        with open(path, "rb"):
            pass
    except PermissionError:
        # Started from autostart for every user: users outside the 'cybershield' group just exit quietly.
        print("No access to the alert queue (not in the 'cybershield' group); notifications disabled.", file=sys.stderr)
        return 0
    except FileNotFoundError:
        pass
    with_actions = "--action" in run_safe([notify_send, "--help"])
    lang = cfg.get("lang", "EN") if cfg.get("lang") in NOTIFY_TEXT else "EN"
    label = NOTIFY_TEXT[lang]["open"]
    opener = opener or open_console
    follower = LogFollower([path], from_end=True)
    auto_open, auto_console, last_reload = auto_open_threshold(cfg), None, time.monotonic()
    while True:
        if time.monotonic() - last_reload >= reload_sec:
            auto_open, last_reload = auto_open_threshold(load_config()), time.monotonic()
        new = []
        for _, line in follower.poll():
            try:
                new.append(json.loads(line))
            except ValueError:
                continue
        severe = pick_auto_open(new, auto_open)
        # Only one automatically opened console at a time: no window storms during an attack.
        if severe and (auto_console is None or auto_console.poll() is not None):
            auto_console = opener(severe.get("entry_digest"))
        for summary, body, urgency, digest in build_notifications(new, lang):
            _send_notification(notify_send, summary, body, urgency, digest, label, with_actions)
        time.sleep(poll_sec)


# --------------------------------------------------------------------------- evidence & reports

def run_safe(cmd_list):
    try:
        return subprocess.check_output(cmd_list, stderr=subprocess.DEVNULL, text=True, timeout=10)
    except Exception as e:  # noqa: BLE001
        return f"[Unavailable: {e}]"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def evidence_base(cfg=None):
    cfg = cfg or {}
    base = os.environ.get("CYBERSHIELD_EVIDENCE_DIR") or cfg.get("evidence_dir")
    if base:
        return os.path.expanduser(base)
    desktop = os.path.expanduser("~/Desktop")
    return os.path.join(desktop if os.path.isdir(desktop) else os.path.expanduser("~"), "evidence")


def vault_status_text(cfg):
    code, msg = check_vault(cfg)
    return {0: "Verified at export time", 2: "TAMPERING DETECTED", 3: "Not verified (requires root)"}.get(code, "Unknown") + f" — {msg}"


def report_integrity_steps(report_path):
    """How to check a report. Its own SHA-256 cannot be printed inside it (that would change the file)."""
    name = os.path.basename(report_path)
    return ("SHA-256 in the .sha256 file next to this report and sealed in the audit vault (a report cannot hold its own hash).\n"
            f"R='{name}'\n"
            'sha256sum -c "$R.sha256" && sudo cybershield --verify-report "$R" && sudo cybershield --verify\n'
            "Any MISMATCH: the report changed after export; use the sealed original.")


REPORT_LINE_BUDGETS = (14, 8, 5, 3, 1)  # lines kept per long evidence block, tried in order until the PDF fits on one page
REPORT_KEEP_WHOLE = 6                 # blocks up to this many lines are never cut


def export_pdf_report(pdf_path, title, exec_summary, meta_dict, ioc_rows, sections_list, custody_box="", tlp="TLP:AMBER", vault_status=""):
    os.makedirs(os.path.dirname(pdf_path), mode=0o700, exist_ok=True)
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    except ImportError:
        txt_p = pdf_path[:-4] + ".txt" if pdf_path.endswith(".pdf") else pdf_path + ".txt"
        with open(txt_p, "w", encoding="utf-8") as f:
            f.write(f"{title}\n{tlp}\n\n{exec_summary}\n\n")
            f.write("\n".join(f"{k}: {v}" for k, v in meta_dict.items()) + "\n\n")
            f.write("\n".join(f"{a}: {b} [{c}]" for a, b, c in ioc_rows) + "\n\n")
            for sec_title, blocks in sections_list:
                f.write(sec_title + "\n" + "\n".join(f"{l}\n{c}" for l, c in blocks) + "\n\n")
            f.write(custody_box + "\n")
            f.write("\nReport integrity\n" + report_integrity_steps(txt_p) + "\n")
            if vault_status:
                f.write(f"Audit vault: {vault_status}\n")
            f.write("\n(Install python3-reportlab for the PDF version.)\n")
        return txt_p

    def draw_footer(canvas, doc):
        canvas.saveState()
        canvas.setStrokeColor(colors.HexColor("#cbd5e1"))
        canvas.line(36, 42, A4[0] - 36, 42)
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(36, 30, f"{tlp}  |  EDUCATIONAL & LAB EDITION (MIT LICENSE - NO WARRANTIES)")
        canvas.drawRightString(A4[0] - 36, 30, f"Page {doc.page}")
        canvas.restoreState()

    styles = getSampleStyleSheet()
    st_b_title = ParagraphStyle("BT", parent=styles["Heading1"], fontSize=11.5, textColor=colors.white, leading=14)
    st_b_sub = ParagraphStyle("BS", parent=styles["Normal"], fontSize=7.5, textColor=colors.HexColor("#94a3b8"))
    st_tlp = ParagraphStyle("TLP", parent=styles["Normal"], fontSize=7.5, textColor=colors.HexColor("#fbbf24"), alignment=2, fontName="Helvetica-Bold")
    st_utc = ParagraphStyle("UTC", parent=styles["Normal"], fontSize=7, textColor=colors.HexColor("#cbd5e1"), alignment=2)
    st_sec = ParagraphStyle("SC", parent=styles["Heading2"], fontSize=8.8, textColor=colors.HexColor("#0f172a"), spaceBefore=5, spaceAfter=2)
    st_sum = ParagraphStyle("SM", parent=styles["Normal"], fontSize=7.3, textColor=colors.HexColor("#1e293b"), leading=9, spaceAfter=3)
    st_lbl = ParagraphStyle("LB", parent=styles["Normal"], fontSize=8.2, textColor=colors.HexColor("#0f172a"), fontName="Helvetica-Bold", spaceBefore=4, spaceAfter=2)
    st_code = ParagraphStyle("CD", parent=styles["Code"], fontSize=6.8, leading=8.2, textColor=colors.HexColor("#0f172a"))
    st_th = ParagraphStyle("TH", fontSize=7.8, textColor=colors.white)
    st_td = ParagraphStyle("TD", fontSize=7.8, textColor=colors.HexColor("#1e293b"))
    st_td_mono = ParagraphStyle("TDM", fontSize=7.8, fontName="Courier")
    grid = [("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")), ("PADDING", (0, 0), (-1, -1), 2.8), ("VALIGN", (0, 0), (-1, -1), "TOP")]

    banner = Table([
        [Paragraph(_x(title), st_b_title), Paragraph(_x(tlp), st_tlp)],
        [Paragraph("SECURITY OPERATIONS & DIGITAL FORENSICS  |  ISO/IEC 27037  |  RFC 3227  |  NIST SP 800-61", st_b_sub),
         Paragraph(f"GENERATED UTC: {utc_stamp('%Y-%m-%d %H:%M:%SZ')}", st_utc)],
    ], colWidths=[370, 153])
    banner.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#0f172a")), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                                ("TOPPADDING", (0, 0), (-1, 0), 9), ("BOTTOMPADDING", (0, 1), (-1, 1), 9),
                                ("LEFTPADDING", (0, 0), (0, -1), 10), ("RIGHTPADDING", (1, 0), (1, -1), 10)]))
    head = [banner, Paragraph("1. Executive Summary & Case Metadata", st_sec), Paragraph(_x(exec_summary), st_sum)]

    t_rows = [[Paragraph("<b>Parameter</b>", st_th), Paragraph("<b>Record</b>", st_th)]]
    t_rows += [[Paragraph(f"<b>{_x(k)}</b>", st_td), Paragraph(_x(v), st_td)] for k, v in meta_dict.items()]
    tbl = Table(t_rows, colWidths=[150, 373])
    tbl.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")), ("BACKGROUND", (0, 1), (0, -1), colors.HexColor("#f8fafc"))] + grid))
    head.append(tbl)

    head.append(Paragraph("2. Indicators of Compromise (IoCs)", st_sec))
    i_rows = [[Paragraph("<b>Indicator Type</b>", st_th), Paragraph("<b>Observable</b>", st_th), Paragraph("<b>Status</b>", st_th)]]
    i_rows += [[Paragraph(_x(a), st_td), Paragraph(_x(b), st_td_mono), Paragraph(_x(c), st_td)] for a, b, c in ioc_rows]
    itbl = Table(i_rows, colWidths=[125, 258, 140])
    itbl.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b"))] + grid))
    head.append(itbl)

    def code_box(text, max_lines=None):
        lines = text.splitlines()
        if max_lines and len(lines) > max(max_lines, REPORT_KEEP_WHOLE):   # short blocks (commands, the log line) stay whole
            lines = lines[:max_lines] + [f"... ({len(text.splitlines()) - max_lines} more lines in the hashed evidence files)"]
        box = Table([[Paragraph("<br/>".join(_x(l) for l in lines), st_code)]], colWidths=[523])
        box.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f1f5f9")), ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")), ("PADDING", (0, 0), (-1, -1), 4)]))
        return box

    def build_story(budget):
        story = list(head)
        for sec_title, blocks in sections_list:
            story.append(Paragraph(_x(sec_title), st_sec))
            for b_lbl, b_code in blocks:
                if b_lbl:
                    story.append(Paragraph(_x(b_lbl), st_lbl))
                if b_code:
                    story.extend([code_box(b_code, budget), Spacer(1, 3)])
        next_sec = 4
        if custody_box:
            story.append(Paragraph(f"{next_sec}. Evidence Handling & Chain of Custody", st_sec))
            story.append(code_box(custody_box))
            next_sec += 1
        story.append(Paragraph(f"{next_sec}. Report Integrity", st_sec))
        story.append(code_box(report_integrity_steps(pdf_path)))
        next_sec += 1
        story.append(Paragraph(f"{next_sec}. Sign-Off", st_sec))
        sig = Table([
            [Paragraph("<b>Lead Analyst</b>", st_th), Paragraph("<b>Peer Review</b>", st_th)],
            [Paragraph(f"Examiner: {_x(getpass.getuser())} (Incident Responder / DFIR Lab)<br/>Signature: ____________________________", st_td),
             Paragraph(f"Audit vault: {_x(vault_status or 'not checked')}<br/>Reviewer / Date (UTC): ___________________", st_td)],
        ], colWidths=[261, 262])
        sig.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")), ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#f8fafc")),
                                 ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")), ("PADDING", (0, 0), (-1, -1), 3)]))
        story.append(sig)
        return story

    # One page: the type stays at its size; long evidence blocks are cut instead (the full text is in the hashed
    # evidence files, and each cut block says how many lines it left out).
    import io
    for budget in REPORT_LINE_BUDGETS:
        buf = io.BytesIO()
        doc = SimpleDocTemplate(buf, pagesize=A4, rightMargin=28, leftMargin=28, topMargin=20, bottomMargin=38)
        doc.build(build_story(budget), onFirstPage=draw_footer, onLaterPages=draw_footer)
        if doc.page == 1:
            break
    with open(pdf_path, "wb") as f:
        f.write(buf.getvalue())
    return pdf_path


def _write_private(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)


def hash_acquisition(master, names):
    """Hashes freshly acquired files at once and appends them to ACQUISITION.sha256 (sha256sum format).

    Memory and live state change every instant, so a second capture never has the same hash: the digest taken right
    after acquisition is what later proves the file was not altered."""
    lines = [f"{sha256_file(os.path.join(master, n))}  {n}" for n in names]
    fd = os.open(os.path.join(master, "ACQUISITION.sha256"), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return lines


def capture_volatile(master):
    """RFC 3227: network sockets and processes first, then sessions. Returns {filename: content}."""
    captured = {
        "volatile_network_sockets.txt": run_safe(["ss", "-tunap"]),
        "volatile_processes.txt": run_safe(["ps", "auxww"]),
        "volatile_sessions.txt": run_safe(["who", "-a"]),
    }
    for fn, content in captured.items():
        _write_private(os.path.join(master, fn), content)
    return captured


def execute_forensic_action(action, alert_data, cfg=None, base_dir=None):
    """action: 'incident' | 'volatile' (alias 'ram') | 'custody'. Returns the report path.

    Every report gets a SHA-256 sidecar (<report>.sha256, sha256sum format); as root it is also sealed in the vault."""
    cfg = cfg or load_config()
    old_umask = os.umask(0o077)
    try:
        path = _execute_forensic_action(action, alert_data, cfg, base_dir or evidence_base(cfg))
        write_report_digest(path)
        if os.geteuid() == 0:
            seal_report(path, cfg)
        return path
    finally:
        os.umask(old_umask)


REPORT_SEAL_RE = re.compile(r"Report sealed: (\S+) SHA256:([0-9a-f]{64})")


def write_report_digest(path):
    """Writes <path>.sha256 ("<digest>  <name>", checkable with sha256sum -c) and returns the digest.

    The sidecar alone only detects accidental changes: whoever edits the report can rewrite it too. Sealing the
    digest in the HMAC-chained vault (seal_report) is what makes a later edit detectable."""
    digest = sha256_file(path)
    _write_private(path + ".sha256", f"{digest}  {os.path.basename(path)}\n")
    return digest


def seal_report(path, cfg):
    """Root: records the report's SHA-256 in the audit vault. Refuses if the file no longer matches its sidecar."""
    if os.geteuid() != 0:
        return False, f"Sealing needs root. Run: sudo cybershield --seal-report '{path}'"
    if not os.path.isfile(path):
        return False, f"Report not found: {path}"
    digest, name = sha256_file(path), os.path.basename(path)
    side = path + ".sha256"
    if os.path.isfile(side):
        with open(side, "r", encoding="utf-8") as f:
            recorded = f.read().split()[:1]
        if recorded and recorded[0] != digest:
            return False, f"[MISMATCH] {name} changed after it was exported (sidecar {recorded[0][:16]}…, file {digest[:16]}…); not sealed."
    else:
        write_report_digest(path)
    append_tamper_evident_log(cfg, 0.0, "SEALED", "-", f"Report sealed: {sanitize_field(name, 90).replace(' ', '_')} SHA256:{digest}",
                              queue=False)
    return True, f"{name} sealed in the audit vault (SHA-256 {digest})."


def verify_report(path, cfg):
    """Compares a report with its sidecar and with the digests sealed in the vault. Returns (exit_code, message)."""
    if not os.path.isfile(path):
        return 2, f"Report not found: {path}"
    digest, name = sha256_file(path), os.path.basename(path)
    lines = [f"File SHA-256: {digest}"]
    side, code = path + ".sha256", 0
    if os.path.isfile(side):
        with open(side, "r", encoding="utf-8") as f:
            recorded = (f.read().split() or [""])[0]
        ok = recorded == digest
        lines.append(f"Sidecar {os.path.basename(side)}: {'OK' if ok else 'MISMATCH'}")
        code = code if ok else 1
    else:
        lines.append("Sidecar: absent")
    try:
        with open(vault_paths(cfg)["log"], "r", encoding="utf-8") as f:
            seals = [m.groups() for m in REPORT_SEAL_RE.finditer(f.read())]
    except OSError as e:
        lines.append(f"Vault: not readable ({e.strerror}); run with sudo to compare with the sealed digest.")
        return code, "\n".join(lines)
    mine = [d for n, d in seals if n == name.replace(" ", "_")]
    if not mine:
        lines.append("Vault: this report was never sealed (sudo cybershield --seal-report <file>).")
    elif digest in mine:
        lines.append("Vault: OK, matches the sealed digest. Run 'sudo cybershield --verify' to confirm the vault chain itself.")
    else:
        lines.append(f"Vault: MISMATCH, the report was modified after sealing (sealed {mine[-1][:16]}…).")
        code = 1
    return code, "\n".join(lines)


def _execute_forensic_action(action, alert_data, cfg, base_ev):
    ts_id = utc_stamp("%Y%m%d-%H%M%S-%fZ")
    rule = re.sub(r"[^A-Za-z0-9-]", "", str(alert_data.get("id", "manual")))[:24] or "manual"
    case_id = f"CASE-{rule}-{ts_id}"
    out_dir, ev_dir = os.path.join(base_ev, "Relatorios-SOC"), os.path.join(base_ev, case_id)
    master, working = os.path.join(ev_dir, "01_IMMUTABLE_MASTER"), os.path.join(ev_dir, "02_WORKING_COPY")
    for d in (out_dir, master, working):
        os.makedirs(d, mode=0o700, exist_ok=True)

    iocs = extract_iocs(alert_data.get("details", ""))
    now_loc, now_utc = datetime.now().strftime("%Y-%m-%d %H:%M:%S"), utc_stamp("%Y-%m-%d %H:%M:%S UTC")
    analyst, host = getpass.getuser(), os.uname().nodename
    sev, cvss_v = str(alert_data.get("severity", "MEDIUM")).upper(), alert_data.get("cvss", "n/a")
    tlp = cfg.get("tlp", "TLP:AMBER")
    status = vault_status_text(cfg)
    block_ip = next((ip for ip in iocs["ips"] if blockable_ip(ip)), None)
    ioc_table = [
        ("Source IP Address", ", ".join(iocs["ips"]) or "None (local event)", "Public: can be contained" if block_ip else "Not blockable (internal/none)"),
        ("Acting user (origin)", ", ".join(iocs["actors"]) or "Not present in the log line", "Who ran / requested it"),
        ("Target account", ", ".join(iocs["users"]) or "Not present in the log line", "Review account activity"),
        ("Command / Vector", ", ".join(iocs["commands"]) or str(alert_data.get("mitre", "n/a")), "Recorded in the report"),
    ]
    base_meta = {
        "Case / Incident ID": case_id,
        "Detection rule": f"{alert_data.get('id', 'manual')} — {alert_data.get('title', 'Security event')}",
        "Severity score": f"{cvss_v}/10 [{sev}] (CVSS-scale risk score assigned by the rule, not a CVSS assessment)",
        "MITRE ATT&CK": f"{alert_data.get('tactic', 'n/a')} | {alert_data.get('mitre', 'n/a')}",
        "Weakness (CWE)": alert_data.get("cwe") or alert_data.get("cve", "n/a"),
        "Examiner / Host": f"{analyst} @ {host} (Linux)",
    }

    if action in ("ram", "volatile"):
        captured = capture_volatile(master)
        acq = hash_acquisition(master, sorted(captured))
        summary = (f"Live collection of volatile system state on '{host}' following RFC 3227 order of volatility "
                   "(network sockets, process list, sessions), each file hashed (SHA-256) right after acquisition. "
                   "Process memory was NOT dumped automatically; the manual procedure, with its hashing step, is listed below.")
        meta = dict(base_meta, **{"Acquisition timestamp": f"{now_loc} ({now_utc})"})
        secs = [("3. Collected Artifacts & Procedures", [
            ("[DONE] Captured and hashed at acquisition (ACQUISITION.sha256) in the master folder:", f"{master}\n" + "\n".join(acq)),
            ("Live sockets (ss -tunap), first lines:", "\n".join(captured["volatile_network_sockets.txt"].splitlines()[:6])),
            ("[MANUAL] Process memory acquisition (not performed by CyberShield):",
             f"M='{master}'\n"
             'sudo cp -p /proc/<PID>/exe "$M/binary.dump" && sudo gcore -o "$M/ram_memory" <PID>\n'
             'cd "$M" && sudo sha256sum -- binary.dump ram_memory.<PID> | sudo tee -a ACQUISITION.sha256   # hash at once\n'
             "Full RAM: a dedicated tool such as AVML or LiME; hash its output the same way."),
        ])]
        return export_pdf_report(os.path.join(out_dir, f"VOLATILE-STATE-{ts_id}.pdf"), "VOLATILE STATE ACQUISITION REPORT (RFC 3227)",
                                 summary, meta, ioc_table, secs, "", tlp, status)

    if action == "custody":
        capture_volatile(master)
        manifest, verif = [], []
        for fn in sorted(os.listdir(master)):
            fp = os.path.join(master, fn)
            if not os.path.isfile(fp):
                continue
            digest = sha256_file(fp)
            dst = os.path.join(working, fn)
            shutil.copy2(fp, dst)
            verif.append(f"{fn}: {'OK' if sha256_file(dst) == digest else 'MISMATCH'} (working copy re-hashed)")
            os.chmod(fp, 0o444)
            manifest.append(f"{digest}  {fn}")
        manifest_txt = "\n".join(manifest) + "\n"
        manifest_path = os.path.join(master, "CHAIN-OF-CUSTODY.sha256")
        _write_private(manifest_path, manifest_txt)
        manifest_digest = sha256_file(manifest_path)
        record_path = os.path.join(ev_dir, "CHAIN-OF-CUSTODY.txt")
        _write_private(record_path, f"Case: {case_id}\nSealed (UTC): {now_utc}\nCustodian: {analyst} @ {host}\n"
                                    f"Manifest: {manifest_path}\nManifest SHA-256: {manifest_digest}\n"
                                    "Verify: cd 02_WORKING_COPY && sha256sum -c ../01_IMMUTABLE_MASTER/CHAIN-OF-CUSTODY.sha256\n")
        os.chmod(manifest_path, 0o444)
        lock_note = "chmod 0444 (read-only; the owner can still revert this)"
        if os.geteuid() == 0 and shutil.which("chattr"):
            res = subprocess.run(["chattr", "+i"] + [os.path.join(master, f) for f in os.listdir(master)], capture_output=True)
            if res.returncode == 0:
                lock_note = "chattr +i (immutable until root runs chattr -i)"
        summary = (f"Chain of custody for '{case_id}': volatile artifacts collected, hashed (SHA-256) and copied to a separate "
                   f"working folder whose copies were re-hashed. Master files locked with {lock_note}.")
        meta = dict(base_meta, **{"Sealing timestamp (UTC)": now_utc, "Manifest SHA-256": manifest_digest,
                                  "Compliance reference": alert_data.get("compliance", "n/a")})
        secs = [("3. Hash Manifest & Verification", [
            ("SHA-256 manifest (sha256sum format):", manifest_txt.strip()),
            ("Working-copy verification:", "\n".join(verif) + f"\nMaster: {master}"),
        ])]
        cust = (f"[{now_utc}] Sealed by: {analyst}\nReleased by (name) : ______________________________\n"
                "Received by (name) : ______________________________\nDate / time (UTC)  : ______________________________")
        return export_pdf_report(os.path.join(out_dir, f"CHAIN-OF-CUSTODY-{ts_id}.pdf"), "DIGITAL EVIDENCE & CHAIN OF CUSTODY RECORD (ISO/IEC 27037)",
                                 summary, meta, ioc_table, secs, cust, tlp, status)

    who_out, last_out = run_safe(["who"]), run_safe(["last", "-n", "5"])
    for fn, content in (("incident_sessions_who.txt", who_out), ("incident_recent_logins_last.txt", last_out)):
        _write_private(os.path.join(master, fn), content)
    hash_acquisition(master, ["incident_recent_logins_last.txt", "incident_sessions_who.txt"])
    recommended = f"sudo cybershield --block {block_ip}" if block_ip else "Review the account; if the activity was not yours, change the password (passwd) and check sudoers."
    summary = (f"Alert '{alert_data.get('title', 'Security event')}' raised on '{host}' and triaged following NIST SP 800-61: "
               "indicators extracted from the log line and containment options listed.")
    meta = dict(base_meta, **{"Detection timestamp": alert_data.get("timestamp", f"{now_loc} ({now_utc})"),
                              "Log source": alert_data.get("source", alert_data.get("logsource", "n/a")),
                              "Response SLA (rule)": alert_data.get("sla", "n/a"),
                              "Compliance reference": alert_data.get("compliance", "n/a"),
                              "Known false positives (rule)": known_false_positives(alert_data) or "None listed"})
    secs = [("3. Analysis & Containment", [
        ("STEP 1 — Active sessions (who):", who_out.strip() or "No active TTY"),
        ("STEP 2 — Recent logins (last -n 5):", last_out.strip()),
        ("STEP 3 — Recommended containment:", recommended),
        ("Raw log line (the evidence that raised the alert):", alert_data.get("details", "") or "n/a"),
    ])]
    return export_pdf_report(os.path.join(out_dir, f"SECURITY-INCIDENT-{ts_id}.pdf"), "SECURITY INCIDENT REPORT (NIST SP 800-61)",
                             summary, meta, ioc_table, secs, "", tlp, status)


# --------------------------------------------------------------------------- triage console (GUI)

UI = {
    "EN": {
        "title": "CyberShield DFIR v4.8 — SOC & Forensics Triage Console",
        "header": "SECURITY OPERATIONS CENTER  |  INCIDENT TRIAGE & DFIR CONSOLE",
        "tabs": ["1. Summary & Containment", "2. Volatile State", "3. Chain of Custody"],
        "buttons": ["Export Incident Report", "Capture Volatile State & Export", "Seal Evidence & Export"],
        "close": "Close", "block": "Block {ip} (UFW)", "caution": "Review before running.",
        "s1": "STEP 1 (Who is logged in):", "s2": "STEP 2 (Recent logins):",
        "s3_ip": "STEP 3 (Block the source IP — prepended so it beats existing allow rules):",
        "s3_local": "STEP 3 (If this was not you, change the password and review sudoers):",
        "v1": "STEP 1 (Volatile network, process and session state):",
        "v2": "STEP 2 (Manual — copy a suspicious process binary):",
        "v3": "STEP 3 (Manual — dump one process's memory without stopping it):",
        "v4": "STEP 4 (Verify the working copy, then look for indicators in it):",
        "c1": "STEP 1 (Create the case folders):", "c2": "STEP 2 (Hash the master evidence):",
        "c3": "STEP 3 (Copy to the working folder and verify):", "c4": "STEP 4 (Lock the master evidence; chattr +i needs root):",
        "c5": "STEP 5 (Hash the report, seal it in the vault and verify it before handing it over):",
        "vol_obj": "OBJECTIVE: collect the most volatile state (connections, processes, sessions) before isolating or rebooting. "
                   "The export button captures sockets, processes and sessions; process memory dumps stay manual. "
                   "Hash every file right after acquiring it: memory changes constantly, so a new dump never has the same hash.",
        "cus_obj": "OBJECTIVE: preserve integrity with a master/working folder split, SHA-256 hashes in sha256sum format and a read-only master.",
        "confirm": "Add a UFW rule denying all traffic from {ip}?\nYou will be asked for an administrator password.",
        "done": "Saved to:", "edu": "EDUCATIONAL & LAB USE ONLY | MIT LICENSE (NO WARRANTIES)",
    },
    "PT": {
        "title": "CyberShield DFIR v4.8 — Consola de Triagem SOC & Forense",
        "header": "CENTRO DE OPERAÇÕES DE SEGURANÇA  |  CONSOLA DE TRIAGEM & DFIR",
        "tabs": ["1. Resumo & Contenção", "2. Estado Volátil", "3. Cadeia de Custódia"],
        "buttons": ["Exportar Relatório de Incidente", "Recolher Estado Volátil & Exportar", "Selar Evidências & Exportar"],
        "close": "Fechar", "block": "Bloquear {ip} (UFW)", "caution": "Reveja antes de executar.",
        "s1": "PASSO 1 (Quem tem sessão iniciada):", "s2": "PASSO 2 (Sessões recentes):",
        "s3_ip": "PASSO 3 (Bloquear o IP de origem — inserido antes das regras allow existentes):",
        "s3_local": "PASSO 3 (Se não foi você, altere a palavra-passe e reveja o sudoers):",
        "v1": "PASSO 1 (Estado volátil de rede, processos e sessões):",
        "v2": "PASSO 2 (Manual — copiar o binário de um processo suspeito):",
        "v3": "PASSO 3 (Manual — dump da memória de um processo sem o terminar):",
        "v4": "PASSO 4 (Verificar a cópia de trabalho e procurar indicadores nela):",
        "c1": "PASSO 1 (Criar as pastas do caso):", "c2": "PASSO 2 (Calcular os hashes das evidências originais):",
        "c3": "PASSO 3 (Copiar para a pasta de trabalho e verificar):", "c4": "PASSO 4 (Trancar as evidências originais; chattr +i exige root):",
        "c5": "PASSO 5 (Hash do relatório, selá-lo no cofre e verificá-lo antes de o entregar):",
        "vol_obj": "OBJETIVO: recolher o estado mais volátil (ligações, processos, sessões) antes de isolar ou reiniciar. "
                   "O botão de exportação recolhe sockets, processos e sessões; o dump de memória de processos é manual. "
                   "Calcula o hash de cada ficheiro logo após a aquisição: a memória muda sempre, um novo dump nunca tem o mesmo hash.",
        "cus_obj": "OBJETIVO: preservar a integridade com pasta original/pasta de trabalho, hashes SHA-256 em formato sha256sum e original só de leitura.",
        "confirm": "Adicionar uma regra UFW a negar todo o tráfego de {ip}?\nSerá pedida a palavra-passe de administrador.",
        "done": "Guardado em:", "edu": "APENAS PARA FINS EDUCATIVOS & LABORATÓRIO | LICENÇA MIT (SEM GARANTIAS)",
    },
}


def request_block(ip, cfg):
    """From the (unprivileged) GUI: re-run this script as root through polkit to block the IP."""
    if os.geteuid() == 0:
        return block_ip_safely(ip, cfg)
    pkexec = shutil.which("pkexec")
    if not pkexec:
        return False, f"pkexec is not available. Run in a terminal: sudo cybershield --block {ip}"
    try:
        r = subprocess.run([pkexec, sys.executable, os.path.abspath(__file__), "--block", str(ip)],
                           capture_output=True, text=True, timeout=180)
    except Exception as e:  # noqa: BLE001
        return False, f"Containment failed: {e}"
    return r.returncode == 0, (r.stdout or r.stderr).strip() or f"exit code {r.returncode}"


def coverage_report(rules=None, layer_paths=None):
    """Text table of MITRE ATT&CK coverage: technique, tactic, rules, platforms and how each was validated.

    Rules come from the installed sigma_rules.json; validation comes from the ATT&CK Navigator layer generated by
    tools/attack_layer.py (installed next to the rules). Without the layer, validation shows as 'unknown'."""
    if rules is None:
        rules = load_sigma_rules("linux") + load_sigma_rules("windows")
    layer, layer_path = {}, None
    for lp in layer_paths or LAYER_PATHS:
        try:
            with open(lp, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            continue
        layer_path = lp
        for t in data.get("techniques", []):
            if t.get("comment"):
                layer[(t["techniqueID"], t.get("tactic", ""))] = t["comment"].split(" | ")[2]
        break
    rows = {}
    for r in rules:
        m = re.match(r"^(T\d{4}(?:\.\d{3})?)\s+(.*)$", str(r.get("mitre", "")))
        if not m:
            continue
        tactics = [t.split(".", 1)[1] for t in r.get("tags", []) if t.startswith("attack.") and not re.match(r"attack\.t\d", t)]
        for tac in tactics or ["-"]:
            row = rows.setdefault((tac, m.group(1)), {"name": m.group(2), "rules": []})
            row["rules"].append(r["id"])
    lines = [f"MITRE ATT&CK coverage: {len({k[1] for k in rows})} techniques, {len(rules)} rules",
             f"{'Tactic':<21} {'Technique':<10} {'Name':<34} {'Rules':<36} Validation"]
    order = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation",
             "stealth", "defense-impairment", "credential-access", "discovery", "lateral-movement", "collection",
             "command-and-control", "exfiltration", "impact"]  # ATT&CK v20 matrix order
    for (tac, tech), row in sorted(rows.items(), key=lambda kv: (order.index(kv[0][0]) if kv[0][0] in order else 99, kv[0][1])):
        name = row["name"] if len(row["name"]) <= 34 else row["name"][:33] + "…"
        lines.append(f"{tac:<21} {tech:<10} {name:<34} {', '.join(sorted(row['rules'])):<36} "
                     f"{layer.get((tech, tac), 'unknown (layer not installed)')}")
    lines.append("")
    lines.append("Full matrix: https://mitre-attack.github.io/attack-navigator/ -> Open Existing Layer -> Upload from local -> "
                 + (layer_path or "integrations/attack/cybershield_layer.json"))
    return "\n".join(lines)


def request_seal(path, cfg):
    """From the GUI: seal the report in the vault through polkit (the vault key is root-only)."""
    if os.geteuid() == 0:
        return seal_report(path, cfg)
    pkexec = shutil.which("pkexec")
    if not pkexec:
        return False, f"Not sealed: pkexec is not available. Run: sudo cybershield --seal-report '{path}'"
    try:
        r = subprocess.run([pkexec, sys.executable, os.path.abspath(__file__), "--seal-report", path],
                           capture_output=True, text=True, timeout=180)
    except Exception as e:  # noqa: BLE001
        return False, f"Not sealed: {e}"
    return r.returncode == 0, (r.stdout or r.stderr).strip() or f"exit code {r.returncode}"


def launch_triage_gui(alert_data, cfg=None):
    cfg = cfg or load_config()
    lang = cfg.get("lang", "EN") if cfg.get("lang") in UI else "EN"
    t = UI[lang]
    if os.geteuid() == 0 and not os.environ.get("CYBERSHIELD_ALLOW_ROOT_GUI"):
        print("Refusing to run the graphical console as root. Run 'cybershield --triage' as your normal user.", file=sys.stderr)
        return 1
    try:
        import tkinter as tk
        from tkinter import messagebox, ttk
        root = tk.Tk()
    except Exception as e:  # noqa: BLE001 - no tkinter or no display
        print(f"Graphical console unavailable ({e}); exporting the incident report instead.", file=sys.stderr)
        print(execute_forensic_action("incident", alert_data, cfg))
        return 0

    iocs = extract_iocs(alert_data.get("details", ""))
    block_ip = next((ip for ip in iocs["ips"] if blockable_ip(ip)), None)
    BG_MAIN, BG_CARD, BG_CODE, BG_BAR, BORDER = "#16181d", "#1e2127", "#111317", "#23272f", "#2f343f"
    FG_TEXT, FG_MUTED, ACCENT, BTN_SEC, DANGER = "#e6edf3", "#8b949e", "#1f6feb", "#262b33", "#b62324"
    root.title(t["title"])
    root.geometry("980x780")
    root.configure(bg=BG_MAIN)

    def draw_icon(cv, ok=False):
        cv.delete("all")
        if ok:
            cv.create_line(3, 8, 6, 11, 13, 4, fill="#3fb950", width=1.6, capstyle="round", joinstyle="round")
        else:
            cv.create_line(3, 5, 3, 13, 11, 13, fill=FG_MUTED, width=1.2)
            cv.create_rectangle(6, 2, 13, 10, outline=FG_MUTED, fill=BG_BAR, width=1.2)

    def copy_code(txt_cmd, cv):
        root.clipboard_clear()
        root.clipboard_append(txt_cmd)
        root.update()
        draw_icon(cv, True)
        root.after(1400, lambda: draw_icon(cv, False))

    def code_step(parent, title_lbl, cmd_block):
        tk.Label(parent, text=title_lbl, bg=BG_MAIN, fg=FG_TEXT, font=("Sans", 9, "bold")).pack(anchor="w", pady=(8, 3))
        box = tk.Frame(parent, bg=BG_CODE, highlightbackground=BORDER, highlightthickness=1)
        box.pack(fill="x", pady=(0, 4))
        tk.Label(box, text=cmd_block, bg=BG_CODE, fg=FG_TEXT, font=("Monospace", 8), justify="left", anchor="w", wraplength=890, padx=10, pady=8).pack(anchor="w", fill="x")
        bar = tk.Frame(box, bg=BG_BAR, height=24)
        bar.pack(fill="x")
        tk.Label(bar, text=t["caution"], bg=BG_BAR, fg=FG_MUTED, font=("Sans", 7), padx=10).pack(side="left", pady=3)
        cv = tk.Canvas(bar, width=16, height=16, bg=BG_BAR, highlightthickness=0, cursor="hand2")
        draw_icon(cv, False)
        cv.bind("<Button-1>", lambda e, c=cmd_block, w=cv: copy_code(c, w))
        cv.pack(side="right", padx=10, pady=3)

    def card(parent, text, mono=False):
        f = tk.Frame(parent, bg=BG_CARD, padx=12, pady=10, highlightbackground=BORDER, highlightthickness=1)
        f.pack(fill="x", pady=(2, 4))
        tk.Label(f, text=text, bg=BG_CARD, fg=FG_TEXT, font=("Monospace" if mono else "Sans", 8), justify="left", anchor="w", wraplength=900).pack(anchor="w")

    sev, cvss_v = str(alert_data.get("severity", "MEDIUM")).upper(), alert_data.get("cvss", "n/a")
    top = tk.Frame(root, bg=BG_CARD, padx=16, pady=10, highlightbackground=BORDER, highlightthickness=1)
    top.pack(fill="x")
    tk.Label(top, text=t["header"], bg=BG_CARD, fg=FG_TEXT, font=("Sans", 9, "bold")).pack(side="left")
    band, band_bg, band_fg = severity_band(cvss_v)
    tk.Label(top, text=f"  {band}  |  SCORE {cvss_v}  ", bg=band_bg, fg=band_fg, font=("Sans", 8, "bold"), padx=8, pady=3).pack(side="right")

    sty = ttk.Style()
    sty.theme_use("clam")
    sty.configure("TNotebook", background=BG_MAIN, borderwidth=0)
    sty.configure("TNotebook.Tab", background=BG_CARD, foreground=FG_MUTED, padding=[16, 7], borderwidth=0, font=("Sans", 9, "bold"))
    sty.map("TNotebook.Tab", background=[("selected", BG_MAIN)], foreground=[("selected", FG_TEXT)])
    nb = ttk.Notebook(root)
    nb.pack(fill="both", expand=True, padx=14, pady=(8, 2))
    tabs = [tk.Frame(nb, bg=BG_MAIN, padx=10, pady=6) for _ in range(3)]
    for frame, label in zip(tabs, t["tabs"]):
        nb.add(frame, text=label)

    analyst, host = getpass.getuser(), os.uname().nodename
    case_hint = f"CASE-{alert_data.get('id', 'manual')}-<UTC>"
    src = ", ".join(iocs["ips"]) or f"{host} (local)"
    tgt = ", ".join(iocs["users"]) or "-"
    actor = ", ".join(iocs["actors"]) or "-"
    card(tabs[0], (f"INCIDENT TRIAGE (NIST SP 800-61)\nRule: {alert_data.get('id', 'manual')} — {alert_data.get('title', 'Security event')}\n"
                   f"Detected: {alert_data.get('timestamp', utc_stamp())} | Host: {host} | Analyst: {analyst}\n"
                   f"Score: {cvss_v}/10 [{sev}] (rule-assigned, CVSS scale) | SLA: {alert_data.get('sla', 'n/a')}\n"
                   f"MITRE ATT&CK: {alert_data.get('tactic', 'n/a')} | {alert_data.get('mitre', 'n/a')}\n"
                   f"Weakness: {alert_data.get('cwe') or alert_data.get('cve', 'n/a')}\n"
                   f"Source: {src} | Acting user: {actor} -> Target account: {tgt}\nLog source: {alert_data.get('source', alert_data.get('logsource', 'n/a'))}\n"
                   f"Compliance reference: {alert_data.get('compliance', 'n/a')}"
                   + (f"\nKnown false positives: {known_false_positives(alert_data)}" if known_false_positives(alert_data) else "")
                   + (f"\nAnalyst note: {alert_data['note']}" if alert_data.get("note") else "")), mono=True)
    code_step(tabs[0], t["s1"], "who -a")
    code_step(tabs[0], t["s2"], "last -n 5")
    if block_ip:
        code_step(tabs[0], t["s3_ip"], f"sudo ufw prepend deny from {block_ip} to any")
    else:
        code_step(tabs[0], t["s3_local"], "passwd\nsudo visudo -c && sudo grep -rv '^#' /etc/sudoers.d/")
    tk.Label(tabs[0], text=f"Log: {alert_data.get('details', '')}", bg=BG_MAIN, fg=FG_MUTED, font=("Monospace", 8), wraplength=900, justify="left", anchor="w").pack(anchor="w", pady=(6, 0))

    case_var = f'CASE="$HOME/Desktop/evidence/{case_hint}"'
    card(tabs[1], f"RFC 3227 — {t['vol_obj']}")
    code_step(tabs[1], t["v1"], f'{case_var}\nmkdir -p "$CASE/01_IMMUTABLE_MASTER" "$CASE/02_WORKING_COPY"\n'
                                'ss -tunap > "$CASE/01_IMMUTABLE_MASTER/volatile_network_sockets.txt"\n'
                                'ps auxww > "$CASE/01_IMMUTABLE_MASTER/volatile_processes.txt"\n'
                                'who -a > "$CASE/01_IMMUTABLE_MASTER/volatile_sessions.txt"\n'
                                '(cd "$CASE/01_IMMUTABLE_MASTER" && sha256sum -- volatile_* >> ACQUISITION.sha256)   # hash at once')
    code_step(tabs[1], t["v2"], 'ps auxww | grep <process_name>\nsudo cp -p /proc/<PID>/exe "$CASE/01_IMMUTABLE_MASTER/binary.dump"\n'
                                '(cd "$CASE/01_IMMUTABLE_MASTER" && sudo sha256sum -- binary.dump | sudo tee -a ACQUISITION.sha256)')
    code_step(tabs[1], t["v3"], 'sudo gcore -o "$CASE/01_IMMUTABLE_MASTER/ram_memory" <PID>\n'
                                '(cd "$CASE/01_IMMUTABLE_MASTER" && sudo sha256sum -- ram_memory.<PID> | sudo tee -a ACQUISITION.sha256)')
    code_step(tabs[1], t["v4"], 'cp -p "$CASE"/01_IMMUTABLE_MASTER/* "$CASE/02_WORKING_COPY/"\n'
                                '(cd "$CASE/02_WORKING_COPY" && sha256sum -c ../01_IMMUTABLE_MASTER/ACQUISITION.sha256)   # copies match\n'
                                'strings "$CASE/02_WORKING_COPY/ram_memory.<PID>" | grep -E "https?://|([0-9]{1,3}\\.){3}[0-9]{1,3}"')

    card(tabs[2], f"ISO/IEC 27037 — {t['cus_obj']}")
    code_step(tabs[2], t["c1"], f'{case_var}\nmkdir -p "$CASE/01_IMMUTABLE_MASTER" "$CASE/02_WORKING_COPY"')
    code_step(tabs[2], t["c2"], '(cd "$CASE/01_IMMUTABLE_MASTER" && sha256sum -- volatile_* > CHAIN-OF-CUSTODY.sha256)\ndate -u > "$CASE/SEALED-AT-UTC.txt"')
    code_step(tabs[2], t["c3"], 'cp -p "$CASE"/01_IMMUTABLE_MASTER/volatile_* "$CASE/02_WORKING_COPY/"\n'
                                '(cd "$CASE/02_WORKING_COPY" && sha256sum -c ../01_IMMUTABLE_MASTER/CHAIN-OF-CUSTODY.sha256)')
    code_step(tabs[2], t["c4"], 'chmod a-w "$CASE"/01_IMMUTABLE_MASTER/*\nsudo chattr +i "$CASE"/01_IMMUTABLE_MASTER/* && lsattr "$CASE/01_IMMUTABLE_MASTER"')
    reports_dir = shlex.quote(os.path.join(evidence_base(cfg), "Relatorios-SOC"))
    code_step(tabs[2], t["c5"], f'REPORT="$(ls -t {reports_dir}/*.pdf | head -1)"   # the export does steps a-b by itself\n'
                                'sha256sum -- "$REPORT" > "$REPORT.sha256"            # a) hash (sha256sum format)\n'
                                'sudo cybershield --seal-report "$REPORT"              # b) seal the hash in the audit vault\n'
                                'sha256sum -c "$REPORT.sha256" && sudo cybershield --verify-report "$REPORT"   # c) verify')

    f_info = tk.Frame(root, bg=BG_MAIN, padx=16)
    f_info.pack(fill="x")
    tk.Label(f_info, text=t["edu"], bg=BG_MAIN, fg=FG_MUTED, font=("Sans", 7)).pack(side="left")
    tk.Label(f_info, text="Designed with ♥ by jpg.fernandes@gmail.com", bg=BG_MAIN, fg=FG_MUTED, font=("Sans", 8)).pack(side="right")

    btn_bar = tk.Frame(root, bg=BG_CARD, padx=16, pady=10, highlightbackground=BORDER, highlightthickness=1)
    btn_bar.pack(fill="x", pady=(4, 0))
    tk.Button(btn_bar, text=t["close"], bg=BTN_SEC, fg=FG_TEXT, relief="flat", padx=18, pady=6, command=root.destroy).pack(side="left")

    def do_block():
        if not messagebox.askyesno("CyberShield DFIR", t["confirm"].format(ip=block_ip)):
            return
        ok, msg = request_block(block_ip, cfg)
        (messagebox.showinfo if ok else messagebox.showerror)("CyberShield DFIR", msg)

    if block_ip:
        tk.Button(btn_bar, text=t["block"].format(ip=block_ip), bg=DANGER, fg="#ffffff", relief="flat", padx=14, pady=6,
                  font=("Sans", 9, "bold"), command=do_block).pack(side="left", padx=(10, 0))

    def export_active_tab():
        act = ["incident", "volatile", "custody"][nb.index(nb.select())]
        try:
            p_out = execute_forensic_action(act, alert_data, cfg)
        except Exception as e:  # noqa: BLE001
            messagebox.showerror("CyberShield DFIR", str(e))
            return
        if shutil.which("xdg-open"):
            subprocess.Popen(["xdg-open", p_out], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        digest = sha256_file(p_out)
        ok, msg = request_seal(p_out, cfg)
        (messagebox.showinfo if ok else messagebox.showwarning)(
            "CyberShield DFIR", f"{t['done']}\n{p_out}\n\nSHA-256: {digest}\n{msg}")

    act_btn = tk.Button(btn_bar, text=t["buttons"][0], bg=ACCENT, fg="#ffffff", relief="flat", padx=16, pady=6, font=("Sans", 9, "bold"), command=export_active_tab)
    act_btn.pack(side="right")
    nb.bind("<<NotebookTabChanged>>", lambda e: act_btn.config(text=t["buttons"][nb.index(nb.select())]))
    root.mainloop()
    return 0


DEMO_ALERT = {
    "id": "cs-lin-003", "cvss": 6.5, "severity": "MEDIUM", "sla": "15 min",
    "cwe": "CWE-307 (Improper Restriction of Excessive Authentication Attempts)",
    "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", "tactic": "TA0006 Credential Access",
    "mitre": "T1110.001 Password Guessing", "title": "SSH brute force (demo)", "logsource": "/var/log/auth.log",
    "compliance": "NIS2 Art. 23 | GDPR Art. 33 | ISO/IEC 27001 A.5.24",
    "details": "5 events within 60s (group: 185.220.101.42). Last: Failed password for invalid user admin from 185.220.101.42 port 54122 ssh2",
}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="cybershield", description="CyberShield DFIR (educational) — Linux engine")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--daemon", action="store_true", help="run the detection daemon (root)")
    g.add_argument("--verify", action="store_true", help="verify the audit vault (root)")
    g.add_argument("--list", nargs="?", const=10, type=int, metavar="N", help="list the N most recent alerts")
    g.add_argument("--triage", nargs="?", const=1, type=int, metavar="N", help="open the console for the N-th most recent alert")
    g.add_argument("--demo", action="store_true", help="open the console with a sample alert")
    g.add_argument("--block", metavar="IP", help="block a public IP with UFW and record it (root)")
    g.add_argument("--seal-report", metavar="FILE", help="record a report's SHA-256 in the audit vault (root)")
    g.add_argument("--verify-report", metavar="FILE", help="check a report against its .sha256 and the vault")
    g.add_argument("--coverage", action="store_true", help="MITRE ATT&CK coverage of the installed rules")
    g.add_argument("--notify", action="store_true", help="show desktop notifications for new alerts")
    g.add_argument("--triage-digest", metavar="DIGEST", help=argparse.SUPPRESS)
    g.add_argument("--version", action="version", version=f"CyberShield DFIR {__version__}")
    a = ap.parse_args(argv)
    cfg = load_config()

    if a.daemon:
        return run_daemon(cfg)
    if a.verify:
        return verify_vault(cfg=cfg)
    if a.notify:
        return run_notifier(cfg)
    if a.triage_digest:
        try:
            al = find_alert(cfg, a.triage_digest)
        except OSError as e:
            print(f"Cannot read the alert queue: {e}", file=sys.stderr)
            return 1
        if not al:
            print("Alert not found in the queue.", file=sys.stderr)
            return 1
        return launch_triage_gui(al, cfg)
    if a.coverage:
        print(coverage_report())
        return 0
    if a.seal_report:
        ok, msg = seal_report(os.path.abspath(a.seal_report), cfg)
        print(msg)
        return 0 if ok else 1
    if a.verify_report:
        code, msg = verify_report(os.path.abspath(a.verify_report), cfg)
        print(msg)
        return code
    if a.block:
        ok, msg = block_ip_safely(a.block, cfg)
        print(msg)
        return 0 if ok else 1
    if a.list is not None or a.triage is not None:
        try:
            alerts = read_alerts(cfg, max(a.list or 0, a.triage or 0, 1))
        except PermissionError:
            print("No access to the alert queue. Ask an administrator to add you to the 'cybershield' group.", file=sys.stderr)
            return 1
        if not alerts:
            print("No queued alerts.")
            return 0
        if a.list is not None:
            for i, al in enumerate(alerts, 1):
                print(f"{i:>3}  {al.get('timestamp', '?')}  [{al.get('severity', '?'):<8}] {al.get('cvss', '?'):>4}  {al.get('id', '?')}  {al.get('title', '')}")
            return 0
        if a.triage > len(alerts):
            print(f"Only {len(alerts)} alerts are queued.", file=sys.stderr)
            return 1
        return launch_triage_gui(alerts[a.triage - 1], cfg)
    if a.demo:
        return launch_triage_gui(dict(DEMO_ALERT, timestamp=utc_stamp()), cfg)
    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
