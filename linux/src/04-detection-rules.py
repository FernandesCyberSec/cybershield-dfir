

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
    # The whole line travels with the alert (popped before storing): the correlator and the process tree need it, and
    # the daemon keeps it as the alert's evidence. Up to 5.6.12 only rules with a threshold carried it, so an auditd
    # alert kept 240 characters and lost comm=, exe= and key= at the end of the record (seen on cs-lin-019).
    al["_line"] = line[:4096]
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
            esc["_line"] = line[:4096]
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
        if group_by == "session":                       # auditd login session (ses=N), unset sessions are not grouped
            m = re.search(r"\bses=(\d+)", alert.get("_line") or alert.get("details", ""))
            return m.group(1) if m and m.group(1) != "4294967295" else "-"
        if group_by in ("path", "profile", "exe"):     # OpenSnitch PATH="..." / AppArmor profile="..." / auditd exe="..."
            key = {"path": "PATH", "profile": "profile", "exe": "exe"}[group_by]
            m = re.search(rf'\b{key}="([^"]+)"', alert.get("_line") or alert.get("details", ""))
            return m.group(1) if m else "-"
        iocs = extract_iocs(alert.get("details", ""))
        if group_by == "ip":
            return iocs["ips"][0] if iocs["ips"] else "-"
        if group_by == "user":
            return iocs["users"][0] if iocs["users"] else "-"
        if group_by == "actor":
            return iocs["actors"][0] if iocs["actors"] else "-"
        return "*"

    def submit(self, alert):
        line = alert.pop("_line", None)
        thr = alert.get("threshold") or {}
        count = max(1, int(thr.get("count", 1) or 1))
        window = float(thr.get("window_sec", 60) or 60)
        group = self._group(dict(alert, _line=line), thr.get("group_by") or alert.get("group_by"))
        key = (alert.get("id"), group)
        now = self.clock()
        if len(self.windows) > 5000:
            self.windows = {k: q for k, q in self.windows.items() if q and now - q[-1][0] <= window}
        if count > 1:
            q = self.windows.setdefault(key, deque())
            value = None
            if thr.get("distinct") == "exe":            # value_count: distinct executables, not events
                m = re.search(r'\bexe="([^"]+)"', line or alert.get("details", ""))
                value = m.group(1) if m else "?"
            q.append((now, value))
            while q and now - q[0][0] > window:
                q.popleft()
            seen = [v for _, v in q]
            n = len(set(seen)) if thr.get("distinct") else len(seen)
            if n < count:
                return None
            q.clear()
            alert = dict(alert)
            alert["occurrences"] = n
            if thr.get("distinct"):
                names = ", ".join(sorted({os.path.basename(v) for v in seen if v}))
                alert["details"] = sanitize_field(f"{n} different programs within {int(window)}s in session {group}: {names}. "
                                                  f"Last: {alert.get('details', '')}", 240)
            else:
                alert["details"] = sanitize_field(f"{count} events within {int(window)}s (group: {group}). Last: {alert.get('details', '')}", 240)
        suppress = float(alert.get("suppress_sec", 0) or 0)
        if suppress > 0:
            last = self.last_fire.get(key)
            if last is not None and now - last < suppress:
                return None
            self.last_fire[key] = now
        return alert


MAX_ROTATED_READ = 16 * 2**20          # the rest of a rotated log read in one go (a few seconds of writes)


class LogFollower:
    """Tails several log files, surviving rotation, truncation, late creation and partial lines. On rotation the lines
    written to the old file since the last poll are read from it (renamed in the same folder: auth.log.1, audit.log.1)
    before the new file, so nothing written just before a rotation is lost."""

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
            if st is None:                                 # renamed, new file not created yet: finish the old one now
                if s["ino"] is not None:
                    out += self._drain_rotated(path, s)
                s.update(ino=None, pos=0, buf=b"")
                continue
            if s["ino"] is not None and s["ino"] != st.st_ino:
                out += self._drain_rotated(path, s)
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
            out += self._lines(path, parts)
        return out

    @staticmethod
    def _lines(path, parts):
        out = []
        for raw in parts:
            line = raw.decode("utf-8", errors="replace").rstrip("\r")
            if line.strip():
                out.append((path, line))
        return out

    def _drain_rotated(self, path, s):
        """The rest of the file the path named before it was rotated: found in the same folder by its inode."""
        folder, base = os.path.split(path)
        try:
            names = [n for n in os.listdir(folder or ".") if n.startswith(base) and n != base and not n.endswith((".gz", ".xz", ".zst", ".bz2"))]
        except OSError:
            return []
        for name in names:
            old = os.path.join(folder, name)
            st = self._stat(old)
            if not st or st.st_ino != s["ino"] or st.st_size <= s["pos"]:
                continue
            try:
                with open(old, "rb") as f:
                    f.seek(s["pos"])
                    chunk = f.read(MAX_ROTATED_READ)
            except OSError as e:
                warn(f"cannot read the rotated {old}: {e}")
                return []
            parts = (s["buf"] + chunk).split(b"\n")
            return self._lines(path, parts)                # the old file is complete: its last line is whole
        return []


def watch_paths(rules, cfg):
    paths = [r["logsource"] for r in rules if r.get("logsource")] + list(cfg.get("watch_paths") or [])
    return list(dict.fromkeys(paths))


# Alerts that the defences themselves are being switched off, fooled or touched: an intruder's first moves (MITRE ATT&CK
# TA0005, Defense Evasion). They are queued whatever the minimum score of the profile.
SELF_PROTECTION_RULES = frozenset({"cs-lin-018", "cs-lin-019", "cs-lin-021", "cs-lin-024", "cs-lin-040", "cs-lin-042",
                                   "cs-lin-043"})


def process_alert(cfg, alert):
    try:
        queue = float(alert.get("cvss", 0)) >= float(cfg.get("min_cvss", 0.0))
    except (TypeError, ValueError):
        queue = True
    queue = queue or alert.get("id") in SELF_PROTECTION_RULES
    title = alert.get("title", "Security event")
    exc = matching_exception(cfg, alert)
    if exc:                                   # still evidence: recorded and exported, marked, just not queued or notified
        queue = False
        title = f"{title} [excepted by {exc['id']} until {exc['expires']}]"
    else:
        exp, seen = explain_detection(cfg, alert, alert.get("_line", ""))
        if exp:                               # the same: evidence kept, with the reason, out of the queue and the risk
            queue = False
            alert["explained"] = exp["id"]
            title = f"{title} [explained: {exp['id']} {exp['title']}; {seen}]"
    win = active_maintenance(cfg)
    if win:                                   # context only: the alert keeps its score and its place in the queue
        alert["maintenance"] = f"{win.get('by', '?')}: {win.get('reason', '')}"
        title = f"{title} [during maintenance by {sanitize_field(win.get('by', '?'), 40)} until {win.get('end', '?')}]"
    alert.pop("_line", None)
    return append_tamper_evident_log(cfg, alert.get("cvss", 0), alert.get("severity", "INFO"),
                                     alert.get("mitre", ""), title, alert=alert, queue=queue)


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
