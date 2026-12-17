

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


def alert_evidence_records(alert):
    """The raw lines an alert rests on: the event's auditd records, or the one log line that matched."""
    if not isinstance(alert, dict):
        return []
    recs = alert.get("records")
    if isinstance(recs, list) and recs:
        return [sanitize_field(x, EVIDENCE_RECORD_CHARS) for x in recs[:EVIDENCE_MAX_RECORDS]]
    line = alert.get("evidence")
    return [sanitize_field(line, 2000)] if line else []


def evidence_digest(records):
    return hashlib.sha256("\n".join(records).encode("utf-8")).hexdigest()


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
    records = alert_evidence_records(alert)
    ev_sha = evidence_digest(records) if records else ""
    # The evidence's SHA-256 goes into the chained entry itself (and so into the remote mirror): the records kept in the
    # queue can be checked against it later, however long after the original logs have rotated away.
    seal = f" [EVIDENCE:sha256:{ev_sha}]" if ev_sha else ""
    sev_s, mit_s = sanitize_field(severity, 24), sanitize_field(mitre, 48)
    clean_title = sanitize_field(title, 600 - len(seal))
    tit_s = clean_title + seal          # long enough for report records (name, digest, TSA, note)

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
              "mitre": mit_s, "title": clean_title, "prev_hash": prev, "entry_digest": digest}   # the seal stays in the vault entry
    if ev_sha:
        record["evidence_sha256"] = ev_sha
    try:
        _append_private(p["siem"], json.dumps(record) + "\n")
    except OSError as e:
        warn(f"SIEM export failed: {e}")
    if alert is not None and queue:
        queued = {k: v for k, v in alert.items() if isinstance(v, (str, int, float, bool))}
        # Two structured fields only (the rule's own lists and settings stay out): auditd's named fields and the files
        # of the event, so exceptions and questions need no parsing of a line that may be cut.
        if isinstance(alert.get("fields"), dict):
            queued["fields"] = {str(k)[:20]: sanitize_field(v, 200) for k, v in list(alert["fields"].items())[:20]}
        if isinstance(alert.get("files"), list):
            queued["files"] = [sanitize_field(x, 300) for x in alert["files"][:8]]
        if ev_sha:
            queued["records"] = records
            queued["evidence_sha256"] = ev_sha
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
    digests = []
    for idx, line in enumerate(lines, 1):
        if " | PREV_HASH:" not in line:
            return 2, f"[TAMPER] Missing chain value at line {idx}{_gap_where(lines, idx)}."
        recorded = line.rsplit(" | PREV_HASH:", 1)[1].strip()
        if not hmac.compare_digest(recorded, expected):
            return 2, f"[TAMPER] Broken chain at line {idx}{_gap_where(lines, idx)}."
        expected = chain_digest(line, key)
        digests.append(expected)
    for seal in read_seals(cfg):
        n = seal.get("count", 0)
        if n > len(digests) or not hmac.compare_digest(str(seal.get("last_digest")), digests[n - 1] if n else GENESIS):
            return 2, (f"[TAMPER] The seal of {seal.get('sealed')} recorded {n} entries ending in {str(seal.get('last_digest'))[:16]}; "
                       f"the vault no longer matches it: entries up to {seal.get('last_entry_time')} were removed or rewritten.")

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
    seals = read_seals(cfg)
    seal_note = (f" {len(seals)} daily seal(s) match, the last of {seals[-1].get('sealed')}." if seals else "")
    return 0, f"[VERIFIED] All {len(lines)} audit entries intact ({mode}).{mirror_note}{seal_note}"


def _entry_time(line):
    return line[1:line.index("]")] if line.startswith("[") and "]" in line else "?"


def _gap_where(lines, idx):
    """' (between <time of the last good entry> and <time of this one>)' for a break at line idx (1-based)."""
    before = _entry_time(lines[idx - 2]) if idx >= 2 else "the start of the vault"
    return f": after the entry of {before} and before the one of {_entry_time(lines[idx - 1])}"


# Daily seals (v5.0): the count and last digest of the vault, written once a day to the vault folder and copied to
# the evidence folder and the remote mirror folder when they are mounted. A seal kept elsewhere proves later that
# nothing before it was removed or rewritten, even by someone who holds the vault key and rebuilds the chain.

SEAL_INTERVAL_SEC = 24 * 3600
SEAL_FILE = "cybershield-seals.jsonl"


def seal_paths(cfg):
    out = [os.path.join(vault_paths(cfg)["dir"], SEAL_FILE)]
    for d in (str(cfg.get("evidence_dir") or "").strip(), str(cfg.get("net_log_dir") or "").strip()):
        if d and os.path.isdir(d):
            out.append(os.path.join(d, f"cybershield-{sanitize_field(os.uname().nodename, 64)}-seals.jsonl"))
    return out


def read_seals(cfg):
    """Every seal found in any copy (the union, oldest first): a copy that lost lines does not hide the others."""
    seen = {}
    for p in seal_paths(cfg):
        try:
            with open(p, encoding="utf-8") as f:
                for line in f:
                    try:
                        s = json.loads(line)
                        seen[(s["count"], s["last_digest"])] = s
                    except (ValueError, KeyError, TypeError):
                        continue
        except OSError:
            continue
    return sorted(seen.values(), key=lambda s: s["count"])


def write_seal(cfg, now=None):
    """Appends today's seal to every copy that lacks it. Returns the seal (or None if the vault is empty)."""
    head = _read_head(vault_paths(cfg)["head"])
    if not head or not head["count"]:
        return None
    try:
        lines = _read_vault_lines(vault_paths(cfg)["log"])
    except OSError:
        return None
    seal = {"sealed": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now or time.time())), "count": head["count"],
            "last_digest": head["last_digest"], "last_entry_time": _entry_time(lines[-1]) if lines else "?",
            "host": sanitize_field(os.uname().nodename, 64)}
    seal["fingerprint"] = hashlib.sha256(json.dumps(seal, sort_keys=True).encode()).hexdigest()[:16]
    for p in seal_paths(cfg):
        try:
            with open(p, encoding="utf-8") as f:
                have = {json.loads(l).get("count") for l in f if l.strip()}
        except (OSError, ValueError):
            have = set()
        if seal["count"] not in have:
            try:
                _append_private(p, json.dumps(seal) + "\n", 0o640)
            except OSError as e:
                warn(f"seal copy {p}: {e}")
    return seal


def verify_vault(vault_path=None, cfg=None):
    cfg = dict(cfg or load_config())
    if vault_path:
        cfg["vault_log"] = vault_path
    code, msg = check_vault(cfg)
    print(msg)
    return code
