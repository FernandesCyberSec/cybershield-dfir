

# --------------------------------------------------------------------------- detection exceptions (v4.21)

EXCEPTIONS_FILE = "/etc/cybershield/exceptions.json"
EXCEPTION_MAX_DAYS = 90
EXCEPTION_DEFAULT_DAYS = 30
EXCEPTION_WARN_DAYS = 7
EXC_ID_RE = re.compile(r"^EXC-\d{8}-\d{6}$")
_EXC_CACHE = {}


def exceptions_path(cfg):
    return str((cfg or {}).get("exceptions_file") or EXCEPTIONS_FILE)


def load_exceptions(cfg):
    """Every exception ever added (active, expired and removed), cached by the file's identity: modification time in
    nanoseconds, size and inode. The time alone is not enough: two writes within one clock tick (a few milliseconds on
    Linux) share it, and a removed exception would go on suppressing alerts."""
    path = exceptions_path(cfg)
    try:
        st = os.stat(path)
    except OSError:
        return []
    mtime = (st.st_mtime_ns, st.st_size, st.st_ino)
    hit = _EXC_CACHE.get(path)
    if hit and hit[0] == mtime:
        return hit[1]
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f).get("exceptions", [])
    except (OSError, ValueError, AttributeError):
        data = []
    _EXC_CACHE[path] = (mtime, data)
    return data


def _exc_expires(e):
    return _utc_epoch(e.get("expires"))


def exception_state(e, now=None):
    if e.get("removed"):
        return "removed"
    return "active" if (now or time.time()) < _exc_expires(e) else "expired"


def matching_exception(cfg, alert, now=None):
    """The active exception that covers this detection: same rule, and its text appears in the event's log line."""
    rid = alert.get("id")
    text = str(alert.get("_line") or alert.get("details") or "")
    for e in load_exceptions(cfg):
        if e.get("rule") == rid and e.get("match") and e["match"] in text and exception_state(e, now) == "active":
            return e
    return None


def _save_exceptions(cfg, data):
    path = exceptions_path(cfg)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"_comment": "Managed by cybershield --except / --unexcept; every change is recorded in the audit vault.",
                   "exceptions": data}, f, indent=1, ensure_ascii=False)
        f.write("\n")
    try:
        import grp
        os.chown(tmp, 0, grp.getgrnam("cybershield").gr_gid)    # readable by the analysts' group, writable by root only
    except (KeyError, ImportError, OSError):
        pass
    os.replace(tmp, path)
    return sha256_file(path)


def add_exception(cfg, rule, match, reason, days=EXCEPTION_DEFAULT_DAYS, now=None):
    """Root: an exception for one rule and one text of its log line, with a reason and an end date. Detections it
    covers are still written to the vault and the SIEM export (marked), but no longer queued or notified."""
    if os.geteuid() != 0:
        return False, "Adding an exception needs root: sudo cybershield --except RULE --match TEXT --reason TEXT"
    rules = {r.get("id"): r for r in load_sigma_rules("linux")}
    if rule not in rules:
        return False, f"Unknown rule {rule!r} (cybershield --rules lists them)."
    match = sanitize_field(match or "", 200)
    reason = sanitize_field(reason or "", 300)
    if len(match) < 4:
        return False, ("Give the text that identifies the false positive with --match (at least 4 characters), e.g. a path, "
                       "a program or an account from the log line; an exception never covers a whole rule.")
    if len(reason) < 10:
        return False, "Give the reason with --reason (at least 10 characters): who will read it in 30 days?"
    try:
        days = int(days)
    except (TypeError, ValueError):
        days = 0
    if not 1 <= days <= EXCEPTION_MAX_DAYS:
        return False, f"--days must be between 1 and {EXCEPTION_MAX_DAYS}: exceptions must expire and be reviewed."
    now = now or time.time()
    data = load_exceptions(cfg)
    for e in data:
        if e.get("rule") == rule and e.get("match") == match and exception_state(e, now) == "active":
            return False, f"{e['id']} already covers {rule} with this text, until {e['expires']}."
    created = datetime.fromtimestamp(now, timezone.utc)
    exc = {"id": created.strftime("EXC-%Y%m%d-%H%M%S"), "rule": rule, "match": match, "reason": reason,
           "by": sanitize_field(_acting_user(), 40), "created": created.strftime("%Y-%m-%dT%H:%M:%SZ"),
           "expires": datetime.fromtimestamp(now + days * 86400, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    digest = _save_exceptions(cfg, data + [exc])
    append_tamper_evident_log(cfg, 0.0, "CONFIG", "-", f"Exception {exc['id']} added: {rule} match={match!r} until "
                              f"{exc['expires']} by {exc['by']}: {reason} | exceptions.json SHA256:{digest}", queue=False)
    return True, (f"[OK] {exc['id']}: {rule} detections whose log line contains {match!r} are recorded but not queued "
                  f"until {exc['expires']} ({days} days). Recorded in the audit vault. Remove it earlier with: "
                  f"sudo cybershield --unexcept {exc['id']} --reason TEXT")


def remove_exception(cfg, exc_id, reason, now=None):
    """Root: ends an exception now; it stays in the file (marked removed) so the history is kept."""
    if os.geteuid() != 0:
        return False, "Removing an exception needs root."
    reason = sanitize_field(reason or "", 300)
    if not EXC_ID_RE.match(str(exc_id or "")):
        return False, "Give the exception id (EXC-YYYYMMDD-HHMMSS, see cybershield --exceptions)."
    if len(reason) < 10:
        return False, "Give the reason with --reason (at least 10 characters)."
    data = [dict(e) for e in load_exceptions(cfg)]
    hit = next((e for e in data if e.get("id") == exc_id), None)
    if not hit:
        return False, f"No exception {exc_id}."
    if exception_state(hit, now) != "active":
        return False, f"{exc_id} is already {exception_state(hit, now)}."
    hit["removed"] = datetime.fromtimestamp(now or time.time(), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    hit["removed_by"], hit["removed_reason"] = sanitize_field(_acting_user(), 40), reason
    digest = _save_exceptions(cfg, data)
    append_tamper_evident_log(cfg, 0.0, "CONFIG", "-", f"Exception {exc_id} removed by {hit['removed_by']}: {reason} | "
                              f"exceptions.json SHA256:{digest}", queue=False)
    return True, f"[OK] {exc_id} removed: {hit['rule']} detections are queued again. Recorded in the audit vault."


def exceptions_report(cfg, now=None):
    now = now or time.time()
    data = load_exceptions(cfg)
    if not data:
        return ("No detection exceptions. When a rule keeps firing on known, legitimate activity, close the alert as a "
                "false positive and add one:\n  sudo cybershield --except RULE --match TEXT --reason TEXT [--days 30]")
    out = ["Detection exceptions (covered detections are still recorded in the vault and the SIEM export, marked; they are "
           "not queued or notified):", ""]
    for e in sorted(data, key=lambda e: (exception_state(e, now) != "active", e.get("expires", ""))):
        st = exception_state(e, now)
        left = (_exc_expires(e) - now) / 86400
        when = (f"until {e['expires']} ({left:.0f} days left{', REVIEW SOON' if left < EXCEPTION_WARN_DAYS else ''})"
                if st == "active" else f"ended {e.get('removed') or e['expires']}")
        out += [f"  {e['id']}  {st.upper():<8} {e['rule']}  match={e['match']!r}", f"      {when}; by {e.get('by', '?')}: {e['reason']}"]
        if st == "removed":
            out.append(f"      removed by {e.get('removed_by', '?')}: {e.get('removed_reason', '')}")
    return "\n".join(out)


def last_exceptions_digest(cfg):
    """SHA-256 of exceptions.json as last recorded in the vault (root), or None."""
    last = None
    try:
        with open(vault_paths(cfg)["log"], "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re.search(r"exceptions\.json SHA256:([0-9a-f]{64})", line)
                if m:
                    last = m.group(1)
    except OSError:
        return None
    return last


def exceptions_check(cfg, now=None):
    """(status, check, detail) for --doctor: active count, ones expiring soon, and (as root) the file against the vault."""
    now, name = now or time.time(), "Detection exceptions"
    data = load_exceptions(cfg)
    active = [e for e in data if exception_state(e, now) == "active"]
    soon = [e["id"] for e in active if _exc_expires(e) - now < EXCEPTION_WARN_DAYS * 86400]
    path = exceptions_path(cfg)
    if os.geteuid() == 0 and os.path.exists(path):
        recorded = last_exceptions_digest(cfg)
        if recorded and recorded != sha256_file(path):
            return ("FAIL", name, f"{path} differs from the version recorded in the audit vault: it was edited outside "
                    "cybershield --except/--unexcept. Review it (cybershield --exceptions)")
    if not active:
        return ("OK", name, "none active")
    detail = f"{len(active)} active ({', '.join(e['rule'] for e in active)})"
    return ("WARN", name, detail + f"; expiring within {EXCEPTION_WARN_DAYS} days: {', '.join(soon)}") if soon else ("OK", name, detail)
