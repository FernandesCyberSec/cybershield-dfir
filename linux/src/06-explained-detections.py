

# --------------------------------------------------------------------------- explained detections (v5.0)
# A detection that coincides with a known, authorised activity (a package being installed, the CyberShield installer,
# a maintenance window an administrator declared) is still recorded, sealed and exported, but marked with the
# explanation and kept out of the queue and of the risk register. Each explanation is narrow: a list of rules, the
# window it needs and, where it can, text of the log line that must be present (the expected program), so an attacker
# acting during an update is not explained away. Defined in explanations.json (content), shown in the lessons.

EXPLANATIONS_PATHS = ["/etc/cybershield/explanations.json", os.path.join(os.path.dirname(HERE), "rules", "learn", "explanations.json")]
MAINTENANCE_FILE = "/etc/cybershield/maintenance.json"
MAINTENANCE_MAX_MIN = 240
EXPLANATION_WINDOWS = ("package", "maintenance", "always", "selfcheck", "lab")
SELFCHECK_FILE = "/run/cybershield/decoy-check.json"      # CyberShield's own decoy check: its pid, for 2 minutes at most


def load_explanations(paths=None):
    for p in paths or EXPLANATIONS_PATHS:
        try:
            with open(p, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data.get("explanations"), list):
                return data
        except (OSError, ValueError, AttributeError):
            continue
    return {"explanations": []}


def explanation_problems(data, rule_ids=None):
    problems, seen = [], set()
    for e in data.get("explanations", []):
        eid = e.get("id", "?")
        if not re.fullmatch(r"EXP-[A-Z0-9-]+", str(eid)) or eid in seen:
            problems.append(f"explanation {eid}: id must be EXP-... and unique")
        seen.add(eid)
        for k in ("title", "why", "check"):
            if not (isinstance(e.get(k), str) and e[k].strip()):
                problems.append(f"explanation {eid}: missing {k}")
        if e.get("window") not in EXPLANATION_WINDOWS:
            problems.append(f"explanation {eid}: window must be one of {', '.join(EXPLANATION_WINDOWS)}")
        if e.get("window") == "always" and not (e.get("line_all") or (e.get("line_any") and all(
                str(x).startswith('exe="/') for x in e["line_any"]))):
            problems.append(f"explanation {eid}: an 'always' explanation needs line_all, or line_any of exact exe=\"/...\" "
                            "values (it must be narrow)")
        if not (isinstance(e.get("rules"), list) and e["rules"]):
            problems.append(f"explanation {eid}: rules must be a non-empty list")
        elif rule_ids is not None:
            problems += [f"explanation {eid}: unknown rule {r}" for r in e["rules"] if r not in rule_ids]
        for k in ("line_any", "line_all"):
            if k in e and not (isinstance(e[k], list) and all(isinstance(x, str) and x for x in e[k])):
                problems.append(f"explanation {eid}: {k} must be a list of texts")
    return problems


def maintenance_path(cfg=None):
    return str((cfg or {}).get("maintenance_file") or MAINTENANCE_FILE)


def active_maintenance(cfg=None, now=None):
    """The maintenance window open now ({'start','end','reason','by'}) or None."""
    now = now or time.time()
    try:
        with open(maintenance_path(cfg), "r", encoding="utf-8") as f:
            w = json.load(f)
    except (OSError, ValueError):
        return None
    if isinstance(w, dict) and _utc_epoch(w.get("start")) - 60 <= now <= _utc_epoch(w.get("end")):
        return w
    return None


def set_maintenance(cfg, minutes, reason, now=None):
    """Root: declares a maintenance window (at most 4 h) and records it in the vault. Returns (ok, message)."""
    if os.geteuid() != 0:
        return False, "Declaring a maintenance window needs root: sudo cybershield --maintenance MINUTES --reason TEXT"
    try:
        minutes = int(minutes)
    except (TypeError, ValueError):
        return False, "Give the window in minutes (1-240)."
    reason = sanitize_field(reason or "", 200)
    if not 1 <= minutes <= MAINTENANCE_MAX_MIN:
        return False, f"A maintenance window lasts 1 to {MAINTENANCE_MAX_MIN} minutes."
    if len(reason) < 10:
        return False, "Say what you are going to do (--reason, at least 10 characters): it goes into the audit vault."
    now = now or time.time()
    fmt = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")   # noqa: E731
    w = {"start": fmt(now), "end": fmt(now + minutes * 60), "reason": reason,
         "by": sanitize_field(_acting_user(), 40)}
    path = maintenance_path(cfg)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(w, f)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
    try:
        _append_private(maintenance_history_path(cfg), json.dumps(w) + "\n", 0o600)
    except OSError as e:
        warn(f"maintenance history: {e}")
    append_tamper_evident_log(cfg, 0.0, "MAINTENANCE", "-", f"Maintenance window {w['start']} to {w['end']} by {w['by']}: "
                              f"{reason}", queue=False)
    return True, (f"[OK] Maintenance window open until {w['end']} ({minutes} min): {reason}\n"
                  "Detections that this kind of work explains (see explanations.json) are recorded and marked, not queued.\n"
                  "Close it early with: sudo cybershield --maintenance 0")


def end_maintenance(cfg):
    if os.geteuid() != 0:
        return False, "Closing a maintenance window needs root."
    w = active_maintenance(cfg)
    try:
        os.remove(maintenance_path(cfg))
    except FileNotFoundError:
        return True, "[OK] No maintenance window was open."
    if w:
        try:
            _append_private(maintenance_history_path(cfg), json.dumps(dict(w, end=utc_stamp(), ended_early=True)) + "\n", 0o600)
        except OSError as e:
            warn(f"maintenance history: {e}")
    append_tamper_evident_log(cfg, 0.0, "MAINTENANCE", "-", f"Maintenance window closed early by {sanitize_field(_acting_user(), 40)}"
                              + (f" ({w['reason']})" if w else ""), queue=False)
    return True, "[OK] Maintenance window closed."


def active_selfcheck(now=None, path=None):
    try:
        with open(path or SELFCHECK_FILE, encoding="utf-8") as f:
            chk = json.load(f)
    except (OSError, ValueError):
        return None
    return chk if isinstance(chk, dict) and (now or time.time()) <= float(chk.get("until", 0)) and chk.get("pid") else None


LAB_LATE_SEC = 600          # a lab's own files can still be seen this long after its record (the FIM scans every minute)


def recent_lab(cfg, now=None, path=None):
    """The id of a lab exercise recorded in the vault in the last LAB_LATE_SEC, or None (reads the SIEM export's tail)."""
    now = now or time.time()
    try:
        with open(path or vault_paths(cfg)["siem"], "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - 65536))
            tail = f.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return None
    for line in reversed(tail):
        if '"LAB"' not in line:
            continue
        try:
            r = json.loads(line)
        except ValueError:
            continue
        m = re.search(r"Lab exercise (LAB-\d{8}-\d{6})", str(r.get("title", "")))
        if r.get("severity") == "LAB" and m and 0 <= now - _utc_epoch(r.get("timestamp")) <= LAB_LATE_SEC:
            return m.group(1)
    return None


def explain_detection(cfg, alert, line, now=None, data=None, package=None, maintenance=None):
    """The first explanation that holds for this detection: (explanation, what was seen) or (None, None)."""
    data = data or load_explanations()
    rid, text = alert.get("id"), line or ""
    for e in data.get("explanations", []):
        if rid not in e.get("rules", []):
            continue
        if e.get("line_all") and not all(t in text for t in e["line_all"]):
            continue
        if e.get("line_any") and not any(t in text for t in e["line_any"]):
            continue
        if e["window"] == "package":
            left = package_window_left(now) if package is None else package
            if not left:
                continue
            seen = f"a package or the CyberShield installer wrote its log less than {PACKAGE_WINDOW_SEC // 60} min before"
        elif e["window"] == "selfcheck":
            chk = active_selfcheck(now)
            if not chk or f" pid={chk['pid']} " not in f" {text} ":
                continue
            seen = f"CyberShield's own decoy integrity check (pid {chk['pid']}, started by {chk.get('by', '?')})"
        elif e["window"] == "lab":
            lab = recent_lab(cfg, now)
            if not lab:
                continue
            seen = f"lab exercise {lab} recorded in the vault less than {LAB_LATE_SEC // 60} min before"
        elif e["window"] == "maintenance":
            w = active_maintenance(cfg, now) if maintenance is None else maintenance
            if not w:
                continue
            seen = f"maintenance window by {w.get('by')} until {w.get('end')}: {w.get('reason')}"
        else:
            seen = "the log line matches the expected program"
        return e, seen
    return None, None
