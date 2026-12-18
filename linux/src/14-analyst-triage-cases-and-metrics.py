

# --------------------------------------------------------------------------- analyst triage, cases and metrics
#
# Every analyst action (acknowledge, close with a verdict, reopen) is a chained entry in the audit vault, so the history
# of a case cannot be rewritten; cybershield-triage.jsonl is the group-readable index the CLI and console read.

VERDICTS = {"tp": "true positive", "fp": "false positive", "benign": "benign (authorised activity)",
            "undetermined": "undetermined (the evidence does not decide it)"}
TRIAGE_ACTIONS = ("ack", "close", "reopen")
INCIDENT_GAP_SEC = 30 * 60      # alerts on the same host and subject within 30 min form one incident


def triage_path(cfg):
    return os.path.join(vault_paths(cfg)["dir"], "cybershield-triage.jsonl")


def _parse_ts(ts):
    try:
        return datetime.strptime(str(ts)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def all_alerts(cfg):
    """Every queued alert, oldest first."""
    try:
        with open(vault_paths(cfg)["alerts"], "r", encoding="utf-8") as f:
            out = []
            for line in f:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
            return out
    except FileNotFoundError:
        return []


def read_triage(cfg):
    try:
        with open(triage_path(cfg), "r", encoding="utf-8") as f:
            return [json.loads(l) for l in f if l.strip()]
    except FileNotFoundError:
        return []


def alert_states(cfg, triage=None):
    """{alert entry_digest: {"state": new|acknowledged|closed, "verdict", "ack_ts", "close_ts", "by", "notes": [...]}}"""
    states = {}
    for ev in triage if triage is not None else read_triage(cfg):
        st = states.setdefault(ev.get("target"), {"state": "new", "verdict": None, "ack_ts": None, "close_ts": None,
                                                  "by": None, "notes": []})
        action = ev.get("action")
        if action == "ack":
            st.update(state="acknowledged", ack_ts=st["ack_ts"] or ev.get("timestamp"), by=ev.get("by"))
        elif action == "close":
            st.update(state="closed", verdict=ev.get("verdict"), close_ts=ev.get("timestamp"), by=ev.get("by"))
            st["ack_ts"] = st["ack_ts"] or ev.get("timestamp")
        elif action == "reopen":
            st.update(state="acknowledged", verdict=None, close_ts=None, by=ev.get("by"))
        if ev.get("note"):
            st["notes"].append(f"{ev.get('timestamp')} {ev.get('by')}: {ev.get('note')}")
    return states


def resolve_alert(cfg, ref):
    """An alert by its --list number (1 = newest) or by the start of its digest (at least 8 hex characters)."""
    alerts = all_alerts(cfg)
    ref = str(ref).strip()
    if ref.isdigit() and len(ref) < 8:            # list numbers; 8+ characters are a digest prefix (it may be all digits)
        n = int(ref)
        if 1 <= n <= len(alerts):
            return alerts[-n], None
        return None, f"There is no alert number {n} (the queue has {len(alerts)})."
    if not re.fullmatch(r"[0-9a-f]{8,64}", ref):
        return None, "Give the alert number from --list or at least 8 hex characters of its digest."
    hits = [a for a in alerts if str(a.get("entry_digest", "")).startswith(ref)]
    if len(hits) != 1:
        return None, f"{len(hits)} alerts match '{ref}'; give more characters."
    return hits[0], None


def _proctitle_text(line):
    m = re.search(r"\bproctitle=(\S+)", line)
    if not m or not re.fullmatch(r"[0-9A-Fa-f]+", m.group(1)) or len(m.group(1)) % 2:
        return ""
    return " ".join(a for a in bytes.fromhex(m.group(1)).decode("utf-8", "replace").split("\x00") if a)


def alert_evidence_text(cfg, ref, key=None):
    """The raw records an alert rests on, checked three ways: their SHA-256 now, the SHA-256 sealed in the alert's vault
    entry (chained with HMAC and mirrored), and that entry's place in the chain. (ok, text)"""
    alert, err = resolve_alert(cfg, ref)
    if err:
        return False, err
    recs = alert_evidence_records(alert)
    stored = str(alert.get("evidence_sha256") or "")
    out = [f"EVIDENCE — alert {str(alert.get('entry_digest', ''))[:12]} ({alert.get('id')}) {alert.get('timestamp', '')}",
           f"{alert.get('title', '')}", ""]
    if not stored:
        out += ["No sealed evidence: this alert was recorded before v5.7.0, which kept only summary fields.",
                "What is left: " + (str(alert.get("evidence") or alert.get("details") or "nothing")[:600])]
        return True, "\n".join(out)
    now = evidence_digest(recs)
    ok = now == stored
    out.append(f"[{'OK' if ok else 'TAMPER'}] Records now: sha256 {now[:16]}…  sealed: {stored[:16]}…")
    kstat = "ok"
    if key is None:
        key, kstat = load_vault_key(cfg)          # 'absent': an unkeyed chain (SHA-256 only), still checked
    if kstat == "denied":
        out.append("[INFO] Run with sudo to check the seal against the chained vault entry.")
    else:
        entry = next((l for l in _read_vault_lines(vault_paths(cfg)["log"])
                      if chain_digest(l, key) == alert.get("entry_digest")), None)
        if entry is None:
            ok = False
            out.append("[TAMPER] No vault entry has this alert's digest.")
        elif f"[EVIDENCE:sha256:{stored}]" not in entry:
            ok = False
            out.append("[TAMPER] The vault entry does not carry this evidence digest.")
        else:
            out.append("[VERIFIED] The vault entry (HMAC-chained, mirrored) carries this evidence digest.")
    out += ["", f"RECORDS ({len(recs)}), as written by the sensor:"]
    for i, r in enumerate(recs, 1):
        out.append(f"  {i:>2}. {r}")
        cmd = _proctitle_text(r)
        if cmd:
            out.append(f"      command line: {cmd[:300]}")
    out += ["", "Why it matters: ISO/IEC 27037:2012 6.8 and RFC 3227 section 2.1 (order of volatility) ask to collect the most volatile evidence first;",
            "auditd rotates its logs, so the records are copied when the alert fires and their hash is sealed in the vault",
            "(ISO/IEC 27037:2012, preservation of digital evidence)."]
    return ok, "\n".join(out)


def _acting_user():
    if os.environ.get("SUDO_USER"):
        return os.environ["SUDO_USER"]
    uid = os.environ.get("PKEXEC_UID")
    if uid and uid.isdigit():
        try:
            import pwd
            return pwd.getpwuid(int(uid)).pw_name
        except (KeyError, ImportError):
            return f"uid {uid}"
    return getpass.getuser()


def close_rule_alerts(cfg, rid, verdict, note, before=None):
    """Root: closes every open alert of one rule (optionally only those up to a time), each recorded in the vault as
    its own triage entry with the same note. For a burst with one known cause; never a way around reading them."""
    if os.geteuid() != 0:
        return False, f"Recording triage needs root: sudo cybershield --close-rule {rid} --verdict {verdict or 'benign'} --note '...'"
    if verdict not in VERDICTS:
        return False, "Closing needs a verdict: --verdict tp | fp | benign | undetermined."
    if len(str(note or "").strip()) < 15:
        return False, "Write why they are all the same (--note, at least 15 characters): it is the record of your decision."
    limit = _utc_epoch(before) if before else None
    if before and not limit:
        return False, "--before is a UTC time like 2026-12-10T12:00:00Z."
    states = alert_states(cfg)
    todo = [a for a in all_alerts(cfg) if a.get("id") == rid and states.get(a.get("entry_digest"), {"state": "new"})["state"] != "closed"
            and (limit is None or _utc_epoch(a.get("timestamp")) <= limit)]
    done = 0
    for a in todo:
        ok, _ = triage_alert(cfg, a["entry_digest"], "close", verdict, note)
        done += 1 if ok else 0
    if not todo:
        return True, f"[OK] No open {rid} alert in the queue" + (f" up to {before}" if before else "") + ": nothing recorded."
    return True, (f"[OK] Closed {done} of {len(todo)} open {rid} alert(s) as {VERDICTS[verdict]}" + (f" up to {before}" if before else "")
                  + f", each recorded in the audit vault with the note: {sanitize_field(note, 120)}")


def triage_alert(cfg, ref, action, verdict=None, note=""):
    """Root: records an analyst action on an alert in the vault and in the triage index. Returns (ok, message)."""
    if action not in TRIAGE_ACTIONS:
        return False, f"Unknown action {action!r}."
    if os.geteuid() != 0:
        return False, f"Recording triage needs root: sudo cybershield --{action} {ref}"
    alert, err = resolve_alert(cfg, ref)
    if err:
        return False, err
    target = alert["entry_digest"]
    state = alert_states(cfg).get(target, {"state": "new"})["state"]
    if action == "ack" and state != "new":
        return False, f"Alert {target[:12]} is already {state}."
    if action == "close":
        if verdict not in VERDICTS:
            return False, "Closing needs a verdict: --verdict tp | fp | benign | undetermined."
        if state == "closed":
            return False, f"Alert {target[:12]} is already closed; use --reopen first."
    if action == "reopen" and state != "closed":
        return False, f"Alert {target[:12]} is not closed."
    who = sanitize_field(_acting_user(), 40)
    note = sanitize_field(note or "", 400)
    title = (f"Triage {action} {target[:16]} ({alert.get('id')}) by {who}" + (f" verdict={verdict}" if verdict else "")
             + (f": {note}" if note else ""))
    # No rule_id in the SIEM record: a triage record must never re-trigger the rule of the alert it closes.
    entry = append_tamper_evident_log(cfg, 0.0, "TRIAGE", "-", title, alert=None, queue=False)
    key, _ = load_vault_key(cfg)
    record = {"timestamp": entry[1:entry.index("]")], "target": target, "rule_id": alert.get("id"), "action": action,
              "verdict": verdict, "note": note, "by": who, "vault_entry": chain_digest(entry, key)}
    path = triage_path(cfg)
    new = not os.path.exists(path)
    _append_private(path, json.dumps(record) + "\n")
    if new:
        try:
            shutil.chown(path, "root", "cybershield")
        except (LookupError, OSError):
            pass
    done = {"ack": "acknowledged", "close": f"closed as {VERDICTS.get(verdict, '')}", "reopen": "reopened"}[action]
    hint = ""
    if action == "close" and verdict == "fp":
        vals = alert_values(alert)
        match = next((vals[k] for k in ("path", "exe", "ip", "user") if vals.get(k)), "")
        hint = (f"\nIf this activity is legitimate and will recur, add a time-limited exception instead of closing it every time"
                f"{'' if match else ' (choose a text of the log line that identifies it)'}:"
                f"\n  sudo cybershield --except {alert.get('id')} --match {shlex.quote(match) if match else 'TEXT'} "
                f"--reason {shlex.quote(note) if note and len(note) >= 10 else 'WHY'} --days 30")
    return True, f"[OK] Alert {target[:12]} ({alert.get('id')}) {done}; recorded in the audit vault." + hint


def build_incidents(alerts, states):
    """Groups alerts into incidents: same host and same subject (first IP, else target account, else rule) with no more
    than 30 minutes between consecutive alerts. Returns newest first."""
    incidents, open_by_key = [], {}
    for al in alerts:
        iocs = extract_iocs(al.get("details", ""))
        subject = (iocs["ips"] or iocs["users"] or [al.get("id", "?")])[0]
        key = (al.get("host"), subject)
        ts = _parse_ts(al.get("timestamp"))
        inc = open_by_key.get(key)
        if inc is None or ts is None or inc["last_dt"] is None or (ts - inc["last_dt"]).total_seconds() > INCIDENT_GAP_SEC:
            inc = {"id": f"INC-{str(al.get('timestamp', ''))[:10].replace('-', '')}-{str(al.get('entry_digest', ''))[:6]}",
                   "host": al.get("host"), "subject": subject, "first": al.get("timestamp"), "alerts": []}
            incidents.append(inc)
            open_by_key[key] = inc
        inc["alerts"].append(al)
        inc["last"], inc["last_dt"] = al.get("timestamp"), ts
    for inc in incidents:
        sts = [states.get(a.get("entry_digest"), {"state": "new"})["state"] for a in inc["alerts"]]
        inc["state"] = "closed" if all(s == "closed" for s in sts) else "new" if all(s == "new" for s in sts) else "in progress"
        inc["max_score"] = max(_score(a) for a in inc["alerts"])
        inc["rules"] = sorted({str(a.get("id")) for a in inc["alerts"]})
    return list(reversed(incidents))


def sla_minutes(text):
    m = re.match(r"\s*(\d+(?:\.\d+)?)\s*(min|h|d)", str(text or ""))
    if not m:
        return None
    return float(m.group(1)) * {"min": 1, "h": 60, "d": 1440}[m.group(2)]


def _fmt_minutes(values):
    if not values:
        return "—"
    values = sorted(values)
    median = values[len(values) // 2] if len(values) % 2 else (values[len(values) // 2 - 1] + values[len(values) // 2]) / 2
    return f"{median:.0f} min"


def triage_metrics(alerts, states, now=None):
    """Per rule: alerts, open, closed, verdicts, false-positive rate, median time to acknowledge (MTTA) and to close
    (MTTR), and SLA breaches (acknowledged after the rule's SLA, or still unacknowledged beyond it)."""
    now = now or datetime.now(timezone.utc)
    per = {}
    for al in alerts:
        rid = str(al.get("id", "?"))
        m = per.setdefault(rid, {"alerts": 0, "open": 0, "closed": 0, "tp": 0, "fp": 0, "benign": 0, "tta": [], "ttr": [], "sla_breach": 0})
        st = states.get(al.get("entry_digest"), {"state": "new"})
        t0 = _parse_ts(al.get("timestamp"))
        m["alerts"] += 1
        if st["state"] == "closed":
            m["closed"] += 1
            m[st.get("verdict") or "tp"] = m.get(st.get("verdict") or "tp", 0) + 1
        else:
            m["open"] += 1
        ack = _parse_ts(st.get("ack_ts")) if st.get("ack_ts") else None
        close = _parse_ts(st.get("close_ts")) if st.get("close_ts") else None
        if t0 and ack:
            m["tta"].append((ack - t0).total_seconds() / 60)
        if t0 and close:
            m["ttr"].append((close - t0).total_seconds() / 60)
        sla = sla_minutes(al.get("sla"))
        if sla is not None and t0:
            waited = ((ack or now) - t0).total_seconds() / 60
            if waited > sla:
                m["sla_breach"] += 1
    return per


RECORD_SEVERITIES = {"TRIAGE", "SEALED", "ACCEPTED", "CONTAINED", "CONFIG", "LAB", "RESPONSE"}


def all_detections_report(cfg, limit=10):
    """Every detection (also below the queue threshold), from the group-readable SIEM export, newest first."""
    with open(vault_paths(cfg)["siem"], "r", encoding="utf-8") as f:
        rows = deque((r for r in (json.loads(l) for l in f if l.strip()) if r.get("rule_id") and r.get("severity") not in RECORD_SEVERITIES),
                     maxlen=max(1, limit))
    if not rows:
        return "No detections recorded yet."
    lines = [f"Every detection (queue threshold: {cfg.get('min_cvss', 0.0)}), newest first:"]
    for r in reversed(rows):
        lines.append(f"     {r.get('timestamp', '?')}  {severity_band(r.get('cvss'))[0]:<8} {r.get('cvss', '?'):>4}  {r.get('rule_id', '?'):<12} {r.get('title', '')}")
    return "\n".join(lines)
