

# --------------------------------------------------------------------------- glossary and lab exercises (teaching)

GLOSSARY_PATHS = ["/etc/cybershield/glossary.json", os.path.join(os.path.dirname(HERE), "rules", "learn", "glossary.json")]


def load_glossary(paths=None):
    """Teaching glossary (rules/learn/glossary.json): term, definition, where it appears in CyberShield, provisions."""
    for p in paths or GLOSSARY_PATHS:
        try:
            with open(p, "r", encoding="utf-8") as f:
                return json.load(f).get("terms", [])
        except (OSError, ValueError, AttributeError):
            continue
    return []


def glossary_text(query="", juris="EU", terms=None):
    """All terms, or those whose name or definition contains `query` (case-insensitive). Not part of the evidence."""
    terms = load_glossary() if terms is None else terms
    q = str(query or "").strip().lower()
    hits = [e for e in terms if not q or q in e["term"].lower() or q in e["definition"].lower()]
    if not hits:
        return f"No glossary term matches {query!r}. cybershield --glossary lists them all."
    out = [f"CYBERSHIELD GLOSSARY ({len(hits)} term{'s' if len(hits) != 1 else ''})", ""]
    for e in sorted(hits, key=lambda e: e["term"].lower()):
        out += [e["term"].upper(), "  " + e["definition"], "  In CyberShield: " + e["in_cybershield"]]
        if e.get("refs"):
            out.append("  See: " + "; ".join(f"{label} ({title})" for label, title, _, _ in related_provisions(e["refs"], juris)))
        out.append("")
    out.append("Teaching notes: not part of the evidence. MIT License | Educational & lab use only (no warranties).")
    return "\n".join(out)


LAB_TIMEOUT_SEC = 120            # wait this long for the detection after the lab command ends
LAB_RECORD_RE = re.compile(r"^(END)\|(cs-[a-z]{3}-\d{3})\|(LAB-\d{8}-\d{6})\|(\d{9,11})\|([A-Za-z0-9 .,:=()_-]{0,120})$")


def lab_cards(cards=None):
    """{rule_id: (title, lab)} for every rule whose teaching card has a lab."""
    cards = load_learn() if cards is None else cards
    titles = {r.get("id"): r.get("title", "") for r in load_sigma_rules("linux")}
    return {rid: (titles.get(rid, card.get("title", "")), card["lab"]) for rid, card in sorted(cards.items())
            if isinstance(card, dict) and isinstance(card.get("lab"), dict) and card["lab"].get("cmd")}


def lab_list(cards=None):
    labs = lab_cards(cards)
    if not labs:
        return "No lab exercises found (rules/learn/linux.json)."
    out = ["Lab exercises: each runs a harmless command that the rule is built to catch, waits for the detection,",
           "undoes what it created and records the exercise in the audit vault. Run as your normal user:",
           "  cybershield --lab RULE", ""]
    for rid, (title, lab) in labs.items():
        out.append(f"  {rid}  {title}{'  (uses sudo)' if 'sudo' in lab['cmd'] else ''}")
    out += ["", "Teaching exercises on your own system only. MIT License | Educational & lab use only (no warranties)."]
    return "\n".join(out)


def _lab_record_cmd(spec):
    return ["sudo", sys.executable, os.path.abspath(__file__), "--lab-record", spec]


def run_lab(rule, cfg, assume_yes=False, timeout=LAB_TIMEOUT_SEC, cards=None, run=subprocess.run, ask=input,
            detections=None, sleep=time.sleep, now=time.time, out=print, window_left=None):
    """Guided lab: shows the command, runs it, waits for `expect` to be detected, always runs the cleanup (also on
    Ctrl+C or an error), records start and end in the vault (through sudo) and closes the exercise's queued alerts as
    benign. Returns the exit code: 0 detected, 1 not detected, 2 not run."""
    if os.geteuid() == 0:
        out("Run the lab as your normal user (it calls sudo where needed): commands with ~ would act on root's home.")
        return 2
    window_left = window_left or package_window_left
    labs = lab_cards(cards)
    if rule not in labs:
        out(f"No lab for {rule!r}.\n\n" + lab_list(cards))
        return 2
    title, lab = labs[rule]
    expect, cleanup = lab.get("expect", rule), lab.get("cleanup", "")
    out(f"LAB {rule}: {title}\n\n  Command:  {lab['cmd']}\n  Cleanup:  {cleanup or '(nothing to undo)'}\n"
        f"  Expected: {expect} within {timeout} s\n\nIt runs on this machine, as you, with sudo where the command says so.")
    if not assume_yes and _ask_safely(ask, "Type RUN to start (anything else cancels): ").strip().upper() != "RUN":
        out("Cancelled; nothing was run.")
        return 2
    sensor = next((r.get("sensor", "") for r in load_sigma_rules("linux") if r["id"] == expect), "")
    left = window_left() if str(sensor).startswith("CyberShield") else 0      # only the file monitor uses that window
    if left:
        out(f"\nA package or CyberShield installation ran in the last {PACKAGE_WINDOW_SEC // 60} minutes. Until {left} s from now, "
            "file changes are attributed to it (context=package-manager) and rules such as this one ignore them, so the "
            "exercise would not be detected. Waiting (Ctrl+C cancels; nothing has run yet)...")
        try:
            while left:
                sleep(min(left, 10))
                left = window_left()
        except KeyboardInterrupt:
            out("Cancelled; nothing was run.")
            return 2
    t0 = int(now())
    lab_id = time.strftime("LAB-%Y%m%d-%H%M%S", time.gmtime(t0))
    # One vault record at the end (start time, result, cleanup): a sudo call before the command would itself trigger
    # the sudo rule and could be mistaken for the exercise's detection.
    detected_after, cleanup_state, rec = None, "none", None
    detections = detections or (lambda: recent_detections(cfg, hours=1))
    try:
        out(f"\n[{lab_id}] Running the command...")
        r = run(["bash", "-c", lab["cmd"]], check=False)
        if getattr(r, "returncode", 1) != 0:
            out(f"[WARN] The command ended with code {r.returncode}; the rule may still fire.")
        out(f"Waiting for {expect} (the daemon reads new events every few seconds)...")
        deadline = now() + timeout
        while now() < deadline:
            hit = next((d for d in detections() if d.get("rule_id") == expect and _utc_epoch(d.get("timestamp")) >= t0 - 1), None)
            if hit:
                detected_after = max(0, _utc_epoch(hit["timestamp"]) - t0)
                out(f"[OK] DETECTED: {expect} at {hit['timestamp']} ({detected_after} s after the start), "
                    f"score {hit.get('cvss', '?')}: {hit.get('title', '')}")
                break
            sleep(3)
        else:
            out(f"[!!] NOT DETECTED within {timeout} s. Check: cybershield --doctor; cybershield --explain {expect}")
    except KeyboardInterrupt:
        out("\nInterrupted: undoing the exercise...")
    finally:
        if cleanup:
            c = run(["bash", "-c", cleanup], check=False)
            cleanup_state = "OK" if getattr(c, "returncode", 1) == 0 else "FAILED"
            out(f"Cleanup: {cleanup_state}" + ("" if cleanup_state == "OK" else f" — undo it by hand: {cleanup}"))
            sleep(6)                                     # let the daemon see the cleanup, so its alerts are closed too
        result = f"detected after {detected_after} s" if detected_after is not None else "not detected"
        out("Recording the exercise in the audit vault (sudo)...")
        rec = run(_lab_record_cmd(f"END|{rule}|{lab_id}|{t0}|result={result} cleanup={cleanup_state}"), check=False,
                  stdout=subprocess.PIPE, text=True)
    if getattr(rec, "returncode", 1) == 0:
        out((getattr(rec, "stdout", "") or f"Lab {lab_id} recorded.").strip())
    else:
        out(f"\n[WARN] Exercise {lab_id} not recorded (sudo refused): close its alerts by hand with --close N --verdict benign.")
    out("Teaching exercise, not an incident. Lesson: cybershield --lesson " + rule)
    if detected_after is not None:
        mark_progress(rule, "lab", utc_stamp())
    return 0 if detected_after is not None else 1


def _utc_epoch(ts):
    try:
        return int(datetime.strptime(str(ts), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
    except ValueError:
        return 0


def lab_record(cfg, spec, settle=5, sleep=time.sleep):
    """Root, called by run_lab through sudo: records the start or end of an exercise in the vault; at the end, closes
    the alerts of the expected rule queued since the start as benign, with the exercise id in the note."""
    if os.geteuid() != 0:
        return False, "Recording a lab exercise needs root."
    m = LAB_RECORD_RE.match(str(spec))
    if not m:
        return False, "Invalid lab record."
    rule, lab_id, t0, detail = m.group(2), m.group(3), int(m.group(4)), m.group(5)
    started = iso_utc(datetime.fromtimestamp(t0, timezone.utc))
    append_tamper_evident_log(cfg, 0.0, "LAB", "-", f"Lab exercise {lab_id} (started {started}) {rule}"
                              + (f" {detail}" if detail else "") + f" by {sanitize_field(_acting_user(), 40)}", queue=False)
    sleep(settle)                                        # the sudo running this record is detected a moment later
    closed = 0
    states = alert_states(cfg)
    for a in all_alerts(cfg):
        # its rule, the sudo of this record, and any rule that saw the exercise's own files (named cs-lab)
        ours = a.get("id") == rule or any("--lab-record" in str(v) or "cs-lab" in str(v) for v in a.values())
        if (ours and _utc_epoch(a.get("timestamp")) >= t0 - 1
                and states.get(a.get("entry_digest"), {"state": "new"})["state"] != "closed"):
            ok, _ = triage_alert(cfg, a["entry_digest"], "close", "benign", f"lab exercise {lab_id}")
            closed += ok
    return True, f"Lab {lab_id} recorded" + (f"; {closed} alert(s) closed as benign." if closed else ".")
