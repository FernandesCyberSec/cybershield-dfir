

# --------------------------------------------------------------------------- prove it: purple team on your own computer (v5.3)
# A rule that has never fired on this computer is a promise, not a detection. Prove-it runs the harmless lab exercise of
# every rule that has one, one after the other, and keeps the result as evidence: each exercise ends with a LAB record in
# the audit vault (chained, sealed, in the SIEM export), so a proof cannot be added later by editing a file. The ATT&CK
# map of this computer then colours each technique by what was shown here, not by what the rules promise.

PROOF_MAX_DAYS = 90
LAB_RESULT_RE = re.compile(r"Lab exercise (LAB-\d{8}-\d{6}) \(started (\S+)\) (cs-[a-z]{3}-\d{3}) "
                           r"result=(?:detected after (\d+) s|(not detected)) cleanup=(\S+)")
MAP_COLOURS = {"proven": "#2e7d32", "ready": "#f9a825", "blind": "#c62828"}
MAP_LABELS = {"proven": f"Proven on this computer (an exercise was detected in the last {PROOF_MAX_DAYS} days)",
              "ready": "Sensor in place, not proven here yet (or the proof is older than "
                       f"{PROOF_MAX_DAYS} days)",
              "blind": "Blind here: the sensor is missing, or the last exercise was not detected"}


def detection_proofs(cfg, now=None, path=None):
    """{rule: latest proof} from the LAB records of the SIEM export: {lab_id, started, detected, seconds, cleanup, age_days}."""
    now = now or time.time()
    out = {}
    try:
        with open(path or vault_paths(cfg)["siem"], "r", encoding="utf-8") as f:
            for line in f:
                if '"LAB"' not in line:
                    continue
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                m = LAB_RESULT_RE.search(str(r.get("title", "")))
                if r.get("severity") != "LAB" or not m:
                    continue
                lab_id, started, secs, missed, cleanup = m.group(1), m.group(2), m.group(4), m.group(5), m.group(6)
                ts = _utc_epoch(started) or _utc_epoch(r.get("timestamp"))
                prev = out.get(m.group(3))
                if prev and prev["_ts"] > ts:
                    continue
                out[m.group(3)] = {"lab_id": lab_id, "started": started, "detected": not missed,
                                   "seconds": int(secs) if secs else None, "cleanup": cleanup,
                                   "age_days": max(0, int((now - ts) // 86400)), "_ts": ts}
    except OSError:
        pass
    return out


def proofs_text(cfg, cards=None, proofs=None, now=None):
    labs = lab_cards(cards)
    proofs = detection_proofs(cfg, now) if proofs is None else proofs
    out = ["DETECTION PROOFS ON THIS COMPUTER (from the LAB records of the audit vault)", ""]
    for rid, (title, _lab) in labs.items():
        p = proofs.get(rid)
        if not p:
            state = "never tested"
        elif not p["detected"]:
            state = f"NOT DETECTED on {p['started'][:10]} ({p['lab_id']})"
        else:
            state = (f"proven {p['started'][:10]}, {p['seconds']} s" + (" (stale: test again)" if p["age_days"] > PROOF_MAX_DAYS else ""))
        out.append(f"  {rid}  {state:<44} {title}")
    tested = [r for r in labs if r in proofs]
    ok = [r for r in tested if proofs[r]["detected"] and proofs[r]["age_days"] <= PROOF_MAX_DAYS]
    out += ["", f"{len(ok)} of {len(labs)} rules with a lab are proven here (last {PROOF_MAX_DAYS} days). "
            "Run them all: cybershield --prove-it   |   map: cybershield --attack-map",
            "Rules without a lab (accounts with root ids, Suricata, OpenSnitch, sandbox kills...) are proven in a disposable VM: "
            "emulation/run_emulation.py.",
            "Teaching exercises on your own system only. MIT License | Educational & lab use only (no warranties)."]
    return "\n".join(out)


def _ask_safely(ask, prompt):
    """The answer, or "" when there is no terminal to ask (stdin closed): nothing runs without a typed yes."""
    try:
        return ask(prompt)
    except (EOFError, KeyboardInterrupt):
        return ""


def prove_it(cfg, rules=None, network=False, assume_yes=False, cards=None, run_one=None, ask=input, out=print):
    """Runs the lab exercise of every rule (or of the given ones) in turn, as the normal user. Each exercise is recorded
    in the vault by run_lab; returns 0 when every exercise run was detected, 1 otherwise, 2 when nothing was run."""
    if os.geteuid() == 0:
        out("Run it as your normal user (each exercise calls sudo where needed): commands with ~ would act on root's home.")
        return 2
    labs = lab_cards(cards)
    if rules:
        unknown = [r for r in rules if r not in labs]
        if unknown:
            out(f"No lab for: {', '.join(unknown)}.\n\n" + lab_list(cards))
            return 2
        chosen = list(dict.fromkeys(rules))
    else:
        chosen = [r for r in labs if network or not labs[r][1].get("network")]
    skipped = [] if rules else [r for r in labs if r not in chosen and labs[r][1].get("network")]
    n = len(chosen)
    out(f"PROVE IT: {n} harmless exercise{'s, one after the other' if n != 1 else ''}. Each runs a command the rule is built to catch, "
        "waits for the detection (up to 2 min), undoes what it created and records the result in the audit vault; "
        "its alerts are closed as benign with the exercise id.\n")
    for rid in chosen:
        title, lab = labs[rid]
        out(f"  {rid}  {title}\n           {lab['cmd']}" + (f"\n           undo: {lab['cleanup']}" if lab.get("cleanup") else ""))
    if skipped:
        out(f"\nLeft out (they contact the internet; add --network): {', '.join(skipped)}")
    mins = max(1, round(n * 0.8))
    out(f"\nIt takes about {mins} minute{'s' if mins != 1 else ''} (up to {2 * n} if detections are slow); sudo asks for your password when it no longer remembers it. Only the alerts "
        "of the rule being exercised, raised during its exercise, are closed: anything else raised meanwhile stays open.")
    if not assume_yes and _ask_safely(ask, "Type RUN to start (anything else cancels): ").strip().upper() != "RUN":
        out("Cancelled; nothing was run.")
        return 2
    run_one = run_one or (lambda rid: run_lab(rid, cfg, assume_yes=True, cards=cards, out=out))
    results = {}
    try:
        for i, rid in enumerate(chosen, 1):
            out(f"\n===== [{i}/{len(chosen)}] {rid} =====")
            results[rid] = run_one(rid)
    except KeyboardInterrupt:
        out("\nStopped; the exercise in progress has been undone.")
    proven = [r for r in chosen if results.get(r) == 0]
    missed = [r for r in chosen if results.get(r) == 1]
    notrun = [r for r in chosen if results.get(r) not in (0, 1)]
    out(f"\nRESULT: {len(proven)} proven, {len(missed)} not detected, {len(notrun)} not run.")
    for r in missed:
        out(f"  NOT DETECTED {r}: a blind spot until fixed. Check: sudo cybershield --doctor; cybershield --explain {r}")
    for r in notrun:
        out(f"  not run {r}: cybershield --lab {r}")
    out("Proofs: cybershield --proofs   |   this computer's ATT&CK map: sudo cybershield --attack-map")
    if not results:
        return 2
    return 0 if not missed and not notrun else 1


def _sensor_context(runner):
    active = lambda unit: (runner(["systemctl", "is-active", unit]) or "").strip() == "active"   # noqa: E731
    audit_rules = runner(["auditctl", "-l"]) or ""
    status = runner(["auditctl", "-s"]) or ""
    return {"audit_rules": audit_rules, "auditd": "enabled 1" in status or "enabled 2" in status or active("auditd"),
            "audit_known": bool(audit_rules.strip()) or os.geteuid() == 0,
            "suricata": active("suricata"), "opensnitch": active("opensnitch"), "daemon": active("cybershield-dfir"),
            "doctor": active("cybershield-doctor.timer"), "authlog": os.path.exists("/var/log/auth.log")}


def sensor_state(rule, ctx):
    """(present: True/False/None, what) for the sensor a rule reads, on this computer."""
    sensor = str(rule.get("sensor", ""))
    keys = sorted(set(re.findall(r"\bcs_[a-z]+\b", sensor + json.dumps(rule.get("keyword_groups", [])))))
    if "Suricata" in sensor:
        return ctx["suricata"], "Suricata"
    if "OpenSnitch" in sensor:
        return ctx["opensnitch"], "OpenSnitch"
    if "daily check" in sensor:
        return ctx["daemon"] and ctx["doctor"], "cybershield-doctor.timer"
    if "auditd" in sensor and not sensor.startswith("CyberShield"):
        if keys:
            if not ctx["audit_known"]:
                return None, f"audit rule {keys[0]} (run with sudo to check)"
            return all(k in ctx["audit_rules"] for k in keys), "audit rule " + ", ".join(keys)
        return ctx["auditd"], "auditd"
    if "auth log" in sensor:
        return ctx["authlog"], "/var/log/auth.log"
    if sensor.startswith("CyberShield"):
        if keys and ctx["audit_known"] and not all(k in ctx["audit_rules"] for k in keys):
            return False, "audit rule " + ", ".join(keys)
        return ctx["daemon"], "the CyberShield service"
    return None, sensor or "unknown sensor"


def attack_map(cfg, rules=None, proofs=None, runner=None, now=None, fired=None):
    """(rows, layer): every Linux rule with its state on this computer, and an ATT&CK Navigator layer coloured by it.
    Proven means an exercise recorded in the vault was detected, or the rule fired on a real event, in the last 90 days."""
    rules = load_sigma_rules("linux") if rules is None else rules
    proofs = detection_proofs(cfg, now) if proofs is None else proofs
    if fired is None:
        fired = {}
        for d in recent_detections(cfg, hours=PROOF_MAX_DAYS * 24, now=now):
            if str(d.get("timestamp", "")) > fired.get(d["rule_id"], ""):
                fired[d["rule_id"]] = str(d.get("timestamp", ""))
    ctx = _sensor_context(runner or command_output)
    rows = []
    for r in rules:
        if r.get("correlation_of"):
            continue
        present, what = sensor_state(r, ctx)
        p = proofs.get(r["id"])
        if p and not p["detected"]:
            state, why = "blind", f"last exercise {p['lab_id']} was not detected"
        elif present is False:
            state, why = "blind", f"missing here: {what}"
        elif p and p["age_days"] <= PROOF_MAX_DAYS:
            state, why = "proven", f"exercise {p['lab_id']} detected in {p['seconds']} s"
        elif fired.get(r["id"]):
            state, why = "proven", f"fired on a real event on {fired[r['id']][:10]}"
        else:
            state = "ready"
            why = (f"proof is {p['age_days']} days old" if p else
                   ("sensor not checked: " + what if present is None else f"{what} in place, never exercised here"))
        tech = str(r.get("mitre", "")).split(" ")[0]
        rows.append({"rule": r["id"], "title": r.get("title", ""), "technique": tech if re.match(r"^T\d{4}", tech) else "",
                     "state": state, "why": why})
    order = {"blind": 0, "ready": 1, "proven": 2}
    techs = {}
    for row in rows:
        if row["technique"]:
            techs.setdefault(row["technique"], []).append(row)
    entries = []
    for tech, rs in sorted(techs.items()):
        best = max(rs, key=lambda x: order[x["state"]])["state"]
        entries.append({"techniqueID": tech, "score": order[best] + 1, "color": MAP_COLOURS[best], "enabled": True,
                        "comment": "; ".join(f"{x['rule']} {x['state']}: {x['why']}" for x in rs),
                        "metadata": [{"name": "state", "value": best}], "showSubtechniques": False})
    host = sanitize_field(os.uname().nodename, 64)
    layer = {"name": f"CyberShield on {host} ({utc_stamp()[:10]})", "versions": {"attack": "20", "navigator": "5.3.2", "layer": "4.5"},
             "domain": "enterprise-attack",
             "description": "What CyberShield detects on this computer: green proven here by an exercise recorded in the audit vault, "
                            "amber sensor in place but not proven here, red blind. Generated by cybershield --attack-map.",
             "filters": {"platforms": ["Linux"]}, "layout": {"layout": "side", "showID": True, "showName": True},
             "techniques": entries, "gradient": {"colors": ["#ffffff", "#2e7d32"], "minValue": 0, "maxValue": 3},
             "legendItems": [{"label": MAP_LABELS[k], "color": MAP_COLOURS[k]} for k in ("proven", "ready", "blind")],
             "metadata": [{"name": "source", "value": "https://github.com/FernandesCyberSec/cybershield-dfir"}]}
    return rows, layer


def attack_map_text(rows, path=None, labs=None):
    labs = lab_cards() if labs is None else labs
    count = {k: sum(1 for r in rows if r["state"] == k) for k in ("proven", "ready", "blind")}
    out = ["THIS COMPUTER'S ATT&CK MAP (rules by what was shown here, not by what they promise)", "",
           f"  green  proven {count['proven']:>3}   amber  ready, not proven {count['ready']:>3}   red  blind {count['blind']:>3}", ""]
    for state, head in (("blind", "RED: blind here"), ("ready", "AMBER: sensor in place, not proven here"),
                        ("proven", "GREEN: proven here")):
        sel = [r for r in rows if r["state"] == state]
        if not sel:
            continue
        out.append(head)
        for r in sel:
            nxt = ""
            if state != "proven":
                nxt = (f"  -> cybershield --lab {r['rule']}" if r["rule"] in labs
                       else "  -> no safe exercise here: a real event or a disposable VM (emulation/run_emulation.py)")
                if state == "blind" and r["why"].startswith("missing here"):
                    nxt = "  -> install or start it (sudo cybershield --doctor)"
            out.append(f"  {r['rule']}  {r['technique'] or '-':<10} {r['title'][:52]:<52} {r['why']}{nxt}")
        out.append("")
    if path:
        out.append(f"Navigator layer written: {path} (open https://mitre-attack.github.io/attack-navigator/ > Open Existing Layer > "
                   "Upload from local)")
    out.append("A green cell means this exercise was caught here, not that every variant of the technique is. "
               "MIT License | Educational & lab use only (no warranties).")
    return "\n".join(out)


def write_attack_map(cfg, path=None, runner=None):
    rows, layer = attack_map(cfg, runner=runner)
    path = path or os.path.abspath(f"cybershield-attack-map-{sanitize_field(os.uname().nodename, 64)}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(layer, f, indent=1)
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if os.geteuid() == 0 and uid and gid and uid.isdigit() and gid.isdigit():
        try:
            os.chown(path, int(uid), int(gid))           # the person who asked owns the file, not root
        except OSError:
            pass
    return rows, path


def queue_lines(alerts, states, show_closed=False):
    """The --list lines, numbered as --close/--ack expect (1 = newest); closed alerts are hidden unless asked."""
    out, hidden = [], 0
    for i, al in enumerate(alerts, 1):
        st = states.get(al.get("entry_digest"), {"state": "new", "verdict": None})
        if st["state"] == "closed" and not show_closed:
            hidden += 1
            continue
        state = st["state"] + (f"/{st['verdict']}" if st.get("verdict") else "")
        out.append(f"{i:>3}  {al.get('timestamp', '?')}  {severity_band(al.get('cvss'))[0]:<8} {al.get('cvss', '?'):>4}  "
                   f"{state:<15} {al.get('id', '?'):<12} {al.get('title', '')}")
    return out, hidden
