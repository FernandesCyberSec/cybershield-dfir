

# --------------------------------------------------------------------------- analyst questions and levels (v5.1)
# The questions a SOC analyst works through, in the order of the work (understand, analyse, act, learn), each answered
# from this alert's own data. Levels follow how people learn (worked examples for beginners, then fading: the help is
# withdrawn as you close cases; the expertise-reversal effect is why experts get less). Nothing is graded: no quiz.

LEARN_LEVELS = ("beginner", "practitioner", "expert")
TACTIC_ORDER = ("TA0043", "TA0042", "TA0001", "TA0002", "TA0003", "TA0004", "TA0005", "TA0112", "TA0006", "TA0007",
                "TA0008", "TA0009", "TA0011", "TA0010", "TA0040")
# question key -> (section, title, lowest level that shows it)
ANALYST_QUESTIONS = (
    ("chain", "understand", "WHERE IS THIS IN THE ATTACK CHAIN?", "practitioner"),
    ("else", "analyse", "WHAT ELSE COULD EXPLAIN IT?", "beginner"),
    ("before", "analyse", "HAS THIS HAPPENED BEFORE HERE?", "practitioner"),
    ("confidence", "analyse", "HOW CONFIDENT AM I, AND WHY?", "practitioner"),
    ("scope", "analyse", "WHAT IS THE SCOPE?", "practitioner"),
    ("mind", "analyse", "WHAT WOULD CHANGE MY MIND?", "expert"),
    ("blind", "analyse", "WHAT CAN'T I SEE?", "expert"),
    ("dont", "act", "WHAT NOT TO DO?", "beginner"),
    ("first", "act", "WHAT EVIDENCE FIRST?", "practitioner"),
    ("escalate", "act", "WHEN TO ESCALATE, AND TO WHOM?", "beginner"),
    ("obligations", "act", "WHICH OBLIGATIONS APPLY?", "expert"),
    ("wrong", "act", "WHAT IS THE COST OF BEING WRONG?", "expert"),
    ("prevent", "learn", "HOW DO I PREVENT IT?", "beginner"),
    ("earlier", "learn", "HOW WOULD I DETECT IT EARLIER?", "expert"),
    ("aar", "learn", "AFTER ACTION REVIEW", "beginner"),
    ("simple", "learn", "EXPLAIN IT SIMPLY", "beginner"),
    ("court", "learn", "WHAT WOULD A COURT ASK?", "expert"),
    ("note", "learn", "WRITE THE CASE NOTE", "beginner"),
)
BLIND_SPOTS = {
    "audit.log": "auditd records only what its rules watch (cybershield --doctor lists them); a process started before the rules "
                 "loaded, or root removing the rules (cs-lin-021), leaves gaps. It records the call, not the intention.",
    "auth.log": "auth.log records logins, sudo and account tools, not what the person did afterwards; an SSH key login with a "
                "forwarded agent or a session already open shows nothing new.",
    "fim.log": "The file integrity monitor sees what changed, not who changed it, and only every 60 seconds: a file created and "
               "removed in between is never seen (auditd's cs_persist key covers part of that).",
    "fast.log": "Suricata sees only traffic on the interface it listens to, and nothing inside encrypted connections (HTTPS, SSH): "
                "a signature on a TLS name or certificate is all it has there.",
    "behaviour.log": "The behaviour monitor sees programs started in login sessions (from auditd); system services and programs "
                     "started before boot finished are outside it, and so is a change made and undone between two snapshots.",
    "health.log": "Health checks run every few minutes: a short spike between two checks is not seen.",
    "syslog": "syslog keeps what programs choose to log; a program that logs nothing leaves nothing.",
}
VOLATILITY = {   # most volatile first: network sessions, ARP and routes, sessions and processes, buffers, then files and disk
    "network": ("sudo cybershield --volatile DIR      # all seven steps, each file hashed as it is written",
                "ss -tunap", "ip -s neigh show; ip -4 route show table all", "who -a", "ps auxww --forest",
                "sudo dmesg --time-format iso | tail -50", "sudo journalctl --since '-1h' --no-pager | tail -200"),
    "process": ("sudo cybershield --volatile DIR      # all seven steps, each file hashed as it is written",
                "ss -tunap", "ip -s neigh show", "who -a", "ps auxww --forest", "sudo ausearch -ts recent -i | tail -100"),
    "file": ("sudo cybershield --volatile DIR      # all seven steps, each file hashed as it is written",
             "ss -tunap", "who -a", "ps auxww --forest",
             "sudo find /etc /tmp /var/tmp /home -xdev -type f -mmin -60 2>/dev/null | head -40"),
}


def learn_level(cfg=None, prog=None, triage=None):
    """The learner's level: a choice saved in the progress file, or 'auto' from the cases closed with a note."""
    prog = prog if prog is not None else load_progress()
    chosen = prog.get("level")
    if chosen in LEARN_LEVELS:
        return chosen
    try:
        events = triage if triage is not None else (read_triage(cfg) if cfg else [])
    except OSError:
        events = []
    closed = sum(1 for e in events if e.get("action") == "close" and len(str(e.get("note") or "")) >= 10)
    return "beginner" if closed < 5 else "practitioner" if closed < 20 else "expert"


def set_learn_setting(key, value, path=None):
    """--learn-level LEVEL|auto and --think-first on|off, saved in the learner's own progress file."""
    path = path or progress_path()
    data = load_progress(path)
    if key == "level":
        if value not in LEARN_LEVELS + ("auto",):
            return False, f"Level must be one of {', '.join(LEARN_LEVELS)} or auto."
        data.pop("level", None) if value == "auto" else data.update(level=value)
        msg = f"[OK] Learn level: {value}" + (" (from the cases you close with a note: 5 for practitioner, 20 for expert)" if value == "auto" else "")
    else:
        if value not in ("on", "off"):
            return False, "Use on or off."
        data["think_first"] = value == "on"
        msg = ("[OK] Think first is on: in the triage console each answer stays hidden until you press Show answer. "
               "Trying to answer first is one of the best-supported ways to remember (retrieval practice). Nothing is scored.")\
            if value == "on" else "[OK] Think first is off."
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)
    os.replace(tmp, path)
    return True, msg


def _level_ok(need, level):
    return LEARN_LEVELS.index(level) >= LEARN_LEVELS.index(need)


def _tactic_rules(tactic_id):
    return [r for r in load_sigma_rules("linux") if str(r.get("tactic", "")).startswith(tactic_id)]


def _source_kind(rule):
    src = str(rule.get("logsource") or "")
    return next((k for k in BLIND_SPOTS if src.endswith(k)), "syslog")


def analyst_answers(alert, rule, card, lesson, juris="EU", cfg=None, books=None, now=None):
    """{question key: (answer text, command or None)} for one alert, from its own data."""
    rid = rule.get("id") or alert.get("id")
    real = str(alert.get("evidence") or alert.get("details") or "")
    vals = alert_values({"id": rid, "details": real})
    risks = alert_risks(rid)
    out = {}
    # where in the chain
    tid = str(rule.get("tactic", "-")).split(" ")[0]
    if tid in TACTIC_ORDER:
        i = TACTIC_ORDER.index(tid)
        prev = [t for t in TACTIC_ORDER[:i] if _tactic_rules(t)][-2:]
        nxt = [t for t in TACTIC_ORDER[i + 1:] if _tactic_rules(t)][:2]
        name = lambda t: _tactic_rules(t)[0]["tactic"]   # noqa: E731
        lines = [f"This is {rule.get('tactic')} ({rule.get('mitre', '-')}). Attacks move through tactics roughly in this order."]
        if prev:
            lines.append("What usually came before, and the rules that watch it here: "
                         + "; ".join(f"{name(t)} ({', '.join(r['id'] for r in _tactic_rules(t)[:4])})" for t in prev))
        if nxt:
            lines.append("What may come next: " + "; ".join(f"{name(t)} ({', '.join(r['id'] for r in _tactic_rules(t)[:4])})" for t in nxt))
        lines.append("Look for those alerts in the same hours: one step alone is often noise, a chain is an incident.")
        out["chain"] = ("\n".join(lines), "cybershield --cases")
    else:
        out["chain"] = ("This rule watches the computer's health, not an attacker's step (no ATT&CK tactic). It matters because "
                        "while it lasts other detections may be lost.", None)
    # what else
    exps = [e for e in load_explanations().get("explanations", []) if rid in e.get("rules", [])]
    lines = ["Known benign causes (from the rule): " + "; ".join(rule.get("falsepositives") or ["none listed"])]
    lines += [f"Explained automatically when it matches ({e['id']}): {e['title']}. Check: {e['check']}" for e in exps]
    if " [explained: " in str(alert.get("title", "")):
        lines.append("This one WAS explained: " + str(alert["title"]).split(" [explained: ", 1)[1].rstrip("]"))
    lines.append("Write down at least one benign and one malicious explanation before you decide: it protects you from "
                 "seeing only what you expect (confirmation bias).")
    out["else"] = ("\n".join(lines), "cybershield --explained")
    # before here, and confidence
    hist, fp_rate = [], None
    if cfg:
        try:
            states = alert_states(cfg)
            hist = [a for a in all_alerts(cfg) if a.get("id") == rid]
            closed = [states.get(a.get("entry_digest"), {}) for a in hist]
            verdicts = [c.get("verdict") for c in closed if c.get("state") == "closed"]
            if verdicts:
                fp_rate = sum(1 for v in verdicts if v in ("fp", "benign")) / len(verdicts)
            out["before"] = (f"{len(hist)} alert(s) of {rid} in the queue; closed: {len(verdicts)} "
                             f"({sum(1 for v in verdicts if v == 'tp')} true positive, {sum(1 for v in verdicts if v == 'fp')} false "
                             f"positive, {sum(1 for v in verdicts if v == 'benign')} benign). "
                             + ("Most were benign here: look for what is different this time." if fp_rate and fp_rate >= 0.8 else
                                "A rule that was real here before deserves full attention." if verdicts and fp_rate is not None and fp_rate < 0.5 else
                                "Not enough history yet: this case becomes part of the baseline."),
                             f"cybershield --list 50 | grep {rid}")
        except OSError:
            pass
    out.setdefault("before", ("History not readable here (join the cybershield group).", None))
    reasons, score = [], 0
    rows = evidence_explained(lesson, real) if (lesson and real) else []
    if rows:
        reasons.append(f"the log line has the {len(rows)} field(s) the lesson explains")
        score += 1
    if alert.get("lineage"):
        reasons.append("the process tree is known")
        score += 1
    if fp_rate is not None:
        reasons.append(f"{round(100 * fp_rate)}% of the closed alerts of this rule here were benign")
        score += 1 if fp_rate < 0.5 else -1
    if " [explained: " in str(alert.get("title", "")):
        reasons.append("an authorised activity explains it")
        score -= 1
    level = "high" if score >= 2 else "medium" if score >= 1 else "low"
    out["confidence"] = (f"{level.capitalize()} that this alert describes what really happened, because "
                         + ("; ".join(reasons) if reasons else "there is little to go on yet") + ". Say it this way in your note "
                         "(low / medium / high and why): it is how intelligence analysts state uncertainty (ICD 203), and it "
                         "tells the next reader how much to trust your conclusion.", None)
    # scope
    piv = []
    if vals.get("user"):
        piv.append(f"sudo ausearch -ua \"$(id -u {vals['user']} 2>/dev/null || echo {vals['user']})\" -ts today -i | tail -40")
    if vals.get("ip"):
        piv.append(f"sudo grep -rh -- '{vals['ip']}' /var/log/auth.log /var/log/suricata/fast.log /var/log/syslog 2>/dev/null | tail -20")
    if vals.get("exe"):
        piv.append(f"sudo ausearch -x '{vals['exe']}' -ts today -i | tail -40")
    if vals.get("path"):
        piv.append(f"sudo ausearch -f '{vals['path']}' -ts today -i | tail -40")
    piv.append("cybershield --cases")
    out["scope"] = ("Pivot from what this alert names to everything else it touched: the same account, address, program or "
                    "file, in the same hours. The incident is often bigger than its first alert.", "\n".join(piv))
    out["mind"] = ("What makes the rule NOT fire is listed in why it happened (the 'unless' lines). Evidence that would prove it benign: "
                   + "; ".join((lesson or {}).get("benign", [])[:3] or rule.get("falsepositives") or ["an authorised change you can name"])
                   + ". Evidence that would prove it malicious: " + "; ".join((lesson or {}).get("malicious", [])[:3] or ["activity nobody can explain"])
                   + ". Decide in advance which finding settles it, then look for it.", None)
    out["blind"] = (BLIND_SPOTS[_source_kind(rule)], "sudo cybershield --doctor")
    pid, pb = playbook_for(rid, books)
    out["dont"] = ("\n".join(f"- {d}" for d in pb.get("dont") or load_playbooks()["playbooks"]["generic"].get("dont", [])), None)
    src = _source_kind(rule)
    kind = "network" if src in ("fast.log",) or vals.get("ip") else "file" if src in ("fim.log",) or vals.get("path") else "process"
    first = list(VOLATILITY[kind])
    if vals.get("path"):
        first += [f"sudo stat -- '{vals['path']}'", f"sudo sha256sum -- '{vals['path']}'"]
    out["first"] = ("Order of volatility (ISO/IEC 27037:2012 6.8; RFC 3227 §2.1 applied to the network): keep what disappears "
                    "first. 1 network sessions, 2 ARP and routes, 3 a packet capture only if approved, 4 sessions and "
                    "processes, 5 logs held in memory, 6 NetFlow from the router, 7 logs on disk. sudo cybershield "
                    "--volatile DIR does it in that order onto an external disk and records each exhibit's custody; by "
                    "hand, save each output to a file and hash it at once.",
                    "\n".join(first))
    contacts = "CERT.PT (CNCS, cert@cert.pt) and the Polícia Judiciária (cybercrime unit, UNC3T)" if juris == "PT" else \
        "your national CSIRT and the police cybercrime unit"
    out["escalate"] = ("Escalate (stop working alone) when: the alert is confirmed malicious; money, accounts or other people's data "
                       "are involved; the activity is still going on; or you are not sure and the score is 9 or more. Whom: first "
                       "the list you wrote down for CTL-IRCONTACTS (bank, e-mail provider, whoever helps you), then "
                       f"{contacts}. Preserve the evidence before you call: they will ask for it.", "cybershield --controls CTL-IRCONTACTS")
    out["obligations"] = ("On a home computer used for personal purposes, the GDPR's household exemption (art. 2(2)(c)) usually applies. "
                          "If other people's personal data that you handle for work or an association was exposed, the controller has "
                          "72 hours to notify the data protection authority (art. 33; CNPD in Portugal) and may have to tell the "
                          "people affected (art. 34). Crimes (fraud, intrusion) can be reported to the police at any time. "
                          "Not legal advice: check with the organisation that owns the data.", None)
    if risks:
        sc = risks[0]
        out["wrong"] = (f"Closing it as benign when it is real (a false negative) risks the scenario {sc['id']}: {sc['consequence']} "
                        "Treating it as real when it is benign costs your time and some noise. That asymmetry is why a professional "
                        "investigates first and closes with a note.", None)
    else:
        out["wrong"] = ("A missed real alert costs more than an hour spent on a benign one: investigate before closing.", None)
    controls = {c["id"]: c for c in load_controls().get("controls", [])}
    ctl = []
    for sc in risks:
        for c in sc.get("controls", []):
            if c["id"] not in ctl:
                ctl.append(c["id"])
    out["prevent"] = (("Controls that make this less likely or less harmful (scenario " + ", ".join(sc["id"] for sc in risks) + "):\n"
                       + "\n".join(f"- {cid} {controls[cid]['title']} ({controls[cid].get('type', '')})" for cid in ctl[:6]))
                      if ctl else "Hardening for this kind of activity is in the playbook's Recover steps.",
                      "cybershield --controls")
    earlier = []
    for sc in risks:
        for r in sc.get("rules", []):
            rr = _rule_by_id(r)
            if r != rid and rr and str(rr.get("tactic", "-")).split(" ")[0] in TACTIC_ORDER and tid in TACTIC_ORDER \
                    and TACTIC_ORDER.index(str(rr["tactic"]).split(" ")[0]) < TACTIC_ORDER.index(tid) and r not in earlier:
                earlier.append(r)
    out["earlier"] = (("Rules that watch earlier steps of the same scenario: " + ", ".join(earlier) + ". If none of them fired before "
                       "this one, ask why: a missing log source, a filter too wide, or a step done in a way no rule covers. That "
                       "question is detection engineering.") if earlier else
                      "No rule here watches an earlier step of this scenario: that is a detection gap worth writing down.",
                      "cybershield --coverage")
    when = alert.get("timestamp") or "the time of the alert"
    out["aar"] = (f"Answer the four After Action Review questions in your note:\n1. What was expected? (normal activity at {when})\n"
                  f"2. What actually happened? ({rule.get('title', rid)}: the evidence above)\n3. Why was there a difference? "
                  "(cause, and why controls did or did not stop it)\n4. What do we keep doing, and what do we change? "
                  "(a control, a rule, a habit)", None)
    out["simple"] = (f"In three sentences for someone non-technical: {card.get('what') or rule.get('title', '')} "
                     f"{card.get('why', '')} We are checking whether it was planned or not, and we have kept the evidence.", None)
    digest = alert.get("entry_digest")
    where = f"This alert is entry {str(digest)[:16]}… of the audit vault" if digest else "Every alert is an entry of the audit vault"
    out["court"] = (f"Is it authentic, complete and unchanged? {where}, chained "
                    "with HMAC and covered by the daily seals; the original log line is in the SIEM export. A court asks who "
                    "collected it, when, how it was kept, and whether anyone could have changed it: the vault, the seals and your "
                    "notes answer that.", "sudo cybershield --verify")
    out["note"] = ("Case note (copy and fill in):\n"
                   f"Alert: {rid} {rule.get('title', '')} at {when}" + (f" (digest {str(digest)[:16]})" if digest else "") + "\n"
                   f"Evidence: {real[:160] or '-'}\n"
                   "What I checked: (commands and what they showed)\nAlternative explanations considered: (benign / malicious)\n"
                   "Confidence: low / medium / high, because ...\nVerdict: true positive / false positive / benign\n"
                   "Actions taken and evidence kept: (files and their SHA-256)\nLesson: (what to keep, what to change)",
                   (f"sudo cybershield --close {str(digest)[:12]} --verdict benign --note 'what you found and why'"
                    if alert.get("entry_digest") else None))
    return out


def analyst_blocks(alert, rule, card, lesson, juris, level, section, cfg=None, books=None, fade=False):
    """The questions of one section at this level, as blocks; returns (blocks, hidden titles)."""
    ans = analyst_answers(alert, rule, card, lesson, juris, cfg, books)
    blocks, hidden = [], []
    for key, sec, title, need in ANALYST_QUESTIONS:
        if sec != section:
            continue
        if not _level_ok(need, level):
            hidden.append(title)
            continue
        text, cmd = ans.get(key, ("", None))
        blocks.append(("card", f"{title}\n{text}"))
        if cmd and not (fade and key not in ("note", "scope")):
            blocks.append(("step", "Command:", cmd))
    return blocks, hidden


def closed_cases(rid, cfg=None):
    try:
        return sum(1 for e in (read_triage(cfg) if cfg else []) if e.get("rule_id") == rid and e.get("action") == "close")
    except OSError:
        return 0


def learn_blocks(alert, juris="EU", data=None, card=None, books=None, level=None, cfg=None):
    """The console's Learn tab for one alert, as questions and answers: what happened (the real log line, field by
    field), what it is, why it happened, why it matters, what to do step by step (investigation, then response, each
    command with its reason). Returns [("card", text) | ("step", title, command)]; empty when the rule is unknown."""
    rid = str(alert.get("id") or "")
    rule = _rule_by_id(rid)
    card = card if card is not None else load_learn().get(rid, {})
    if not rule and not card:
        return []
    rule = rule or {}
    lesson = (data or load_academy()).get("lessons", {}).get(rid)
    real = str(alert.get("evidence") or alert.get("details") or "")
    blocks = []
    level = level if level in LEARN_LEVELS else learn_level(cfg)
    fade = level == "expert" or (level == "practitioner" and closed_cases(rid, cfg) >= 3)
    hidden = []

    def section(name):
        b, h = analyst_blocks(alert, rule, card, lesson, juris, level, name, cfg, books, fade)
        blocks.extend(b)
        hidden.extend(h)

    txt = ["1. WHAT HAPPENED?",
           f"Rule {rid} ({rule.get('title') or alert.get('title', '')}) matched this log line"
           + (f" at {alert['timestamp']}" if alert.get("timestamp") else "") + ":", "", "  " + (real[:1500] or "(no log line recorded)")]
    if lesson and real:
        rows = evidence_explained(lesson, real)
        if rows:
            txt += ["", "Reading the line, field by field:"]
            for key, value, meaning in rows:
                txt += [f"  {value}", f"      {meaning}"]
    if alert.get("lineage"):
        txt += ["", "Who started what (process tree, newest last):", "  " + str(alert["lineage"])]
    if alert.get("origin"):
        txt += ["", "Who really wrote the log line (journald's own fields, which the sender cannot set):",
                "  " + str(alert["origin"])]
    blocks.append(("card", "\n".join(txt)))

    txt = ["2. WHAT IS IT?", card.get("what") or rule.get("note", "")]
    if lesson:
        txt += ["", lesson["concept"]]
    blocks.append(("card", "\n".join(txt)))

    txt = ["3. WHY DID IT HAPPEN?", "The rule fires because:"] + ["  " + line for line in rule_logic_text(rule)]
    if lesson:
        txt += ["", "It is usually harmless when:"] + [f"  + {b}" for b in lesson["benign"]]
        txt += ["", "Treat it as an attack when:"] + [f"  - {m}" for m in lesson["malicious"]]
    if card.get("attacker"):
        txt += ["", "Why an attacker would do this: " + card["attacker"]]
    blocks.append(("card", "\n".join(txt)))

    blocks.append(("card", "\n".join(["4. WHY DOES IT MATTER?", card.get("why", ""),
                                      f"ATT&CK: {rule.get('tactic', '-')} | {rule.get('mitre', '-')} | score {rule.get('cvss', '-')}"
                                      f" ({rule.get('severity', '-')})"])))
    section("understand")
    section("analyse")

    blocks.append(("card", "5. WHAT TO DO? First investigate, step by step. The commands only read; they are adapted to "
                           "this alert where possible. Copy one with the icon at the right of its box."))
    ref0 = str(alert.get("entry_digest") or "")[:12] or rid
    if lesson:
        for n, w in enumerate(lesson["walkthrough"], 1):
            cmd = _real_commands(w["cmd"], lesson["sample"], real) if real else w["cmd"]
            if fade:
                blocks.append(("card", f"Step {n}: {w['title']}\nCommand hidden at your level ({level}): write it yourself first, "
                                       f"then compare: cybershield --lesson {ref0} --level beginner"))
                continue
            blocks.append(("step", f"Step {n}: {w['title']}", cmd))
            blocks.append(("card", "What you should see (the lesson's example; yours will differ):\n"
                           + "\n".join("  " + line for line in w["expect"].splitlines())
                           + f"\n\nWhy, and how to read it: {w['interpret']}"))
    else:
        for n, s in enumerate(card.get("steps", []), 1):
            cmd, note = fill_step(s, alert_values({"id": rid, "details": real}), from_alert=bool(real))
            blocks.append(("step", f"Step {n}: {s['title']}" + (f"\n{note}" if note else ""), cmd))

    section("act")
    pid, pb = playbook_for(rid, books)
    vals = alert_values({"id": rid, "details": real})
    blocks.append(("card", f"6. THEN RESPOND, AND WHY: playbook \"{pb['title']}\" (NIST SP 800-61r3 phases). Steps marked "
                           "CHANGES THE SYSTEM alter this machine: preserve the evidence first. Record each step in tab 6. Response."))
    for n, s in enumerate(pb["steps"], 1):
        mark = "   [CHANGES THE SYSTEM]" if s.get("changes_system") else ""
        cmd, note = fill_step(s, vals, from_alert=bool(real))
        blocks.append(("step", f"{s['phase']} {n}: {s['title']}{mark}", cmd))
        blocks.append(("card", "Why: " + s["why"] + (f"\n{note}" if note else "")))

    if card.get("lab"):
        lab = card["lab"]
        blocks.append(("step", f"7. PRACTISE IT SAFELY (expected alert: {lab['expect']}). The guided version waits for the "
                               "detection, always undoes it and records it as an exercise:",
                       f"cybershield --lab {rid}"))
    section("learn")
    risks = alert_risks(rid)
    if risks:
        blocks.append(("card", "WHICH RISK DOES THIS ALERT TOUCH?\n"
                       + "\n".join(f"{sc['id']} {sc['title']}: a queued alert of this rule, not closed as benign, raises its "
                                   "likelihood by 1 (by 2 once one is confirmed as a true positive)." for sc in risks)
                       + "\nAn alert is not only a technical problem: it is a signal that a risk may be happening. Close it with "
                         "the right verdict so the risk register stays honest. The questions a risk professional asks about it:"))
        blocks.append(("step", "Open the scenario in the risk centre (Dashboard > Risk > Risk centre shows the same as tabs):",
                       f"cybershield --risks {risks[0]['id']}"))
    if rule.get("refs"):
        blocks.append(("card", "WHICH STANDARDS AND LAWS, WHY, AND HOW (" + framing() + " framing; "
                       "cybershield --framing home|business|nis2)\n" + "\n".join(cards_text(citation_cards("rule", rule, rule["refs"],
                                                                                                 juris=juris))) + "\n" + NOT_COMPLIANCE))
    refs = [f"  {u}" for u in card.get("refs", [])]
    if refs:
        blocks.append(("card", "TO LEARN MORE\n" + "\n".join(refs)))
    ref = ref0
    if hidden:
        blocks.append(("card", f"GO DEEPER (your level: {level}). More questions about this alert: " + "; ".join(t.title() for t in hidden)
                       + ". They appear by themselves as you close cases with a note; to see them all now:"))
        blocks.append(("step", "All the questions:", f"cybershield --lesson {ref} --level expert"))
    blocks.append(("card", f"The same lesson in the terminal: cybershield --lesson {ref}   |   Dashboard > Learn > Academy\n"
                           f"Level: {level} (cybershield --learn-level beginner|practitioner|expert|auto; "
                           "cybershield --think-first on hides each answer until you ask for it)\n"
                           "Teaching content: not part of the evidence. MIT License | no warranty."))
    return blocks


def _module_progress(m, prog):
    lessons = m.get("lessons", [])
    done = sum(1 for r in lessons if prog["lessons"].get(r, {}).get("read"))
    labs = sum(1 for r in lessons if prog["lessons"].get(r, {}).get("lab"))
    return len(lessons), done, labs


def academy_text(module=None, data=None, prog=None):
    data, prog = data or load_academy(), prog or load_progress()
    full = set(data.get("lessons", {}))
    if module:
        m = next((m for m in data["modules"] if m["id"].lower() == str(module).lower()), None)
        if not m:
            return f"No module {module!r}. cybershield --academy lists them."
        out = [f"MODULE {m['id']}: {m['title']} ({m['level']})",
               f"Prerequisites: {', '.join(m['prerequisites']) or 'none'}", "", "OBJECTIVES"]
        out += [f"  - {o}" for o in m["objectives"]] + ["", "CONCEPT"] + [f"  {p}\n" for p in m["concept"]]
        if m.get("lessons"):
            out.append("LESSONS")
            for rid in m["lessons"]:
                r, p = _rule_by_id(rid) or {}, prog["lessons"].get(rid, {})
                marks = " ".join(x for x in ("read" if p.get("read") else "", "lab ✓" if p.get("lab") else "") if x)
                out.append(f"  {rid}  {r.get('title', '')}{'' if rid in full else '  (card only)'}{'  [' + marks + ']' if marks else ''}")
            out += ["", "  cybershield --lesson RULE   |   cybershield --lesson ALERT (applied to your own evidence)   |   "
                    "cybershield --lab RULE"]
        if m.get("terms"):
            out += ["", "KEY TERMS: " + ", ".join(m["terms"]) + "   (cybershield --glossary TERM)"]
        return "\n".join(out)
    out = ["CYBERSHIELD ACADEMY: a path through detection, investigation and response on Linux,",
           "built on this machine's own rules, logs and exercises.", ""]
    for m in data["modules"]:
        n, done, labs = _module_progress(m, prog)
        status = f"{done}/{n} read, {labs} labs" if n else "concepts"
        out.append(f"  {m['id']}  {m['title']:<52} {m['level']:<13} {status}")
    total = sum(len(m.get("lessons", [])) for m in data["modules"])
    out += ["", f"Full lessons: {len(full)} of {total}" + ("." if len(full) >= total else "; the rest show the teaching card and the rule's logic."),
            f"Case studies: {len(load_cases()['cases'])} (cybershield --case-studies): investigate recorded incidents end to end.",
            "Start: cybershield --academy M1   |   a lesson: cybershield --lesson cs-lin-014",
            "Teaching content: not part of the evidence. MIT License | Educational & lab use only (no warranties)."]
    return "\n".join(out)
