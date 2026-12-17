

# --------------------------------------------------------------------------- CyberShield Academy (v4.23, teaching)

ACADEMY_PATHS = ["/etc/cybershield/academy.json", os.path.join(os.path.dirname(HERE), "rules", "learn", "academy.json")]


def load_academy(paths=None):
    for p in paths or ACADEMY_PATHS:
        try:
            with open(p, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data.get("modules"), list):
                return data
        except (OSError, ValueError, AttributeError):
            continue
    return {"modules": [], "lessons": {}}


def progress_path():
    return os.path.join(os.path.expanduser("~"), ".local", "share", "cybershield", "academy-progress.json")


def load_progress(path=None):
    try:
        with open(path or progress_path(), "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data.get("lessons"), dict) else {"lessons": {}}
    except (OSError, ValueError, AttributeError):
        return {"lessons": {}}


def mark_progress(rid, key, value, path=None):
    """Records the learner's own progress (lesson read, lab detected, case studied) in their home folder."""
    path = path or progress_path()
    data = load_progress(path)
    entry = data["lessons"].setdefault(rid, {})
    entry[key] = value
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
        os.replace(tmp, path)
    except OSError:
        pass
    return data


def _rule_by_id(rid):
    return next((r for r in load_sigma_rules("linux") if r.get("id") == rid), None)


def rule_logic_text(rule):
    """How a compiled rule decides, in words, from its own definition (so it can never disagree with the engine)."""
    if not rule:
        return []
    out = [f"The rule reads {rule.get('logsource', 'its log')} and fires when a line contains:"]
    for n, group in enumerate(rule.get("keyword_groups") or [], 1):
        shown = ", ".join(repr(k) for k in group[:6]) + (f" (+{len(group) - 6} more)" if len(group) > 6 else "")
        out.append(f"  {'AND ' if n > 1 else '    '}{'one of ' if len(group) > 1 else ''}{shown}")
    if rule.get("keywords_exclude"):
        ex = rule["keywords_exclude"]
        out.append(f"  unless it contains {'any of ' if len(ex) > 1 else ''}{', '.join(repr(k) for k in ex[:5])}"
                   + (f" (+{len(ex) - 5} more)" if len(ex) > 5 else "") + ": known legitimate activity")
    if rule.get("path_exclude"):
        out.append("  and not when every file of the audit event matches: " + ", ".join(rule["path_exclude"]))
    if rule.get("rotate_logs"):
        out.append("  and not when a rotated log lost nothing (compressed to .gz, or replaced by its .new): "
                   + ", ".join(rule["rotate_logs"]))
    th = rule.get("threshold")
    if th:
        out.append(f"  and only when it happens {th['count']} times within {th['window_sec']} s for the same {th.get('group_by', 'key')}")
    if rule.get("correlation_of"):
        out.append(f"  (a correlation of {rule['correlation_of']}: counted by the correlator, with its own id)")
    out.append(f"Score {rule.get('cvss')} ({rule.get('severity')}), {rule.get('mitre', '')}.")
    return out


def evidence_fields(lesson, line):
    """For each field the lesson explains, its value in a real log line: (field, value or None, meaning)."""
    rows = []
    for key, meaning in lesson.get("fields", []):
        names = [k.split("=")[0] for k in re.split(r"[ /]", key) if "=" in k] or []
        if names:
            vals = []
            for name in names:
                m = re.search(rf'(?<![\w-]){re.escape(name)}=("[^"]*"|\S+)', line)
                if m:
                    vals.append(f"{name}={m.group(1)}")
            rows.append((key, " ".join(vals) or None, meaning))
        else:
            m = re.match(r"([\w.-]+)\(", key)              # pam_unix(sudo:auth) -> pam_unix(...) with any service
            if m:
                hit = re.search(rf"{re.escape(m.group(1))}\([^)]*\)", line)
                rows.append((key, hit.group(0) if hit else None, meaning))
                continue
            m = re.match(r"([\w.-]+)\[\d+\]", key)          # sshd[7781] -> sshd[any pid]
            if m:
                hit = re.search(rf"{re.escape(m.group(1))}\[\d+\]", line)
                rows.append((key, hit.group(0) if hit else None, meaning))
                continue
            word = key.split("[")[0].split(":")[0].strip()
            rows.append((key, word if word and word in line else None, meaning))
    return rows


PAM_SERVICES = {
    "sudo": "sudo, one command run as another user (usually root)",
    "su": "su, switching to another user in the same terminal",
    "su-l": "su -l (or su -), switching to another user with a full login shell",
    "login": "a login on a text console",
    "sshd": "a remote login over SSH",
    "polkit-1": "the graphical administrator prompt (PolicyKit)",
    "cinnamon-screensaver": "unlocking the Cinnamon screen lock",
    "lightdm": "the graphical login screen (LightDM)",
    "gdm-password": "the graphical login screen (GDM)",
    "cron": "a scheduled task starting",
    "systemd-user": "the start of a user's background session",
    "passwd": "a password change",
    "chfn": "a change of account details",
}


def _field_tokens(text):
    return [t for t in re.split(r'[=():\[\]\s"/,;]+', text or "") if t]


def explain_field(value, sample_value, meaning):
    """A field's explanation for this line: the lesson's words, with the example's values that differ replaced by this
    line's (pam_unix(sudo:auth) explained as 'service sudo' becomes 'service su-l' for su -l), and the PAM service named."""
    out = meaning
    if sample_value and value != sample_value:
        a, b = _field_tokens(sample_value), _field_tokens(value)
        if len(a) == len(b):
            for x, y in zip(a, b):
                if x != y and len(x) >= 3 and not x.isdigit() and not re.search(rf"(?<![\w-]){re.escape(y)}(?![\w-])", out):
                    out = re.sub(rf"(?<![\w-]){re.escape(x)}(?![\w-])", lambda m, y=y: y, out)
    m = re.match(r"[\w.-]+\(([\w.-]+):", value or "")
    if m and m.group(1) in PAM_SERVICES:
        out += f". Here: {PAM_SERVICES[m.group(1)]}"
    m = re.search(r"\buid=(\d+)\b.*\beuid=(\d+)\b", value or "")
    if m:
        who = lambda u: "root" if u == "0" else f"user id {u}"
        out += f". Here: started by {who(m.group(1))}, running with the rights of {who(m.group(2))}"
    return out


def evidence_explained(lesson, line):
    """(value found in the line, its explanation for this line) for each field the lesson explains and the line has."""
    sample = {k: v for k, v, _ in evidence_fields(lesson, lesson.get("sample", ""))}
    svc = lambda text: (re.search(r"\bpam_unix\(([\w.-]+):", text or "") or re.search(r"^\S+ +\d+ [\d:]+ \S+ ([\w.-]+)[\[:]", text or ""))
    was, now = svc(lesson.get("sample", "")), svc(line)
    rows = []
    for key, value, meaning in evidence_fields(lesson, line):
        if not value:
            continue
        text = explain_field(value, sample.get(key), meaning)
        if was and now and was.group(1) != now.group(1):      # a remark about the example's service does not apply here
            text = re.sub(rf" ?\([^()]*(?<![\w-]){re.escape(was.group(1))}(?![\w-])[^()]*\)", "", text)
        rows.append((key, value, text))
    return rows


def _real_commands(cmd, sample, real):
    """A lesson command with the sample's path, address, account and program replaced by the real alert's."""
    import shlex
    sv, rv = alert_values({"details": sample}), alert_values({"details": real})
    for k in ("path", "ip", "user", "exe"):
        if sv.get(k) and rv.get(k) and sv[k] != rv[k] and len(sv[k]) > 3:
            cmd = cmd.replace(sv[k], shlex.quote(rv[k]))
    return cmd


def lesson_text(rid, juris="EU", data=None, card=None, alert=None, level=None, cfg=None):
    """A full lesson for a rule; for rules without one yet, the teaching card and the rule's logic. With an alert,
    the lesson is applied to that alert's own log line: its real values, and the commands adapted to it."""
    data = data or load_academy()
    rule = _rule_by_id(rid)
    if not rule:
        return f"No rule {rid!r}. cybershield --academy lists the lessons."
    module = next((m for m in data["modules"] if rid in m.get("lessons", [])), {})
    lesson = data.get("lessons", {}).get(rid)
    card = card if card is not None else load_learn().get(rid, {})
    out = [f"LESSON {rid}: {rule['title']}", f"Module {module.get('id', '-')}: {module.get('title', '-')} | level {module.get('level', '-')} | "
           f"{rule.get('tactic', '')} | {rule.get('mitre', '')}", ""]
    if lesson:
        out += ["OBJECTIVES"] + [f"  - {o}" for o in lesson["objectives"]] + ["", "CONCEPT", "  " + lesson["concept"], ""]
    else:
        out += ["WHAT IT MEANS", "  " + card.get("what", rule.get("note", "")), "  Why it matters: " + card.get("why", ""),
                "  The attacker's side: " + card.get("attacker", ""), ""]
    out += ["HOW THE RULE DECIDES"] + ["  " + line for line in rule_logic_text(rule)] + [""]
    real = str((alert or {}).get("evidence") or (alert or {}).get("details") or "")
    if lesson and real:
        out += ["YOUR EVIDENCE (the log line of this alert, as recorded)", "  " + real, ""]
        found = {k: (v, m) for k, v, m in evidence_explained(lesson, real)}
        for key, _, meaning in evidence_fields(lesson, real):
            value, meaning = found.get(key, (None, meaning))
            out.append(f"  {key:<24} {('-> ' + value) if value else '(not in this line)'}")
            out.append(f"  {'':<24} {meaning}")
        out += ["", "  The lesson's own example, for comparison:", "  " + lesson["sample"], ""]
    elif lesson:
        out += ["READING THE LOG LINE (example)", "  " + lesson["sample"], ""] + [f"  {k:<24} {v}" for k, v in lesson["fields"]] + [""]
    if lesson:
        out.append("INVESTIGATION, STEP BY STEP" + (" (commands adapted to your evidence)" if real else ""))
        for n, w in enumerate(lesson["walkthrough"], 1):
            cmd = _real_commands(w["cmd"], lesson["sample"], real) if real else w["cmd"]
            out += [f"  {n}. {w['title']}", f"     $ {cmd}", "     Example output (from the lesson's example; yours will differ):" if real
                    else "     Example output:"]
            out += [f"       {line}" for line in w["expect"].splitlines()]
            out += [f"     How to read it: {w['interpret']}", ""]
        out += ["BENIGN OR MALICIOUS?", "  Usually benign when:"] + [f"    + {b}" for b in lesson["benign"]]
        out += ["  Treat as malicious when:"] + [f"    - {m}" for m in lesson["malicious"]] + [""]
    else:
        out.append("INVESTIGATION")
        for n, s in enumerate(card.get("steps", []), 1):
            cmd, note = fill_step(s, alert_values({"id": rid, "details": real}), from_alert=bool(real))
            out += [f"  {n}. {s['title']}"] + ([f"     {note}"] if note else []) + [f"     $ {cmd}"]
        out += ["", "  (A full lesson, with example output and indicators, is planned for this rule.)", ""]
    if card.get("lab"):
        out += ["PRACTICE", f"  cybershield --lab {rid}   (runs a harmless trigger, waits for the detection, undoes it)", ""]
    level = level if level in LEARN_LEVELS else learn_level(cfg)
    ans = analyst_answers(alert or {"id": rid}, rule, card, lesson, juris, cfg)
    shown = [(t, ans[k]) for k, _, t, need in ANALYST_QUESTIONS if _level_ok(need, level) and k in ans]
    hidden = [t for k, _, t, need in ANALYST_QUESTIONS if not _level_ok(need, level)]
    out.append(f"QUESTIONS AN ANALYST ASKS (level {level}; answered from {'this alert' if alert else 'the rule'})")
    for title, (text, cmd) in shown:
        out.append(f"  {title}")
        out += [f"    {line}" for line in str(text).splitlines()]
        if cmd:
            out += [f"    $ {line}" for line in cmd.splitlines()]
        out.append("")
    if hidden:
        out += [f"  Go deeper ({len(hidden)} more): " + "; ".join(t.title() for t in hidden),
                f"    $ cybershield --lesson {str((alert or {}).get('entry_digest') or '')[:12] or rid} --level expert", ""]
    out += ["RESPOND", f"  cybershield --playbook {rid}", ""]
    refs = rule.get("refs") or []
    if refs or card.get("refs"):
        out.append("REFERENCES")
        out += [f"  {label} ({title})" for label, title, _, _ in related_provisions(refs, juris)]
        out += [f"  {u}" for u in card.get("refs", [])]
        out.append("")
    out.append("Teaching content: not part of the evidence. MIT License | Educational & lab use only (no warranties).")
    return "\n".join(out)
