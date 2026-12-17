

# --------------------------------------------------------------------------- response playbooks (v4.22)

PLAYBOOK_PATHS = ["/etc/cybershield/playbooks.json", os.path.join(os.path.dirname(HERE), "rules", "learn", "playbooks.json")]
STEP_RESULTS = ("done", "skipped", "not-applicable")
PLAYBOOK_VARS = ("path", "ip", "user", "exe", "rule", "tty", "session", "sid", "syscall", "program")
VAR_LABELS = {"path": "file path", "ip": "IP address", "user": "account", "exe": "program", "rule": "rule", "tty": "terminal",
              "session": "audit session number", "sid": "signature id (SID)", "syscall": "system call number",
              "program": "program path"}


def load_playbooks(paths=None):
    for p in paths or PLAYBOOK_PATHS:
        try:
            with open(p, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data.get("playbooks"), dict):
                return data
        except (OSError, ValueError, AttributeError):
            continue
    return {"playbooks": {}}


def playbook_for(rule, data=None):
    """(playbook id, playbook with the preserve step first) for a rule; the generic one if no playbook names it."""
    data = data or load_playbooks()
    books = data.get("playbooks", {})
    pid = next((k for k, v in books.items() if rule in v.get("rules", [])), "generic")
    pb = dict(books.get(pid) or {"title": "General incident response", "steps": []})
    pb["steps"] = ([data["preserve"]] if data.get("preserve") else []) + list(pb.get("steps", []))
    return pid, pb


def alert_values(alert):
    """Values for the playbook commands, taken from the alert's log line: path, ip, user, exe, rule."""
    text = str(alert.get("details") or alert.get("log") or "")
    vals = {"rule": str(alert.get("id") or "")}
    m = re.search(r"\bpath=(/\S+)", text) or re.search(r'\bname="(/[^"]+)"', text)
    if m:
        vals["path"] = m.group(1)
    ips = [ip for ip in re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", text) if all(int(o) < 256 for o in ip.split("."))]
    if ips:
        vals["ip"] = ips[0]
    m = (re.search(r"\bfor (?:invalid user )?([A-Za-z0-9._-]+) from\b", text) or re.search(r"new user: name=([A-Za-z0-9._-]+)", text)
         or re.search(r'\bacct="?([A-Za-z0-9._-]+)', text) or re.search(r"\buser=([A-Za-z0-9._-]+)", text))
    if m:
        vals["user"] = m.group(1)
    m = re.search(r'\bexe="([^"]+)"', text)
    if m:
        vals["exe"] = m.group(1)
    m = re.search(r"\btty=(?:/dev/)?(pts/?\d+|tty\d+)\b", text)
    if m:
        vals["tty"] = re.sub(r"^pts(\d)", r"pts/\1", m.group(1))
    m = re.search(r"\bses=(\d+)\b", text)
    if m and m.group(1) != "4294967295":
        vals["session"] = m.group(1)
    m = re.search(r"\[1:(\d+):\d+\]", text)
    if m:
        vals["sid"] = m.group(1)
    m = re.search(r"\btype=SECCOMP\b.*?\bsyscall=(\d+)\b", text)
    if m:
        vals["syscall"] = m.group(1)
    m = re.search(r'\bPATH="(/[^"]+)"', text)
    vals_program = vals.get("exe") or (m.group(1) if m else None)
    if vals_program:
        vals["program"] = vals_program
    return vals


def fill_command(cmd, vals):
    """Replaces {path} {ip} {user} {exe} {rule} (shell-quoted); unknown ones become <PATH>, <IP>... for the analyst."""
    import shlex
    return re.sub(r"\{(" + "|".join(PLAYBOOK_VARS) + r")\}",
                  lambda m: shlex.quote(vals[m.group(1)]) if vals.get(m.group(1)) else f"<{m.group(1).upper()}>", cmd)


def step_vars(cmd):
    return list(dict.fromkeys(re.findall(r"\{(" + "|".join(PLAYBOOK_VARS) + r")\}", cmd or "")))


# Placeholders to edit by hand: <PATH>, SESSION_ID, /etc/sudoers.d/FILE (not lsblk's NAME,SIZE columns or ausearch's PATH records)
PLACEHOLDER_RE = re.compile(r"<[A-Z][A-Z_]*>|\b(?:SESSION_ID|USER_NAME|FILE_NAME)\b|/(?:FILE|NAME|SESSION|PROGRAM)\b")


def step_problems(step):
    """Why a step's commands could not be copied and run as shown: placeholders to edit by hand, or a value from the
    alert with no 'without' command for alerts whose line lacks it."""
    out = []
    for field in ("cmd", "without"):
        if PLACEHOLDER_RE.search(step.get(field) or ""):
            out.append(f"has a placeholder to edit by hand in its {field}")
    needs = [v for v in step_vars(step.get("cmd")) if v != "rule"]
    if needs and not step.get("without"):
        out.append(f"needs {', '.join(needs)} from the alert but has no 'without' command")
    if [v for v in step_vars(step.get("without")) if v != "rule"]:
        out.append("its 'without' command needs a value from the alert")
    return out


def fill_step(step, vals, from_alert=True):
    """(command, note) for a playbook or card step: its command filled from the alert; when the alert's line lacks a
    value the command needs, the step's 'without' command instead (it finds the value), and a note saying so."""
    cmd = step.get("cmd", "")
    missing = [v for v in step_vars(cmd) if not vals.get(v)]
    if missing and step.get("without"):
        names = " and ".join(VAR_LABELS.get(v, v) for v in missing)
        why = f"This alert's log line has no {names}" if from_alert else f"Without an alert there is no {names} to fill in"
        return fill_command(step["without"], vals), why + ": this command finds it."
    return fill_command(cmd, vals), ""


def response_records(cfg, digest):
    """{step number: (result, by, utc, note)} recorded for an alert, from the group-readable SIEM export."""
    out = {}
    if not digest:
        return out
    try:
        with open(vault_paths(cfg)["siem"], "r", encoding="utf-8") as f:
            for line in f:
                if '"RESPONSE"' not in line:
                    continue
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                m = re.match(r"Response \S+ step (\d+) .* (done|skipped|not-applicable) for alert ([0-9a-f]{16}) \(\S+\) by (\S+)(?:: (.*))?$",
                             r.get("title", ""))
                if m and digest.startswith(m.group(3)):
                    out[int(m.group(1))] = (m.group(2), m.group(4), r.get("timestamp", ""), m.group(5) or "")
    except OSError:
        pass
    return out


def playbook_text(alert, cfg=None, data=None):
    """The playbook for an alert (or a rule id), its commands filled from the alert, and the steps already recorded."""
    alert = alert if isinstance(alert, dict) else {"id": str(alert)}
    pid, pb = playbook_for(alert.get("id"), data)
    vals = alert_values(alert)
    done = response_records(cfg or {}, alert.get("entry_digest", "")) if cfg is not None else {}
    head = f"RESPONSE PLAYBOOK: {pb['title']} ({pid}) for {alert.get('id')}"
    out = [head, "Phases as in NIST SP 800-61r3. CyberShield shows the commands; it never runs them. Steps marked [CHANGES] "
           "alter the system: preserve the evidence first.", ""]
    for n, s in enumerate(pb["steps"], 1):
        mark = " [CHANGES]" if s.get("changes_system") else ""
        rec = done.get(n)
        status = f"   ✓ {rec[0]} by {rec[1]} at {rec[2]}" + (f": {rec[3]}" if rec[3] else "") if rec else ""
        cmd, note = fill_step(s, vals, from_alert=bool(alert.get("details") or alert.get("log")))
        out += [f"{n}. {s['phase'].upper()}: {s['title']}{mark}{status}", f"   {s['why']}"] + ([f"   {note}"] if note else [])
        out += [f"   $ {cmd}", ""]
    if alert.get("entry_digest"):
        out.append(f"Record each step (root): sudo cybershield --playbook {alert['entry_digest'][:12]} --step N --result "
                   f"{'|'.join(STEP_RESULTS)} --note TEXT")
    out.append("Guidance for learning and lab use; adapt it to your system. MIT License | no warranty.")
    return "\n".join(out)


def record_response(cfg, ref, step, result, note=""):
    """Root: records in the vault that a playbook step was done, skipped or not applicable for an alert."""
    if os.geteuid() != 0:
        return False, "Recording a response step needs root: sudo cybershield --playbook ALERT --step N --result done"
    if result not in STEP_RESULTS:
        return False, f"--result must be one of: {', '.join(STEP_RESULTS)}."
    alert, err = resolve_alert(cfg, ref)
    if err:
        return False, err
    pid, pb = playbook_for(alert.get("id"))
    try:
        step = int(step)
    except (TypeError, ValueError):
        step = 0
    if not 1 <= step <= len(pb["steps"]):
        return False, f"--step must be between 1 and {len(pb['steps'])} for this playbook ({pid})."
    title = sanitize_field(pb["steps"][step - 1]["title"], 80)
    who, note = sanitize_field(_acting_user(), 40), sanitize_field(note or "", 300)
    digest = alert["entry_digest"]
    append_tamper_evident_log(cfg, 0.0, "RESPONSE", "-", f"Response {pid} step {step} '{title}' {result} for alert {digest[:16]} "
                              f"({alert.get('id')}) by {who}" + (f": {note}" if note else ""), queue=False)
    return True, f"[OK] Step {step} ({title}) recorded as {result} for alert {digest[:12]} in the audit vault."
