

# --------------------------------------------------------------------------- replay and case studies (v4.25)

CASES_PATHS = ["/etc/cybershield/cases.json", os.path.join(os.path.dirname(HERE), "rules", "learn", "cases.json")]
_SURICATA_TS = re.compile(r"^(\d{2})/(\d{2})/(\d{4})-(\d{2}):(\d{2}):(\d{2})")


def line_epoch(line):
    """Event time of a log line (ISO 8601, auditd epoch, Suricata fast.log, syslog), or None."""
    m = re.search(r"msg=audit\((\d+)\.\d+:", line)
    if m:
        return float(m.group(1))
    m = re.match(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:\d{2})?", line)
    if m:
        try:
            dt = datetime.fromisoformat(m.group(1) + (m.group(3) or "+00:00").replace("Z", "+00:00"))
            return dt.timestamp()
        except ValueError:
            return None
    m = _SURICATA_TS.match(line)
    if m:
        mo, d, y, hh, mi, ss = map(int, m.groups())
        return datetime(y, mo, d, hh, mi, ss, tzinfo=timezone.utc).timestamp()
    return None


def load_cases(paths=None):
    for p in paths or CASES_PATHS:
        try:
            with open(p, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data.get("cases"), list):
                return data
        except (OSError, ValueError, AttributeError):
            continue
    return {"cases": []}


def replay(lines, rules=None):
    """Runs recorded log lines through the same pipeline as the daemon (rules, audit event assembly, correlation with
    the events' own times, process lineage) without writing anything. Returns the detections in order."""
    rules = rules if rules is not None else load_sigma_rules("linux")
    t = {"now": 0.0}
    correlator = AlertCorrelator(clock=lambda: t["now"])
    assembler = AuditEventAssembler()
    lineage = ProcessLineage(proc="/nonexistent")
    out = []

    def emit(al, source, line):
        al.pop("path_exclude", None)
        al.pop("rotate_logs", None)
        tree = alert_lineage(lineage, al, al.get("_line"))
        al = correlator.submit(al)
        if al:
            al = {k: v for k, v in al.items() if isinstance(v, (str, int, float))}
            al.update(source=source, time=datetime.fromtimestamp(t["now"], timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if t["now"] else "")
            if tree:
                al["lineage"] = tree
            out.append(al)
    queue = list(lines)
    queue = deque(queue)
    while queue:
        item = queue.popleft()
        source, line = item["source"], item["line"]
        t["now"] = line_epoch(line) or t["now"]
        started = lineage.observe(line) if source == AUDIT_LOG else None
        if started:
            stamp = datetime.fromtimestamp(t["now"], timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
            queue.extendleft(reversed([{"source": BEHAVIOUR_LOG, "line": re.sub(r"^\S+", stamp, b)}
                                       for b in behaviour_events(lineage, started, proc="/nonexistent", now=t["now"], host="oem")]))
        for al in evaluate_sigma_alerts(line, rules, source):
            if (al.get("path_exclude") or al.get("rotate_logs")) and assembler.hold(line, al):
                continue
            emit(al, source, line)
        for al in assembler.observe(line):
            emit(al, source, line)
    for _ in range(2):
        for al in assembler.tick():
            emit(al, AUDIT_LOG, "")
    return out


def cases_text(data=None, prog=None):
    data, prog = data or load_cases(), prog or load_progress()
    if not data["cases"]:
        return "No case studies installed."
    out = ["CASE STUDIES: recorded incidents replayed through the detection engine on your machine, without touching it.",
           "Each one explains the investigation step by step, quoting the recorded lines every conclusion rests on.", ""]
    for c in data["cases"]:
        seen = prog["lessons"].get("case:" + c["id"], {}).get("read")
        out.append(f"  {c['id']:<22} {c['level']:<13} {c['title']}" + ("   [studied]" if seen else ""))
    out += ["", "  cybershield --replay CASE",
            "Teaching content: synthetic events, not evidence. MIT License | Educational & lab use only (no warranties)."]
    return "\n".join(out)


def _case(cid, data=None):
    return next((c for c in (data or load_cases())["cases"] if c["id"] == cid), None)


def replay_case(cid, out=print, data=None, progress_file=None, rules=None, **_ignored):
    """Shows the scenario, replays the case's logs through the engine, then explains the investigation step by step,
    each step quoting the log lines it is based on. 0 shown, 2 no such case."""
    case = _case(cid, data)
    if not case:
        out(f"No case {cid!r}.\n\n" + cases_text(data))
        return 2
    out(f"CASE {case['id']}: {case['title']} ({case['level']})\n")
    out("\n".join("  " + p for p in case["scenario"]))
    out(f"\nReplaying {len(case['logs'])} recorded log lines through the detection engine (nothing is written to the vault)...\n")
    dets = replay(case["logs"], rules)
    for n, d in enumerate(dets, 1):
        out(f"  D{n}. {d.get('time', ''):<21} {d.get('id', ''):<11} {d.get('cvss', ''):>4}  {d.get('title', '')}")
        if d.get("lineage"):
            out(f"       process tree: {d['lineage']}")
    out(f"\n{len(dets)} detections.\n\nANALYSIS, STEP BY STEP (each step quotes the recorded lines it relies on)")
    for n, step in enumerate(case.get("analysis", []), 1):
        out(f"\n{n}. {step['title']}")
        for k in step.get("evidence", []):
            item = case["logs"][k - 1]
            line = item["line"]
            m = re.search(r"proctitle=([0-9A-F]+)$", line)
            out(f"   [line {k}, {os.path.basename(item['source'])}] {line}")
            if m:
                out(f"   {'':<10}(proctitle decoded: {_decode_proctitle(m.group(1))})")
        out("   " + step["explanation"])
    out("\n" + solution_text(case["id"], data, header=False))
    mark_progress("case:" + case["id"], "read", utc_stamp(), progress_file)
    return 0


def solution_text(cid, data=None, header=True):
    case = _case(cid, data)
    if not case:
        return f"No case {cid!r}."
    s = case["solution"]
    out = ([f"SUMMARY {case['id']}: {case['title']}", ""] if header else ["SUMMARY"]) + ["WHAT HAPPENED (timeline)"] + [f"  {x}" for x in s["timeline"]]
    out += ["", "ATT&CK"] + [f"  {x}" for x in s["attack"]] + ["", "RESPONSE"] + [f"  {n}. {x}" for n, x in enumerate(s["response"], 1)]
    out += ["", "LESSONS"] + [f"  - {x}" for x in s["lessons"]]
    out.append("\nTeaching content: synthetic events, not evidence. MIT License | Educational & lab use only (no warranties).")
    return "\n".join(out)
