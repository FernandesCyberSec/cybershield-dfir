

# --------------------------------------------------------------------------- unified timeline (v6.0)

# Unified timeline (v6.0): every source this computer keeps, on one UTC clock. Investigators rebuild "what happened, in
# which order" first (NIST SP 800-86 §3.3; SANS FOR508 "super timeline"); separate logs in separate time formats hide the
# order. Sources: the vault (alerts, decisions, seals, acquisitions), auditd (every program run, with its login user),
# the journal (logins, sudo, su, pkexec) and the self-check's failures. Export: CSV in Timesketch's import format
# (message, datetime, timestamp_desc), so the same timeline opens in Google's Timesketch (Apache 2.0).
TIMELINE_VAULT_RE = re.compile(r"^\[(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)\] \[HOST:[^\]]*\] \[CVSS:([\d.]+)\] \[([A-Z_]+)\] "
                               r"\[([^\]]*)\] (.*?) \| PREV_HASH:")
TIMELINE_JOURNAL_COMMS = ("sshd", "sudo", "su", "systemd-logind", "pkexec", "login", "gdm-password")
TIMELINE_JOURNAL_KEEP = re.compile(r"Accepted |Failed |Invalid user|authentication failure|incorrect password|COMMAND=|"
                                   r"session opened|New session|Removed session|Executing command", re.I)
TIMELINE_USER_RES = (r"(?:Accepted|Failed) \S+ for (?:invalid user )?([\w.-]+?) from", r"session opened for user ([\w.-]+?)\(",
                     r"of user ([\w.-]+?)\.?$", r"user=([\w.-]+)", r"Invalid user ([\w.-]+)")
TIMELINE_AUSEARCH_TIMEOUT = 120


def ausearch_since(args, since, timeout=TIMELINE_AUSEARCH_TIMEOUT):
    """(output, note): ausearch from the exact start time, in the C locale so that both the -ts argument and the dates it
    prints have one known format. A keyword such as 'yesterday' read a whole day's records for a one-hour question and,
    on a busy day, ran past the 10 s of command_output, which then returned nothing without saying so."""
    lt = time.localtime(since)
    cmd = ["ausearch"] + args + ["-ts", time.strftime("%m/%d/%y", lt), time.strftime("%H:%M:%S", lt), "-i"]
    env = dict(os.environ, LC_ALL="C", LANG="C")
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL, env=env)
    except subprocess.TimeoutExpired:
        return "", f"auditd: ausearch took longer than {timeout} s; ask for fewer hours (--hours)"
    except OSError:
        return "", "auditd: ausearch is not installed"
    if r.returncode != 0 and "<no matches>" not in (r.stderr or ""):
        return r.stdout or "", ("" if r.stdout else f"auditd: ausearch failed ({(r.stderr or '').strip()[:120] or r.returncode}); "
                                "it needs sudo")
    return r.stdout or "", ""


def _iso_epoch(text):
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def timeline_vault(cfg, since):
    rows = []
    try:
        with open(vault_paths(cfg)["log"], encoding="utf-8", errors="replace") as f:
            for line in f:
                m = TIMELINE_VAULT_RE.match(line)
                t = _iso_epoch(m.group(1)) if m else None
                if t is None or t < since:
                    continue
                sev, mitre, text = m.group(3), m.group(4), m.group(5)
                kind = {"SEALED": "evidence", "CONFIG": "change", "TRIAGE": "decision", "ACCEPTED": "change",
                        "CONTAINED": "response", "RESPONSE": "response", "LAB": "lab",
                        "MAINTENANCE": "maintenance"}.get(sev, "alert")
                rows.append({"t": t, "source": "vault", "kind": kind, "severity": sev if kind == "alert" else "",
                             "user": "", "text": re.sub(r" \[EVIDENCE:sha256:[0-9a-f]+\]", "", text)
                             + (f" ({mitre})" if kind == "alert" and mitre not in ("", "-") else "")})
    except OSError as e:
        return [], [f"vault not read ({e.strerror}): run with sudo"]
    return rows, []


def timeline_exec(since, runner=None):
    """Programs run (auditd key cs_exec), with the login user (auid) that started them."""
    if runner:
        out, note = runner(["ausearch", "-k", "cs_exec", "-ts", "since", "-i"]) or "", ""
    else:
        out, note = ausearch_since(["-k", "cs_exec"], since)
    events, order = {}, []
    for line in out.splitlines():
        m = re.search(r"msg=audit\((\d\d)/(\d\d)/(\d{4}|\d\d) (\d\d):(\d\d):(\d\d)[.\d]*:(\d+)\)", line)
        if not m:
            continue
        mo, d, y, h, mi, se = (int(x) for x in m.groups()[:6])
        y += 2000 if y < 100 else 0                                   # the C locale prints two-digit years
        serial = m.group(7)
        ev = events.get(serial)
        if ev is None:
            ev = events[serial] = {"t": time.mktime((y, mo, d, h, mi, se, 0, 0, -1)), "user": "", "cmd": "",
                                   "pid": "", "ppid": ""}
            order.append(serial)
        if line.startswith("type=SYSCALL"):
            u = re.search(r" auid=(\S+)", line)
            ev["user"] = u.group(1) if u else ""
            for k in ("pid", "ppid"):
                v = re.search(rf" {k}=(\d+)", line)
                ev[k] = v.group(1) if v else ""
        elif line.startswith("type=PROCTITLE"):
            ev["cmd"] = re.sub(r"^.*?proctitle=", "", line).strip()[:300]
    rows = [{"t": e["t"], "source": "auditd", "kind": "exec", "severity": "", "user": e["user"], "text": e["cmd"],
             "pid": e["pid"], "ppid": e["ppid"]}
            for e in (events[s] for s in order) if e["cmd"] and e["t"] >= since]
    return group_processes(rows), ([note] if note else [] if out else ["auditd: no programs run in the period"])


def group_processes(rows, window=3600):
    """Each program run is tied to the first program of its process tree (by pid/ppid, within an hour): an installer
    that runs 300 commands is one row "(+300 commands it started)", the way EDR consoles show process trees. The
    commands a person typed in a terminal stay rows of their own (the shell itself started before the period)."""
    by_pid = {}                                           # pid -> (root row, last time seen)
    for r in sorted(rows, key=lambda r: r["t"]):
        r.setdefault("children", 0)
        link = by_pid.get(r.get("ppid")) or by_pid.get(r.get("pid"))      # its parent, or itself after an exec
        if link and r["t"] - link[1] <= window:
            root = link[0]
            root["children"] += 1
            r["parent"] = root["text"]
        else:
            root = r
        if r.get("pid"):
            by_pid[r["pid"]] = (root, r["t"])
    return rows


def timeline_logins(since, runner=None):
    """Logins, sudo, su and pkexec from the journal (UTC to the microsecond)."""
    out = (runner or command_output)(["journalctl", "-o", "json", "--no-pager", "--since", f"@{int(since)}"]
                                     + [f"_COMM={c}" for c in TIMELINE_JOURNAL_COMMS]) or ""
    rows = []
    for line in out.splitlines():
        try:
            j = json.loads(line)
        except ValueError:
            continue
        msg = str(j.get("MESSAGE", ""))
        if not TIMELINE_JOURNAL_KEEP.search(msg) or msg.startswith("pam_unix(sudo:session)"):
            continue                                       # sudo's session line repeats its COMMAND= line
        actor = re.match(r"\s*([\w.-]+) : ", msg)                # sudo: "mint : TTY=... ; USER=root ; COMMAND=..."
        found = next((m for m in (re.search(rx, msg) for rx in TIMELINE_USER_RES) if m), None)
        user = actor.group(1) if actor else (found.group(1) if found else "")
        rows.append({"t": int(j.get("__REALTIME_TIMESTAMP", 0)) / 1e6, "source": "journal",
                     "kind": "login" if j.get("_COMM") in ("sshd", "systemd-logind", "login", "gdm-password") else "privilege",
                     "severity": "", "user": user, "text": f"{j.get('_COMM', '')}: {msg}"[:300]})
    return rows, []


TIMELINE_TAIL_BYTES = 16 * 2**20
SURICATA_FAST_LOG = "/var/log/suricata/fast.log"
SURICATA_FAST_RE = re.compile(r"^(\d\d)/(\d\d)/(\d{4})-(\d\d):(\d\d):(\d\d)\.\d+\s+\[\*\*\] \[[\d:]+\] (.*?) \[\*\*\]"
                              r"(?: \[Classification: [^\]]*\])? \[Priority: (\d)\] \{(\w+)\} (\S+) -> (\S+)")


def _tail_lines(path, size=TIMELINE_TAIL_BYTES):
    """The last `size` bytes of a log as lines (a busy log is never read whole); [] when it cannot be read."""
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            end = f.tell()
            f.seek(max(0, end - size))
            lines = f.read().decode("utf-8", "replace").splitlines()
        return lines[1:] if end > size else lines            # the first line may be cut
    except OSError:
        return []


def timeline_fim(since, path=None):
    """Files changed, created or removed in the watched places (CyberShield's integrity monitor, UTC)."""
    rows = []
    for line in _tail_lines(path or FIM_LOG):
        if "cybershield-fim: " not in line or "cybershield-fim: BASELINE" in line:
            continue
        t = _iso_epoch(line.split(" ", 1)[0])
        if t is None or t < since:
            continue
        m = re.search(r"cybershield-fim: (\S+) category=(\S+) path=(\S+)", line)
        if m:
            rows.append({"t": t, "source": "fim", "kind": "file", "severity": "", "user": "",
                         "text": f"{m.group(1)} {m.group(3)} ({m.group(2)})"})
    return rows, []


def timeline_suricata(since, path=None):
    """Network alerts from Suricata's fast.log (its times are local: converted to UTC here)."""
    rows = []
    for line in _tail_lines(path or SURICATA_FAST_LOG):
        m = SURICATA_FAST_RE.match(line)
        if not m:
            continue
        mo, d, y, h, mi, se = (int(x) for x in m.groups()[:6])
        t = time.mktime((y, mo, d, h, mi, se, 0, 0, -1))
        if t < since:
            continue
        strip = lambda a: re.sub(r":\d+$", "", a) if a.count(":") == 1 else re.sub(r"\]?:\d+$", "", a)  # noqa: E731
        # Source ports change with every connection: without them, the same signature between the same two hosts
        # collapses into one row with a count.
        rows.append({"t": t, "source": "network", "kind": "suricata", "severity": f"P{m.group(8)}", "user": "",
                     "text": f"{m.group(7)} {{{m.group(9)}}} {strip(m.group(10))} -> {m.group(11)}"[:300]})
    return rows, []


def timeline_health(since, path=None):
    rows = []
    try:
        with open(path or HEALTH_LOG, encoding="utf-8", errors="replace") as f:
            for line in f:
                t = _iso_epoch(line.split(" ", 1)[0])
                if t is not None and t >= since and "LAYER_FAIL" in line:
                    m = re.search(r'check="([^"]*)" detail="([^"]*)"', line)
                    rows.append({"t": t, "source": "health", "kind": "self-check", "severity": "", "user": "",
                                 "text": f"{m.group(1)}: {m.group(2)}" if m else line.strip()[:300]})
    except OSError:
        pass
    return rows, []


def unified_timeline(cfg, hours=24, now=None, runner=None, health_path=None, fim_path=None, suricata_path=None):
    """(rows, notes): every source on one UTC clock, oldest first; consecutive repeats of the same row become one row with
    a count (a loop of 500 'cut' is one line)."""
    since = (now or time.time()) - hours * 3600
    rows, notes = [], []
    for fn in (lambda: timeline_vault(cfg, since), lambda: timeline_exec(since, runner),
               lambda: timeline_logins(since, runner), lambda: timeline_health(since, health_path),
               lambda: timeline_fim(since, fim_path or (os.devnull if health_path else None)),
               lambda: timeline_suricata(since, suricata_path or (os.devnull if health_path else None))):
        r, n = fn()
        rows += r
        notes += n
    rows.sort(key=lambda r: r["t"])
    out = []
    for r in rows:
        if out and (out[-1]["source"], out[-1]["text"], out[-1]["user"], bool(out[-1].get("parent"))) == \
                (r["source"], r["text"], r["user"], bool(r.get("parent"))) and not r.get("children"):
            out[-1]["count"] += 1
        else:
            out.append(dict(r, count=1))
    return out, notes


def _utc_text(t, ms=False):
    dt = datetime.fromtimestamp(t, timezone.utc)
    return f"{dt:%Y-%m-%d %H:%M:%S}" + (f".{dt.microsecond // 1000:03d}" if ms else "") + "Z"


TIMELINE_STACK_MIN = 5


def stack_repeats(rows, least=TIMELINE_STACK_MIN):
    """Rows that come back `least` times or more (a cron job, a command a script runs in a loop) become one row at their
    first time, with how many and until when ("stacking", as timeline tools do). Commands run inside a subshell $(...) cannot
    be tied to their parent: the subshell is a fork without an exec, and auditd records execs only."""
    groups = {}
    for r in rows:
        groups.setdefault((r["source"], r["kind"], r["text"], r["user"]), []).append(r)
    out, done = [], set()
    for r in rows:
        k = (r["source"], r["kind"], r["text"], r["user"])
        g = groups[k]
        n = sum(x["count"] for x in g)
        if n < least:
            out.append(r)
        elif k not in done:
            done.add(k)
            out.append(dict(r, count=n, until=g[-1]["t"], children=sum(x.get("children", 0) for x in g)))
    return out


def timeline_text(rows, notes, hours, limit=200, detail=False):
    total = len(rows)
    if not detail:
        rows = stack_repeats([r for r in rows if not r.get("parent")])
    head = [f"UNIFIED TIMELINE — the last {hours:g} h on one UTC clock (vault, programs run, logins and privilege, "
            f"file integrity, network alerts, self-check failures); {len(rows)} row(s)" + ("" if detail or total == len(rows) else
                                                           f" from {total}: commands started by others folded in, "
                                                           f"repeats of {TIMELINE_STACK_MIN} or more stacked (--all shows "
                                                           "every row)")]
    if len(rows) > limit:
        head.append(f"(the oldest {len(rows) - limit} row(s) left out; all of them: --timeline-csv FILE)")
        rows = rows[-limit:]
    body = []
    for r in rows:
        tag = r["kind"] + (f" {r['severity']}" if r["severity"] else "")
        who = f"[{r['user']}] " if r["user"] and r["user"] not in ("unset", "-1") else ""
        body.append(f"{_utc_text(r['t'])}  {r['source']:<7} {tag:<16} {'  └ ' if r.get('parent') else ''}{who}{r['text']}"
                    + (f"   (×{r['count']} until {_utc_text(r['until'])[11:]})" if r.get("until") and r["count"] > 1
                       else f"   (×{r['count']})" if r["count"] > 1 else "")
                    + (f"   (+{r['children']} command(s) it started)" if r.get("children") and not detail else ""))
    return "\n".join(head + [""] + (body or ["(nothing in this period)"]) + ([""] + [f"Note: {n}" for n in notes] if notes else []))


def write_timeline_csv(rows, path):
    """CSV in Timesketch's import format: message, datetime (ISO 8601), timestamp_desc, plus extra columns."""
    import csv
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["message", "datetime", "timestamp_desc", "source", "kind", "severity", "user", "count", "started_by"])
        for r in rows:
            dt = datetime.fromtimestamp(r["t"], timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
            w.writerow([r["text"], dt, {"vault": "Recorded in the vault", "auditd": "Program run", "journal": "Logged",
                                        "health": "Self-check failure", "fim": "File changed",
                                        "network": "Network alert"}.get(r["source"], "Event"),
                        r["source"], r["kind"], r["severity"], r["user"], r["count"], r.get("parent", "")])
    return len(rows)
