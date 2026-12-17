

# --------------------------------------------------------------------------- log origin from journald (v5.6.8)
# rsyslog's text files say which program a line claims to come from ("sshd[812]: …"), and any user can write such a line
# with `logger -t sshd`. journald records, beside each message, fields the sending program cannot set: the executable
# (_EXE), its user (_UID) and PID (_PID, from the kernel's socket credentials) and how it arrived (_TRANSPORT). The
# alerts still come from the files (the path proven on this computer); journald is read beside them to confirm who
# wrote each line that claims to be a system program, and to say so on every auth.log / syslog alert.
_SSHD = {"/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/lib/openssh/sshd-auth",
         "/usr/libexec/openssh/sshd-session", "/usr/libexec/openssh/sshd-auth"}
LOG_SENDERS = {
    "sshd": _SSHD, "sshd-session": _SSHD, "sshd-auth": _SSHD,
    "sudo": {"/usr/bin/sudo"}, "su": {"/usr/bin/su"}, "pkexec": {"/usr/bin/pkexec"},
    "login": {"/usr/bin/login"}, "systemd-logind": {"/usr/lib/systemd/systemd-logind"},
    "polkitd": {"/usr/lib/polkit-1/polkitd"}, "CRON": {"/usr/sbin/cron"}, "cron": {"/usr/sbin/cron"},
    "auditd": {"/usr/sbin/auditd"}, "opensnitchd": {"/usr/bin/opensnitchd", "/usr/local/bin/opensnitchd"},
    "lightdm": {"/usr/sbin/lightdm"},
    **{n: {f"/usr/sbin/{n}", f"/usr/bin/{n}"} for n in ("useradd", "usermod", "userdel", "groupadd", "groupdel",
                                                        "groupmod", "gpasswd", "passwd", "chpasswd", "chage", "chsh")},
}
# Programs that only ever log as root: when journald could not read the sender's executable (it exited at once, as
# `logger` does), a non-root sender is enough to know the line is not theirs.
ROOT_SENDERS = {"sshd", "sshd-session", "sshd-auth", "systemd-logind", "CRON", "cron", "auditd", "useradd", "usermod",
                "userdel", "groupadd", "groupdel", "groupmod", "chpasswd", "lightdm"}
KERNEL_TRANSPORTS = {"kernel", "audit"}
# A service's first lines can carry the details of systemd's spawner instead of the program's: journald caches each
# sender's details by PID and read them while systemd-executor was still preparing the program (seen on Linux Mint 22
# at boot: _EXE=/usr/lib/systemd/systemd-executor, _COMM=(cron), uid 0). Only systemd (root) can be that sender.
SYSTEMD_SPAWNERS = {"/usr/lib/systemd/systemd-executor", "/usr/lib/systemd/systemd", "/lib/systemd/systemd-executor",
                    "/lib/systemd/systemd"}
JOURNAL_FIELDS = ("MESSAGE", "SYSLOG_IDENTIFIER", "SYSLOG_PID", "_EXE", "_COMM", "_UID", "_PID", "_TRANSPORT",
                  "_SYSTEMD_UNIT", "_HOSTNAME")
ORIGIN_MEMORY = 2048                    # recent journal entries kept to confirm the origin of file lines


def _jstr(v):
    """journald JSON gives a string, a list of byte values (binary-safe), or null."""
    if isinstance(v, list):
        try:
            return bytes(v).decode("utf-8", "replace")
        except (TypeError, ValueError):
            return ""
    return "" if v is None else str(v)


CRON_SHELLS = {"/usr/bin/dash", "/bin/dash", "/usr/bin/sh", "/bin/sh", "/usr/bin/bash", "/bin/bash"}
CRON_CMD_RE = re.compile(r"^\(([a-z_][a-z0-9_.-]{0,31})\) CMD \(")


def _cron_exec_race(ident, exe, uid, message):
    """cron's child writes '(user) CMD (...)' and at once becomes the job's shell; when journald reads the sender, its
    program is already that shell (seen on a real computer: sysstat's debian-sa1 job, exe /usr/bin/dash, uid 0). A shell
    alone cannot write to the log socket (that needs logger, socat or a script interpreter, whose program shows), so this
    narrow case is the race, not a forgery: the CMD format, a shell, and root or the job's own user."""
    if ident not in ("CRON", "cron") or exe not in CRON_SHELLS:
        return False
    m = CRON_CMD_RE.match(message or "")
    if not m:
        return False
    if uid == "0":
        return True
    try:
        import pwd
        return str(pwd.getpwnam(m.group(1)).pw_uid) == uid
    except (KeyError, ImportError):
        return False


PKEXEC_CMD_RE = re.compile(r"Executing command \[USER=([^\]]+)\].*\[COMMAND=([^\]\s]+)")


def _pkexec_exec_race(ident, exe, uid, message):
    """pkexec writes 'Executing command [USER=root] ... [COMMAND=/path ...]' and at once becomes that command; journald
    then reads the command's program as the sender (seen on a real computer: the dashboard's self-check, exe
    /usr/bin/python3.12 for COMMAND=/usr/bin/python3). Accepted only when the sender is exactly the announced program
    (links followed) or the interpreter named on its first line, running as the announced user."""
    if ident != "pkexec" or not exe:
        return False
    m = PKEXEC_CMD_RE.search(message or "")
    if not m:
        return False
    try:
        import pwd
        if str(pwd.getpwnam(m.group(1)).pw_uid) != uid:
            return False
    except (KeyError, ImportError):
        return False
    target = m.group(2)
    allowed = {os.path.realpath(target)}
    try:
        with open(target, "rb") as f:
            first = f.readline(200)
        if first.startswith(b"#!"):
            allowed.add(os.path.realpath(first[2:].decode("utf-8", "replace").split()[0]))
    except (OSError, IndexError):
        pass
    return os.path.realpath(exe) in allowed


def log_origin(entry):
    """(verdict, why) for one journald entry: 'spoofed' when the message claims a system program that did not send it,
    'verified' when it did, 'unverified' when journald could not tell, None when it claims no program we check."""
    ident = _jstr(entry.get("SYSLOG_IDENTIFIER"))
    transport = _jstr(entry.get("_TRANSPORT"))
    exe, uid = _jstr(entry.get("_EXE")), _jstr(entry.get("_UID"))
    if ident == "kernel":
        if transport in KERNEL_TRANSPORTS:
            return "verified", "kernel (journald transport 'kernel')"
        return "spoofed", f"claims to be the kernel but arrived as '{transport or '?'}' from {exe or '?'} (uid {uid or '?'})"
    expected = LOG_SENDERS.get(ident)
    if not expected or transport in KERNEL_TRANSPORTS:
        return None, ""
    comm = _jstr(entry.get("_COMM"))
    names = {os.path.basename(x)[:15] for x in expected}
    inner = comm[1:].rstrip(")") if comm.startswith("(") else ""      # "(cron)"; a long name loses its ")" at 15
    if exe in SYSTEMD_SPAWNERS and uid == "0" and len(inner) >= 3 \
            and any(os.path.basename(x).startswith(inner) for x in expected):
        return "verified", f"{ident} started by systemd (journald still had the details of {exe}, which started it)"
    if exe:
        if exe in expected:
            return "verified", f"{exe} (uid {uid or '?'}, pid {_jstr(entry.get('_PID')) or '?'})"
        if _pkexec_exec_race(ident, exe, uid, _jstr(entry.get("MESSAGE"))):
            return "verified", f"pkexec, already running the command it announced ({exe}, uid {uid})"
        if _cron_exec_race(ident, exe, uid, _jstr(entry.get("MESSAGE"))):
            return "verified", f"cron's child, already running the job's shell {exe} when journald read it (uid {uid})"
        return "spoofed", f"claims '{ident}' but was sent by {exe} (comm {comm or '?'}, uid {uid or '?'})"
    # A short-lived sender (logger) is gone before journald reads its executable, but its process name is kept
    # (seen on a real journald: _EXE empty, _COMM=logger). The kernel limits the name to 15 characters.
    if comm and comm not in names:
        return "spoofed", f"claims '{ident}' but was sent by the process '{comm}' (uid {uid or '?'}; it had already exited)"
    if uid and uid != "0" and ident in ROOT_SENDERS:
        return "spoofed", f"claims '{ident}', which logs only as root, but was sent by uid {uid} (comm {_jstr(entry.get('_COMM')) or '?'})"
    return "unverified", f"journald could not read the sender's program (uid {uid or '?'})"


def log_spoof_line(entry, why, host=None):
    host = host or sanitize_field(os.uname().nodename, 64)
    return (f"{iso_utc()} {host} cybershield-behaviour: LOG_SPOOF claimed=\"{sanitize_field(_jstr(entry.get('SYSLOG_IDENTIFIER')), 40)}\" "
            f"exe=\"{sanitize_field(_jstr(entry.get('_EXE')) or '?', 120)}\" comm=\"{sanitize_field(_jstr(entry.get('_COMM')) or '?', 40)}\" "
            f"uid={sanitize_field(_jstr(entry.get('_UID')) or '?', 12)} pid={sanitize_field(_jstr(entry.get('_PID')) or '?', 12)} "
            f"why=\"{sanitize_field(why, 200)}\" message=\"{sanitize_field(_jstr(entry.get('MESSAGE')), 300)}\"")


def _origin_key(ident, pid, message):
    return (ident, str(pid or ""), hashlib.sha256(str(message).strip().encode("utf-8", "replace")).hexdigest()[:20])


SYSLOG_LINE_RE = re.compile(r"^(?:\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2}\s+\d{1,2}\s+[\d:]{8})\s+\S+\s+([^\s:\[]+)(?:\[(\d+)\])?:\s?(.*)$")


class JournalWatch:
    """Follows journald (`journalctl -f -o json`) without ever blocking the daemon: returns the LOG_SPOOF lines for the
    behaviour log, and remembers the origin of recent messages so an alert from auth.log or syslog can say whether
    journald confirms it. Without journalctl, or when it cannot be read, it stays off and says so once."""

    def __init__(self, cmd=None, popen=None):
        self.cmd = cmd or ["journalctl", "-f", "-n", "0", "-o", "json", "--no-pager"]
        self.popen = popen or subprocess.Popen
        self.proc, self.buf, self.started = None, b"", 0.0
        self.origins = OrderedDict()
        self.state = "off"

    def _start(self):
        if self.proc is not None and self.proc.poll() is None:
            return True
        if time.monotonic() - self.started < 60 and self.state != "off":
            return False                                     # restarted less than a minute ago: wait
        self.started = time.monotonic()
        try:
            self.proc = self.popen(self.cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
            os.set_blocking(self.proc.stdout.fileno(), False)
            self.state = "on"
            return True
        except (OSError, ValueError, AttributeError) as e:
            if self.state != "unavailable":
                warn(f"journald origin check off: {e}")
            self.proc, self.state = None, "unavailable"
            return False

    def read(self, max_bytes=4 * 1024 * 1024):
        if not self._start():
            return []
        chunks = []
        try:
            while sum(map(len, chunks)) < max_bytes:
                part = self.proc.stdout.read(65536)
                if not part:
                    break
                chunks.append(part)
        except (BlockingIOError, InterruptedError):
            pass
        except (OSError, ValueError):
            return []
        lines = (self.buf + b"".join(chunks)).split(b"\n")
        self.buf = lines.pop()[-MAX_PARTIAL:]
        out = []
        for raw in lines:
            try:
                e = json.loads(raw)
            except ValueError:
                continue
            if isinstance(e, dict):
                out.append(e)
        return out

    def poll(self):
        """LOG_SPOOF lines for the entries read since the last call."""
        spoofs = []
        for e in self.read():
            verdict, why = log_origin(e)
            if verdict is None:
                continue
            ident, msg = _jstr(e.get("SYSLOG_IDENTIFIER")), _jstr(e.get("MESSAGE"))
            pid = _jstr(e.get("SYSLOG_PID")) or _jstr(e.get("_PID"))
            self.origins[_origin_key(ident, pid, msg)] = (verdict, why)
            self.origins[_origin_key(ident, "", msg)] = (verdict, why)       # lines written without a [pid]
            while len(self.origins) > ORIGIN_MEMORY:
                self.origins.popitem(last=False)
            if verdict == "spoofed":
                spoofs.append(log_spoof_line(e, why))
        return spoofs

    def origin_of(self, line):
        """'verified by journald: …' / 'NOT from …' / None for a syslog-format line from auth.log or syslog."""
        m = SYSLOG_LINE_RE.match(line or "")
        if not m:
            return None
        ident, pid, msg = m.group(1), m.group(2) or "", m.group(3)
        hit = self.origins.get(_origin_key(ident, pid, msg)) or self.origins.get(_origin_key(ident, "", msg))
        if not hit:
            return None if ident not in LOG_SENDERS and ident != "kernel" else (
                "not confirmed: journald has no matching entry yet" if self.state == "on" else None)
        verdict, why = hit
        return {"verified": f"verified by journald: {why}", "spoofed": f"NOT GENUINE (journald): {why}",
                "unverified": f"not confirmed: {why}"}[verdict]

    def stop(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()


def journal_origin_summary(hours=24, runner=None):
    """(rows, notes): per program a message claimed, how many journald confirmed, found forged or could not tell, over
    the last hours; plus up to 5 forged examples. Reads only; run before trusting cs-lin-043 on a new computer."""
    def _run(cmd):
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL).stdout
        except (OSError, subprocess.SubprocessError):
            return ""
    runner = runner or _run
    raw = runner(["journalctl", "--since", f"-{int(hours)}h", "-o", "json", "--no-pager",
                  "--output-fields=" + ",".join(JOURNAL_FIELDS)])
    rows, examples, read = {}, [], 0
    for line in (raw or "").splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        read += 1
        verdict, why = log_origin(e)
        if verdict is None:
            continue
        ident = _jstr(e.get("SYSLOG_IDENTIFIER"))
        r = rows.setdefault(ident, {"verified": 0, "spoofed": 0, "unverified": 0})
        r[verdict] += 1
        if verdict == "spoofed" and len(examples) < 5:
            examples.append(f"{ident}: {why} — {_jstr(e.get('MESSAGE'))[:120]}")
    notes = [f"{read} journal entries read (last {int(hours)} h)"]
    if not read:
        notes.append("nothing read: run with sudo, or as a member of the 'adm' or 'systemd-journal' group")
    return rows, notes + examples


def journal_origin_text(rows, notes):
    out = ["LOG ORIGIN — who really wrote the lines that claim a system program (journald's own fields)", "",
           f"  {'program claimed':<18} {'confirmed':>9} {'FORGED':>7} {'could not tell':>15}"]
    for ident, r in sorted(rows.items()):
        out.append(f"  {ident:<18} {r['verified']:>9} {r['spoofed']:>7} {r['unverified']:>15}")
    if not rows:
        out.append("  (no message claimed one of the programs checked)")
    out += ["", *[f"  {n}" for n in notes], "",
            "FORGED = sent by another program or user (cs-lin-043). If a program of yours shows up there, it logs under a "
            "system program's name: rename its tag. 'could not tell' = the sender exited before journald could read it.",
            "MIT License | no warranty."]
    return "\n".join(out)


class LineDeduper:
    """rsyslog can write the same OpenSnitch event twice (from journald and from the socket): count it once."""

    def __init__(self, size=512):
        self.recent = deque(maxlen=size)
        self.seen = set()

    @staticmethod
    def key(line):
        if "CONNECTION - [" not in line:
            return None
        return line.split(": ", 1)[1] if ": " in line else line     # drop the syslog timestamp and host

    def duplicate(self, line):
        k = self.key(line)
        if k is None:
            return False
        if k in self.seen:
            return True
        if len(self.recent) == self.recent.maxlen:
            self.seen.discard(self.recent[0])
        self.recent.append(k)
        self.seen.add(k)
        return False


def run_daemon(cfg=None, poll_sec=3.0, reload_sec=30.0):
    cfg = cfg or load_config()
    mp = mirror_path(cfg)
    mirror_present_at_start = bool(mp) and os.path.isdir(os.path.dirname(mp))
    maintain_mirror(cfg, mirror_present_at_start)
    rules = load_sigma_rules("linux")
    follower = LogFollower(watch_paths(rules, cfg), from_end=True)
    correlator = AlertCorrelator()
    fim = FileIntegrityMonitor(cfg)
    health = HealthMonitor()
    deduper = LineDeduper()
    assembler = AuditEventAssembler()
    lineage = ProcessLineage()
    journal = JournalWatch()
    try:
        blackbox = BlackBox(cfg)
    except OSError as e:
        blackbox = None
        warn(f"black box: {e}")
    intel = IntelMatcher(cfg)
    last_reload = time.monotonic()
    last_beat = None
    last_drift = time.monotonic() - DRIFT_INTERVAL_SEC + 600          # first snapshot 10 min after start, not at boot
    last_seal = time.monotonic() - SEAL_INTERVAL_SEC + 900            # first seal 15 min after start
    print(f"[cybershield] daemon {__version__} watching: {', '.join(follower.state) or 'nothing'}; "
          f"file integrity monitoring every {FIM_INTERVAL_SEC}s; heartbeat every {HEARTBEAT_SEC // 60} min", flush=True)
    while True:
        try:
            try:
                fim.scan()
            except OSError as e:
                warn(f"file integrity monitoring: {e}")
            try:
                health.check()
                if last_beat is None or time.monotonic() - last_beat >= HEARTBEAT_SEC:
                    last_beat = time.monotonic()
                    write_heartbeat(cfg, rules, len([k for k in (fim._load() or {}) if k != "__meta__"]), health.state)
            except OSError as e:
                warn(f"health monitor: {e}")
            if time.monotonic() - last_seal >= SEAL_INTERVAL_SEC:
                last_seal = time.monotonic()
                try:
                    write_seal(cfg)
                except OSError as e:
                    warn(f"daily seal: {e}")
            if time.monotonic() - last_drift >= DRIFT_INTERVAL_SEC:
                last_drift = time.monotonic()
                try:
                    run_drift(cfg)
                except OSError as e:
                    warn(f"what-changed snapshot: {e}")
            if time.monotonic() - last_reload >= reload_sec:
                cfg, rules = load_config(), load_sigma_rules("linux")
                for p in watch_paths(rules, cfg):
                    follower.add(p, from_end=True)
                maintain_mirror(cfg, mirror_present_at_start)
                last_reload = time.monotonic()
            persist_change = False

            def emit(al, source):
                al.pop("path_exclude", None)                     # rule logic, not part of the stored alert
                al.pop("rotate_logs", None)
                tree = alert_lineage(lineage, al, al.get("_line"))
                full = al.get("_line") or ""
                al = correlator.submit(al)
                if al and tree:
                    al["lineage"] = sanitize_field(tree, 400)
                if al and full and source.endswith(("/auth.log", "/syslog")):
                    origin = journal.origin_of(full)
                    if origin:
                        al["origin"] = sanitize_field(origin, 300)
                if al and full and not al.get("occurrences"):
                    al["evidence"] = sanitize_field(full, 2000)        # the whole log line, for the lesson on this alert
                if al and full and full.startswith("type="):
                    al["fields"] = audit_fields(full)                   # named fields: exceptions and questions use them
                if al and al.get("skip_during_shutdown") and system_shutting_down():
                    return                                       # every service stops when the machine shuts down
                if al:
                    al["source"] = source
                    process_alert(cfg, al)
            try:
                write_behaviour(journal.poll())          # LOG_SPOOF lines: read back from behaviour.log next poll
            except OSError as e:
                warn(f"journald origin check: {e}")
            for source, line in follower.poll():
                if blackbox is not None:
                    try:
                        blackbox.write(source, line)             # every line, before anything else decides about it
                    except OSError as e:
                        warn(f"black box: {e}")
                intel.check(source, line)                        # a match is written to intel.log, read on the next poll
                if deduper.duplicate(line):
                    continue
                if source == AUDIT_LOG:
                    assembler.note(line)
                    started = lineage.observe(line)
                    if started:
                        try:
                            write_behaviour(behaviour_events(lineage, started))    # read back on the next poll
                        except OSError as e:
                            warn(f"behaviour log: {e}")
                if 'key="cs_persist"' in line:          # auditd saw a persistence location change: scan now, not in 60 s
                    persist_change = True
                for al in evaluate_sigma_alerts(line, rules, source):
                    if (source == AUDIT_LOG or al.get("path_exclude") or al.get("rotate_logs")) and assembler.hold(line, al):
                        continue                                 # decided once the event's records are read (its evidence)
                    emit(al, source)
                for al in assembler.observe(line):
                    emit(al, source)
            for al in assembler.tick():
                emit(al, AUDIT_LOG)
            if blackbox is not None:
                try:
                    blackbox.tick()
                except OSError as e:
                    warn(f"black box: {e}")
            if persist_change:
                try:
                    fim.scan(force=True)                 # its lines go to fim.log, read on the next poll (3 s)
                except OSError as e:
                    warn(f"file integrity monitoring: {e}")
        except Exception as e:  # noqa: BLE001 - keep the daemon alive, systemd restarts on fatal errors
            warn(f"loop error: {e}")
        time.sleep(poll_sec)


def read_alerts(cfg, limit=10):
    path = vault_paths(cfg)["alerts"]
    try:
        with open(path, "r", encoding="utf-8") as f:
            tail = deque((l for l in f if l.strip()), maxlen=max(1, limit))
    except FileNotFoundError:
        return []
    out = []
    for l in reversed(tail):
        try:
            out.append(json.loads(l))
        except ValueError:
            continue
    return out
