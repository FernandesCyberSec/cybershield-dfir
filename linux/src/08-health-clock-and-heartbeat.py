

# --------------------------------------------------------------------------- health: clock and heartbeat (v4.12)

HEALTH_LOG = "/var/log/cybershield/health.log"
HEALTH_INTERVAL_SEC = 300        # NTP state is checked every 5 min
NTP_GRACE_SEC = 900              # no alert while the machine has been up less than 15 min (NTP still starting)
CLOCK_JUMP_SEC = 120             # wall clock moving this much against the boot clock is reported
HEARTBEAT_SEC = 900              # one heartbeat record in the SIEM export every 15 min


RTC_EPOCH = "/sys/class/rtc/rtc0/since_epoch"
RTC_MAX_DRIFT_SEC = 60


def rtc_check(runner=None, epoch_path=RTC_EPOCH, now=None):
    """(status, check, detail) for the hardware clock (RTC). Kept in local time it jumps at every daylight-saving
    change and on dual boot, and a large drift shows up after every boot until NTP corrects it (CLOCK_JUMP)."""
    name = "Hardware clock (RTC)"
    runner = runner or command_output
    local = runner(["timedatectl", "show", "-p", "LocalRTC", "--value"]).strip().lower()
    if local == "yes":
        return ("WARN", name, "kept in local time: times jump at daylight-saving changes and dual boot. "
                "If Windows is not installed alongside: sudo timedatectl set-local-rtc 0")
    try:
        with open(epoch_path, "r", encoding="ascii") as f:
            rtc = int(f.read().strip())
    except (OSError, ValueError):
        return ("OK" if local == "no" else "WARN", name,
                "kept in UTC" if local == "no" else "state unknown (no timedatectl or no /sys/class/rtc)")
    drift = rtc - int(now or time.time())
    if abs(drift) > RTC_MAX_DRIFT_SEC:
        return ("WARN", name, f"kept in UTC but {abs(drift)} s {'ahead of' if drift > 0 else 'behind'} the system clock: "
                "every boot starts with the wrong time until NTP corrects it. With NTP synchronised: sudo hwclock --systohc "
                "(package util-linux-extra on recent Debian/Ubuntu/Mint), or reboot after NTP sync")
    return ("OK", name, f"kept in UTC, {abs(drift)} s from the system clock")


def ntp_status():
    """'yes', 'no' or 'unknown' (no timedatectl)."""
    v = run_safe(["timedatectl", "show", "-p", "NTPSynchronized", "--value"]).strip().lower()
    return v if v in ("yes", "no") else "unknown"


def boot_clock():
    """Seconds since boot, counting suspend (CLOCK_BOOTTIME), so a resume is not mistaken for a clock change."""
    try:
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    except (AttributeError, OSError):
        return time.monotonic()


DISK_PATHS = ("/", "/var/log")          # the system, and where the logs and the vault are written
DISK_WARN_PCT = 90                      # DISK_LOW (cs-lin-038)
DISK_CRIT_PCT = 97                      # DISK_CRITICAL (cs-lin-038)
DISK_CLEAR_PCT = 85                     # DISK_OK once usage falls back below this


def disk_usage(path, statvfs=os.statvfs):
    """(percent used as df shows it, bytes free for ordinary users, total bytes) of the filesystem holding `path`."""
    st = statvfs(path)
    used = (st.f_blocks - st.f_bfree) * st.f_frsize
    avail = st.f_bavail * st.f_frsize
    return (100.0 * used / (used + avail) if used + avail else 0.0), avail, st.f_blocks * st.f_frsize


def _gib(n):
    return f"{n / 2**30:.1f}GiB"


def disk_checks(paths=DISK_PATHS, statvfs=os.statvfs, stat=os.stat):
    """[(path, percent, free)] for each different filesystem among `paths` (/var/log is often on the same one as /)."""
    seen, out = set(), []
    for p in paths:
        try:
            dev = stat(p).st_dev
            if dev in seen:
                continue
            seen.add(dev)
            pct, free, _ = disk_usage(p, statvfs)
            out.append((p, pct, free))
        except OSError:
            continue
    return out


def system_disk_check(paths=DISK_PATHS, statvfs=os.statvfs, stat=os.stat):
    name = "System disk"
    rows = disk_checks(paths, statvfs, stat)
    if not rows:
        return ("WARN", name, "could not read the disk usage")
    worst = max(rows, key=lambda r: r[1])
    detail = "; ".join(f"{p} {pct:.0f}% used, {_gib(free)} free" for p, pct, free in rows)
    if worst[1] >= DISK_CRIT_PCT:
        return ("FAIL", name, detail + f": {worst[0]} is nearly full; programs, logs and the vault cannot write. "
                "Free space now (cybershield --playbook cs-lin-038)")
    if worst[1] >= DISK_WARN_PCT:
        return ("WARN", name, detail + f": above {DISK_WARN_PCT}%, free space before it fills (cybershield --playbook cs-lin-038)")
    return ("OK", name, detail)


DISK_HEALTH_SEC = 6 * 3600              # SMART / NVMe health read every 6 h (cs-lin-041)
DISK_HEALTH_STATE = "/var/log/cybershield/disk-health.json"
DISK_WEAR_PCT = 90                      # NVMe 'percentage used' (the maker's endurance estimate) worth a warning
# Counters that only grow on a failing disk: SATA attributes 5, 187, 197, 198 (raw values) and the NVMe media errors.
SMART_COUNTERS = {5: "reallocated sectors", 187: "uncorrectable errors reported", 197: "sectors waiting to be reallocated",
                  198: "sectors that could not be read"}


def disk_health_read(runner=None):
    """[{dev, model, passed, counters, critical_warning, spare, spare_threshold, used_pct}] from smartctl's JSON output
    (smartmontools 7+). A disk asleep is not woken (-n standby); [] without smartctl or without root."""
    runner = runner or command_output
    scan = runner(["smartctl", "--scan"])
    out = []
    for dev in [l.split()[0] for l in scan.splitlines() if l.startswith("/dev/")]:
        try:
            j = json.loads(runner(["smartctl", "-j", "-n", "standby", "-H", "-A", dev]) or "{}")
        except ValueError:
            continue
        if not isinstance(j, dict) or "smart_status" not in j and "nvme_smart_health_information_log" not in j:
            continue
        d = {"dev": dev, "model": str(j.get("model_name") or j.get("model_family") or "?")[:60],
             "passed": (j.get("smart_status") or {}).get("passed"), "counters": {}}
        for a in (j.get("ata_smart_attributes") or {}).get("table", []):
            if a.get("id") in SMART_COUNTERS:
                d["counters"][SMART_COUNTERS[a["id"]]] = int((a.get("raw") or {}).get("value", 0)) & 0xFFFFFFFF
        nv = j.get("nvme_smart_health_information_log")
        if isinstance(nv, dict):
            d["counters"]["media errors"] = int(nv.get("media_errors", 0))
            d.update(critical_warning=int(nv.get("critical_warning", 0)), spare=nv.get("available_spare"),
                     spare_threshold=nv.get("available_spare_threshold"), used_pct=nv.get("percentage_used"))
        out.append(d)
    return out


def disk_health_problems(disks, previous=None):
    """(problems, state): one problem per disk that reports failure, a critical warning, spare at its threshold, wear
    at 90% or more, or a failure counter that rose (or is above zero the first time it is read). `state` keeps the
    counters and what was already reported, so a problem is written once, not every 6 hours."""
    previous = previous or {}
    state, problems = {}, []
    for d in disks:
        old = previous.get(d["dev"], {})
        said = set(old.get("said", []))
        found = []
        if d.get("passed") is False:
            found.append(("failed", "the disk's own self-assessment says FAILED"))
        if d.get("critical_warning"):
            found.append(("critical", f"NVMe critical warning 0x{d['critical_warning']:02x} (spare, temperature, "
                                      "reliability or read-only mode)"))
        sp, thr = d.get("spare"), d.get("spare_threshold")
        if isinstance(sp, int) and isinstance(thr, int) and sp <= thr:
            found.append(("spare", f"spare capacity {sp}% at or below its threshold {thr}%"))
        if isinstance(d.get("used_pct"), int) and d["used_pct"] >= DISK_WEAR_PCT:
            found.append((f"wear{d['used_pct'] // 10}", f"{d['used_pct']}% of the maker's rated endurance used"))
        for name, value in d.get("counters", {}).items():
            before = old.get("counters", {}).get(name)
            if (before is None and value > 0) or (before is not None and value > before):
                found.append((f"{name}={value}", f"{name} {'rose from ' + str(before) + ' to' if before is not None else 'at'} "
                                                 f"{value}"))
        for key, text in found:
            if key not in said:
                problems.append({"dev": d["dev"], "model": d["model"], "problem": text,
                                 "level": "critical" if key in ("failed", "critical", "spare") else "warning"})
                said.add(key)
        state[d["dev"]] = {"counters": d.get("counters", {}), "said": sorted(said)}
    return problems, state


def disk_health_lines(problems, host=None):
    host = host or sanitize_field(os.uname().nodename, 64)
    return [f"{iso_utc()} {host} cybershield-health: DISK_HEALTH level={p['level']} device=\"{sanitize_field(p['dev'], 40)}\" "
            f"model=\"{sanitize_field(p['model'], 60)}\" problem=\"{sanitize_field(p['problem'], 160)}\"" for p in problems]


def disk_health_check(runner=None, state_path=DISK_HEALTH_STATE):
    """Reads the disks' health, writes nothing itself; returns the health-log lines and saves the new state."""
    disks = disk_health_read(runner)
    if not disks:
        return []
    previous = _load_json_or(state_path, {})
    problems, state = disk_health_problems(disks, previous if isinstance(previous, dict) else {})
    try:
        os.makedirs(os.path.dirname(state_path), mode=0o750, exist_ok=True)
        _write_private(state_path, json.dumps(state, sort_keys=True))
    except OSError:
        pass
    return disk_health_lines(problems)


class HealthMonitor:
    """Writes clock and disk-space problems to the health log, read by Sigma rules cs-lin-022/023/038 like any other log;
    every 6 hours also the disks' own health (SMART / NVMe, cs-lin-041)."""

    def __init__(self, log_path=HEALTH_LOG, ntp=ntp_status, wall=time.time, boot=boot_clock, disks=None, smart=None):
        self.log_path, self.ntp, self.wall, self.boot = log_path, ntp, wall, boot
        self.disks = disks or disk_checks
        self.smart = smart or (lambda: disk_health_check() if os.geteuid() == 0 else [])
        self.last_smart = None
        self.ref = (wall(), boot())
        self.last_ntp_check = None
        self.reported = None          # last NTP state written ('no' or 'yes')
        self.state = "unknown"
        self.disk_level = {}          # path -> 'low' / 'critical' last written

    def _line(self, text):
        return f"{iso_utc()} {sanitize_field(os.uname().nodename, 64)} cybershield-health: {text}"

    def _disk_lines(self):
        """One line when a filesystem crosses 90% or 97%, and one when it is back under 85% (no repeats in between)."""
        out = []
        for path, pct, free in self.disks():
            level = "critical" if pct >= DISK_CRIT_PCT else "low" if pct >= DISK_WARN_PCT else None
            was = self.disk_level.get(path)
            if level and level != was and not (was == "critical" and level == "low"):
                out.append(self._line(f"DISK_{level.upper()} mount={path} used={pct:.0f}% free={_gib(free)}"))
                self.disk_level[path] = level
            elif was and pct < DISK_CLEAR_PCT:
                out.append(self._line(f"DISK_OK mount={path} used={pct:.0f}% free={_gib(free)}"))
                self.disk_level.pop(path, None)
        return out

    def check(self):
        lines = []
        wall, boot = self.wall(), self.boot()
        delta = (wall - self.ref[0]) - (boot - self.ref[1])
        if abs(delta) > CLOCK_JUMP_SEC:
            expected = datetime.fromtimestamp(self.ref[0] + (boot - self.ref[1]), timezone.utc)
            lines.append(self._line(f"CLOCK_JUMP delta={delta:+.0f}s expected={iso_utc(expected)} "
                                    f"now={iso_utc(datetime.fromtimestamp(wall, timezone.utc))} ntp={self.state}"))
        self.ref = (wall, boot)
        if self.last_ntp_check is None or boot - self.last_ntp_check >= HEALTH_INTERVAL_SEC:
            self.last_ntp_check = boot
            self.state = self.ntp()
            if self.state == "no" and boot >= NTP_GRACE_SEC and self.reported != "no":
                lines.append(self._line(f"CLOCK_UNSYNCHRONISED ntp=no uptime={int(boot)}s"))
                self.reported = "no"
            elif self.state == "yes" and self.reported == "no":
                lines.append(self._line("CLOCK_SYNCHRONISED ntp=yes"))
                self.reported = "yes"
            lines += self._disk_lines()
        if self.last_smart is None or boot - self.last_smart >= DISK_HEALTH_SEC:
            self.last_smart = boot
            try:
                lines += self.smart()
            except Exception:  # noqa: BLE001 - a disk that cannot be read must never stop the monitor
                pass
        if lines:
            os.makedirs(os.path.dirname(self.log_path), mode=0o750, exist_ok=True)
            _append_private(self.log_path, "\n".join(lines) + "\n")
        return lines


def rules_digest(paths=None):
    for p in paths or RULE_PATHS:
        if os.path.isfile(p):
            return sha256_file(p)
    return ""


def write_heartbeat(cfg, rules, fim_files=None, ntp="unknown"):
    """One record in the SIEM export (not in the vault chain): proves the sensor is alive and says what it runs."""
    rec = {"timestamp": utc_stamp(), "host": sanitize_field(os.uname().nodename, 64), "severity": "HEARTBEAT",
           "title": "CyberShield heartbeat", "version": __version__, "rules": len(rules),
           "rules_sha256": rules_digest(), "fim_files": fim_files, "ntp": ntp, "uptime_s": int(boot_clock())}
    _append_private(vault_paths(cfg)["siem"], json.dumps(rec) + "\n")
    return rec


AUDIT_SERIAL_RE = re.compile(r"msg=audit\(\d+(?:\.\d+)?:(\d+)\)")
AUDIT_FIELD_RE = re.compile(r'\b(name|cwd|nametype)=("[^"]*"|\S+)')


def _audit_value(raw):
    """auditd writes a value quoted, or hex-encoded when it holds spaces or special characters."""
    if raw.startswith('"') and raw.endswith('"'):
        return raw[1:-1]
    if raw not in ("(null)", "?") and len(raw) % 2 == 0 and re.fullmatch(r"[0-9A-Fa-f]+", raw):
        try:
            return bytes.fromhex(raw).decode("utf-8", "replace")
        except ValueError:
            return raw
    return raw


AUDIT_NAMED = ("syscall", "success", "exit", "pid", "ppid", "auid", "uid", "euid", "tty", "ses", "comm", "exe", "key")
AUDIT_ANY_FIELD_RE = re.compile(r'\b([a-z_]+)=("[^"]*"|\S+)')


def audit_fields(line):
    """The fields of an auditd SYSCALL record that say who did what: program, binary, user, session, terminal, rule key."""
    out = {}
    for k, v in AUDIT_ANY_FIELD_RE.findall(line or ""):
        if k in AUDIT_NAMED and k not in out:
            # comm, exe and key are quoted, or hex when they hold a space; the other fields are plain numbers or words
            out[k] = sanitize_field(_audit_value(v) if k in ("comm", "exe", "key") else v, 200)
    return out


class AuditEventAssembler:
    """Holds an auditd alert until the event's other records (CWD, PATH) have been read, so a rule with
    `path_exclude` can judge the files the event touched. Records of one event are written together and end with
    PROCTITLE or EOE; an event still open after `max_polls` polls is decided with what was seen."""

    def __init__(self, max_polls=2):
        self.pending = {}          # serial -> {"alerts": [...], "names": [...], "cwd": str, "age": polls, "raw": [...]}
        self.max_polls = max_polls
        self.recent = deque(maxlen=EVIDENCE_RECENT_LINES)   # (serial, line): the records read just before an alert

    def note(self, line):
        """Every audit line, before the rules see it: the raw records of an event are kept as its evidence."""
        s = self.serial(line)
        if s is None:
            return
        self.recent.append((s, line))
        ev = self.pending.get(s)
        if ev is not None and len(ev["raw"]) < EVIDENCE_MAX_RECORDS and line not in ev["raw"]:
            ev["raw"].append(line)

    @staticmethod
    def serial(line):
        m = AUDIT_SERIAL_RE.search(line)
        return m.group(1) if m else None

    def hold(self, line, alert):
        s = self.serial(line)
        if s is None:
            return False
        ev = self.pending.get(s)
        if ev is None:
            ev = self.pending[s] = {"alerts": [], "names": [], "cwd": "", "age": 0, "argv": [],
                                    "raw": [l for (rs, l) in self.recent if rs == s][:EVIDENCE_MAX_RECORDS]}
            if line not in ev["raw"] and len(ev["raw"]) < EVIDENCE_MAX_RECORDS:
                ev["raw"].append(line)
        ev["alerts"].append(alert)
        if line.startswith("type=SYSCALL"):
            # success=no exit=-2 (ENOENT): the file was not there, nothing was deleted or emptied
            ev["absent"] = " success=no " in line and re.search(r"\bexit=(-2|ENOENT)\b", line) is not None
        return True

    def observe(self, line):
        """Feeds one audit line; returns the alerts of events that ended with it."""
        s = self.serial(line)
        ev = self.pending.get(s) if s else None
        if ev is None:
            return []
        if line.startswith("type=CWD"):
            m = re.search(r'\bcwd=("[^"]*"|\S+)', line)
            ev["cwd"] = _audit_value(m.group(1)) if m else ""
        elif line.startswith("type=PATH"):
            fields = dict((k, v) for k, v in AUDIT_FIELD_RE.findall(line))
            kind = fields.get("nametype", "NORMAL")
            if kind == "PARENT" and "name" in fields:
                ev.setdefault("parents", []).append(_audit_value(fields["name"]))
            elif kind in ("NORMAL", "DELETE", "CREATE", "UNKNOWN") and "name" in fields:
                # UNKNOWN: the file was not there (a failed rm of an old rotation); its name still says what was aimed at
                ev["names"].append(_audit_value(fields["name"]))
        elif line.startswith(("type=PROCTITLE", "type=EOE")):
            if line.startswith("type=PROCTITLE"):
                m = re.search(r"\bproctitle=(\S+)", line)
                if m:
                    raw = m.group(1)
                    if raw.startswith('"'):
                        ev["argv"] = [raw.strip('"')]
                    elif re.fullmatch(r"[0-9A-Fa-f]+", raw) and len(raw) % 2 == 0:
                        ev["argv"] = [a for a in bytes.fromhex(raw).decode("utf-8", "replace").split("\x00") if a]
            return self._decide(s)
        return []

    def tick(self):
        """Once per poll: decides events whose closing record never came."""
        out = []
        for s in list(self.pending):
            self.pending[s]["age"] += 1
            if self.pending[s]["age"] >= self.max_polls:
                out += self._decide(s)
        return out

    def _decide(self, s):
        ev = self.pending.pop(s, None)
        if not ev:
            return []
        # A relative name is relative to the folder of the operation (unlinkat/renameat with a directory handle), which
        # auditd records as the PARENT item, not to the process's working folder; the latter only when no parent is known.
        # Some tools (gzip) open the folder first: auditd then records PARENT "/" and the bare name. The command line says
        # which absolute path that name came from; it is used only when its last part is exactly that name, so it can
        # never turn the name into another file.
        parents = [p for p in ev.get("parents", []) if p.startswith("/")]
        base = parents[0] if len(set(map(os.path.normpath, parents))) == 1 else (ev["cwd"] or "/")

        def resolve(n):
            if n.startswith("/"):
                return os.path.normpath(n)
            for arg in ev.get("argv", []):
                if arg.startswith("/") and os.path.basename(os.path.normpath(arg)) == n and "/" not in n:
                    return os.path.normpath(arg)
            return os.path.normpath(os.path.join(base, n))
        paths = [resolve(n) for n in ev["names"]]
        if ev.get("absent") and not paths:
            return []                                      # a failed rm of a file that did not exist: nothing happened
        out = []
        records = [sanitize_field(x, EVIDENCE_RECORD_CHARS) for x in ev.get("raw", [])[:EVIDENCE_MAX_RECORDS]]
        for al in ev["alerts"]:
            if records:
                al["records"] = list(records)           # the event's own auditd records, sealed with the alert
            pats = [_compiled(p) for p in al.get("path_exclude") or []]
            rots = [_compiled(p) for p in al.get("rotate_logs") or []]
            if paths and (pats or rots) and all(any(p.search(path) for p in pats) or _rotated(path, paths, rots)
                                                for path in paths):
                continue                                   # every file of the event is a routine rotation
            if paths:
                al["details"] = sanitize_field(f"{al.get('details', '')} | files: {', '.join(paths[:4])}", 400)
                al["files"] = [sanitize_field(x, 300) for x in paths[:8]]
            out.append(al)
        return out


EVIDENCE_MAX_RECORDS = 16            # auditd records of one event kept with its alert (SYSCALL, EXECVE, CWD, PATH, PROCTITLE)
EVIDENCE_RECORD_CHARS = 800
EVIDENCE_RECENT_LINES = 256          # audit lines remembered, so records written before the alerting one are kept too
ROTATION_FRESH_SEC = 300                  # savelog renames file.0.gz to file.1.gz within seconds of compressing it


def _fresh_archive(path, stat=None):
    """True when the next archive of a numbered log (pacct.0 -> pacct.1.gz) was written in the last few minutes. savelog
    compresses file.0 (gzip deletes it) and at once renames file.0.gz to file.1.gz, so by the time the event is judged
    file.0.gz is gone. file.1.gz exists every day, so only a freshly changed one counts (its ctime, which a rename sets)."""
    m = re.match(r"^(.*)\.(\d+)$", path)
    if not m:
        return False
    try:
        st = (stat or os.stat)(f"{m.group(1)}.{int(m.group(2)) + 1}.gz")
    except OSError:
        return False
    return abs(time.time() - st.st_ctime) <= ROTATION_FRESH_SEC


def _rotated(path, paths, rots, exists=None, stat=None):
    """A rotated log (rotate_logs) that lost nothing: compressed (its .gz exists now, or the next .N.gz was just
    written), replaced by its own .new file in the same event (savelog's last step) or renamed to its .1 in the same
    event (logrotate). Deleting or emptying it any other way still alerts."""
    if path.endswith(".new"):
        live = path[:-4]
        return any(r.search(live) for r in rots) and live in paths
    if not any(r.search(path) for r in rots):
        return False
    m = re.match(r"^(.*)\.1$", path)
    if m and m.group(1) in paths:                          # logrotate: the live log renamed to .1 in the same event
        return True
    return (path + ".new" in paths or path + ".1" in paths or (exists or os.path.exists)(path + ".gz")
            or _fresh_archive(path, stat))
