

# --------------------------------------------------------------------------- resource use and log growth (v4.29)

LOG_DIR = "/var/log/cybershield"
LOGROTATE_CONF = "/etc/logrotate.d/cybershield"
SERVICE_CPU_WARN = 5.0                   # % of one CPU, averaged since the service started
SERVICE_RSS_WARN = 300 * 2**20           # resident memory
AUDIT_RATE_WARN = 2000                   # audit events per minute over the last 10 minutes
OWN_LOG_WARN = 100 * 2**20               # one of CyberShield's own logs (rotation keeps them under ~20 MiB)
VAULT_WARN = 2**30                       # the vault, SIEM export and alert queue together


def _size(n):
    return f"{n / 2**20:.1f} MiB" if n >= 2**20 else f"{max(0, n) // 1024} KiB"


def _span(seconds):
    seconds = int(seconds)
    return f"{seconds // 86400} d {seconds % 86400 // 3600} h" if seconds >= 86400 else (
        f"{seconds // 3600} h {seconds % 3600 // 60} min" if seconds >= 3600 else f"{max(1, seconds // 60)} min")


def service_resources(pid, proc="/proc"):
    """(average CPU % of one core since the process started, resident memory in bytes, seconds running)."""
    with open(os.path.join(proc, str(pid), "stat"), "r", encoding="utf-8") as f:
        fields = f.read().rsplit(")", 1)[1].split()          # after "pid (comm)": field 3 (state) is fields[0]
    tck = os.sysconf("SC_CLK_TCK")
    with open(os.path.join(proc, "uptime"), "r", encoding="utf-8") as f:
        uptime = float(f.read().split()[0])
    running = max(1.0, uptime - int(fields[19]) / tck)
    rss = 0
    with open(os.path.join(proc, str(pid), "status"), "r", encoding="utf-8") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                rss = int(line.split()[1]) * 1024
    return 100.0 * (int(fields[11]) + int(fields[12])) / tck / running, rss, running


def resources_check(runner=command_output, proc="/proc"):
    name = "Service resources"
    pid = runner(["systemctl", "show", "-p", "MainPID", "--value", "cybershield-dfir.service"]).strip()
    if not pid.isdigit() or pid == "0":
        return ("WARN", name, "the service is not running")
    try:
        cpu, rss, running = service_resources(pid, proc)
    except (OSError, ValueError, IndexError) as e:
        return ("WARN", name, f"cannot read the service's process {pid}: {e}")
    heavy = cpu > SERVICE_CPU_WARN or rss > SERVICE_RSS_WARN
    return ("WARN" if heavy else "OK", name,
            f"CPU {cpu:.1f}% of one core on average over {_span(running)}, memory {_size(rss)}"
            + (f" (above {SERVICE_CPU_WARN:.0f}% or {_size(SERVICE_RSS_WARN)}: see the auditd event rate)" if heavy else ""))


def audit_rate(path=None, now=None, window=600, tail=8 * 2**20):
    """(audit events per minute, programs started per minute in login sessions (cs_exec), seconds measured) over the
    last `window` seconds of the audit log (its last `tail` bytes)."""
    now, path = now or time.time(), path or AUDIT_LOG
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        f.seek(max(0, size - tail))
        data = f.read().decode("utf-8", errors="replace")
    events, execs, first = set(), set(), None
    for line in data.splitlines():
        m = re.search(r"msg=audit\((\d+)\.\d+:(\d+)\)", line)
        if not m or int(m.group(1)) < now - window:
            continue
        first = int(m.group(1)) if first is None else min(first, int(m.group(1)))
        events.add(m.group(2))
        if 'key="cs_exec"' in line:
            execs.add(m.group(2))
    if first is None:
        return 0.0, 0.0, 0
    span = max(60.0, now - first)
    return len(events) * 60 / span, len(execs) * 60 / span, int(span)


def audit_rate_check(runner=command_output, path=None, now=None):
    name = "auditd event rate"
    if os.geteuid() != 0:
        return ("OK", name, "run with sudo to measure it")
    try:
        rate, execs, span = audit_rate(path, now)
    except OSError as e:
        return ("WARN", name, f"cannot read {path or AUDIT_LOG}: {e}")
    m = re.search(r"^lost (\d+)", runner(["auditctl", "-s"]), re.M)
    lost = int(m.group(1)) if m else 0
    detail = (f"{rate:.0f} events/min, {execs:.0f} programs started/min in login sessions (last {_span(span)})"
              + (f"; the kernel dropped {lost} events since boot because the queue was full (auditctl -s; a larger -b in "
                 "/etc/audit/rules.d/audit.rules)" if lost else "; none lost"))
    return ("WARN" if rate > AUDIT_RATE_WARN or lost else "OK", name, detail
            + (f" (above {AUDIT_RATE_WARN}/min: a program starting others in a loop?)" if rate > AUDIT_RATE_WARN else ""))


RETENTION_MIN_HOURS = 24        # on this computer: at least a day of raw records behind every alert
RETENTION_TARGET_DAYS = 90      # CIS Controls v8, safeguard 8.10: audit logs kept 90 days (in a central store)
RETENTION_SOURCES = (("auditd", "/var/log/audit", r"^audit\.log(\.\d+)?$"),
                     ("Suricata", "/var/log/suricata", r"^fast\.log(\.\d+)?(\.gz)?$"))
_TS_PATTERNS = ((re.compile(r"audit\((\d{9,11})\.\d+:"), lambda m: float(m.group(1))),
                (re.compile(r"^(\d{2})/(\d{2})/(\d{4})-(\d{2}):(\d{2}):(\d{2})"),
                 lambda m: time.mktime((int(m.group(3)), int(m.group(1)), int(m.group(2)), int(m.group(4)), int(m.group(5)),
                                        int(m.group(6)), 0, 0, -1))))


def _first_stamp(path):
    """Epoch of the first record of a log file (plain or .gz), or None."""
    opener = gzip.open if path.endswith(".gz") else open
    try:
        with opener(path, "rt", encoding="utf-8", errors="replace") as f:
            for _, line in zip(range(20), f):
                for rx, conv in _TS_PATTERNS:
                    m = rx.search(line)
                    if m:
                        return conv(m)
    except (OSError, EOFError, ValueError):
        return None
    return None


def oldest_record(directory, pattern):
    """Epoch of the oldest record still on disk among the files of one log (current and rotated copies)."""
    try:
        names = [n for n in os.listdir(directory) if re.match(pattern, n)]
    except OSError:
        return None
    stamps = [t for t in (_first_stamp(os.path.join(directory, n)) for n in names) if t]
    return min(stamps) if stamps else None


def journal_oldest(runner=command_output):
    """Epoch of the first entry of the oldest boot journald still keeps (journalctl --list-boots), or None."""
    for line in (runner(["journalctl", "--list-boots", "--no-pager", "-q"]) or "").splitlines():
        m = re.search(r"(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})", line)
        if m:
            return time.mktime(tuple(int(x) for x in m.groups()) + (0, 0, -1))
    return None


AUDITD_CONF = "/etc/audit/auditd.conf"


def audit_capacity_hours(age_sec, conf=AUDITD_CONF, directory="/var/log/audit"):
    """Hours of history auditd's configured space (max_log_file MB x num_logs) holds at the rate it is being written,
    or None when that cannot be told. A fresh, large configuration is 'still filling', not 'too small'."""
    try:
        with open(conf, "r", encoding="utf-8") as f:
            vals = dict(re.findall(r"^\s*(max_log_file|num_logs)\s*=\s*(\d+)", f.read(), re.M))
        capacity = int(vals["max_log_file"]) * 2**20 * int(vals["num_logs"])
        used = sum(os.path.getsize(os.path.join(directory, n)) for n in os.listdir(directory) if n.startswith("audit.log"))
    except (OSError, KeyError, ValueError):
        return None
    if used <= 0 or age_sec <= 0:
        return None
    return capacity / (used / (age_sec / 3600.0))


def log_retention_check(runner=command_output, now=None, sources=RETENTION_SOURCES):
    """How far back the raw records really go, per source. An alert is only as good as the records behind it, and an
    intrusion is often found days later: the CISA/ASD logging guidance (2024) and CIS Controls v8 8.10 (90 days) ask
    for logs kept long enough to investigate."""
    name = "Log history"
    if os.geteuid() != 0:
        return ("OK", name, "run with sudo to measure how far back the logs go")
    now = now or time.time()
    found, short = [], []
    for label, directory, pattern in sources:
        if os.path.isdir(directory):
            t = oldest_record(directory, pattern)
            if t:
                found.append((label, now - t))
    if shutil_which("journalctl"):
        t = journal_oldest(runner)
        if t:
            found.append(("journald", now - t))
    if not found:
        return ("WARN", name, "could not read the oldest record of auditd, journald or Suricata")
    parts, growing = [], []
    for label, age in found:
        parts.append(f"{label} {_span(int(age))}")
        if age < RETENTION_MIN_HOURS * 3600:
            projected = audit_capacity_hours(age) if label == "auditd" else None
            if projected is not None and projected >= RETENTION_MIN_HOURS:
                growing.append(f"auditd is still filling the space it has: about {_span(int(projected * 3600))} at the "
                               "current rate")
            else:
                short.append(label)
    detail = ", ".join(parts) + " of records on this computer" + (f"; {'; '.join(growing)}" if growing else "")
    if short:
        return ("WARN", name, detail + f": {', '.join(short)} keep less than {RETENTION_MIN_HOURS} h, so evidence behind an "
                "alert can be gone before anyone looks (for auditd: max_log_file and num_logs in /etc/audit/auditd.conf)")
    return ("OK", name, detail + f" (CIS Controls v8 8.10 asks {RETENTION_TARGET_DAYS} days in a central log store, "
            "not on this computer)")


def log_sizes_check(cfg, log_dir=LOG_DIR):
    name = "Log and vault sizes"
    try:
        names = os.listdir(log_dir)
    except PermissionError:
        return ("OK", name, f"{log_dir} is readable by the 'cybershield' group and root (run with sudo)")
    except FileNotFoundError:
        return ("WARN", name, f"{log_dir} not found (reinstall)")
    sizes = {}
    for n in names:
        try:
            sizes[n] = os.path.getsize(os.path.join(log_dir, n))
        except OSError:
            pass
    current = {n: v for n, v in sizes.items() if n.endswith(".log")}
    rotated = sum(v for n, v in sizes.items() if re.search(r"\.log\.\d+(\.gz)?$", n))
    vault = 0
    for key in ("log", "siem", "alerts"):
        try:
            vault += os.path.getsize(vault_paths(cfg)[key])
        except OSError:
            pass
    big, top = max(current.items(), key=lambda kv: kv[1], default=("-", 0))
    detail = (f"logs {_size(sum(current.values()))} (largest {big} {_size(top)}), rotated copies {_size(rotated)}; "
              f"vault, SIEM export and alerts {_size(vault)}")
    if top > OWN_LOG_WARN:
        return ("WARN", name, detail + f": {big} is above {_size(OWN_LOG_WARN)}, is log rotation running? (sudo logrotate -v "
                f"{LOGROTATE_CONF})")
    if vault > VAULT_WARN:
        return ("WARN", name, detail + ": the vault keeps every record by design; check what fills it (cybershield --top 10)")
    return ("OK", name, detail)


def logrotate_check(path=LOGROTATE_CONF):
    try:
        with open(path, "r", encoding="utf-8") as f:
            ok = LOG_DIR in f.read()
    except OSError:
        ok = False
    return ("OK" if ok else "WARN", "Log rotation", f"{path}: CyberShield's logs rotate weekly or at 20 MiB, 8 compressed copies"
            if ok else f"{path} missing or not covering {LOG_DIR}: CyberShield's own logs would grow without limit (reinstall)")


SECURITY_LAYERS = (   # (unit, what it does): checked only when the unit is installed
    ("suricata.service", "network intrusion detection (Suricata)"),
    ("opensnitch.service", "outbound application firewall (OpenSnitch)"),
    ("apparmor.service", "application confinement (AppArmor)"),
    ("ufw.service", "inbound firewall (UFW)"),
    ("wazuh-agent.service", "Wazuh agent (central logs)"),
    ("dailyaidecheck.timer", "daily file integrity check (AIDE)"),
    ("auditd.service", "kernel audit (auditd)"),
)


def security_layer_checks(runner=command_output):
    """[(status, check, detail)] for the other security layers on this computer: installed units that are not running
    are the silent failures that follow an update."""
    listed = runner(["systemctl", "list-unit-files", "--no-legend", "--no-pager"])
    out = []
    for unit, what in SECURITY_LAYERS:
        if not re.search(rf"^{re.escape(unit)}\s", listed, re.M):
            continue
        state = runner(["systemctl", "is-active", unit]).strip() or "unknown"
        enabled = runner(["systemctl", "is-enabled", unit]).strip() or "unknown"
        if state == "active":
            out.append(("OK", f"Layer {what}", f"{unit} active"))
        elif enabled in ("disabled", "masked"):
            out.append(("WARN", f"Layer {what}", f"{unit} is {enabled}: off on purpose? (sudo systemctl enable --now {unit})"))
        else:
            out.append(("FAIL", f"Layer {what}", f"{unit} is {state} although enabled: sudo systemctl status {unit} to see why"))
    return out


def doctor_health_lines(results, host=None):
    """Health-log lines (rule cs-lin-040) for the daily check: one per check that FAILED (warnings stay in --doctor)."""
    host = host or sanitize_field(os.uname().nodename, 64)
    return [f"{iso_utc()} {host} cybershield-health: LAYER_FAIL check=\"{sanitize_field(name, 80)}\" "
            f"detail=\"{sanitize_field(detail, 200)}\"" for st, name, detail in results if st == "FAIL"]


DAILY_SETTLE_SEC = 15
