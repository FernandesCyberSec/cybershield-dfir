

# --------------------------------------------------------------------------- control self-assessment (v4.30, risk)

CONTROLS_PATHS = ["/etc/cybershield/controls.json", os.path.join(os.path.dirname(HERE), "rules", "learn", "controls.json")]
CONTROL_CREDIT = {"PASS": 1.0, "PARTIAL": 0.5, "FAIL": 0.0}
DECLARED_ANSWERS = ("yes", "partly", "no")
SCREENLOCK_MAX_SEC = 15 * 60            # CIS 4.3: at most 15 minutes on general-purpose operating systems
APT_LISTS_MAX_AGE = 7 * 86400
EOL_WARN_DAYS = 365
REMOTE_DESKTOP_PORTS = {3389: "RDP", **{p: "VNC" for p in range(5900, 5911)}}


def load_controls(paths=None):
    for p in paths or CONTROLS_PATHS:
        try:
            with open(p, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data.get("controls"), list):
                return data
        except (OSError, ValueError, AttributeError):
            continue
    return {"controls": []}


class HostProbe:
    """What the control checks may read: files (under `root`, for tests), commands, the user and whether we are root."""

    def __init__(self, root="/", runner=None, user=None, euid=None, now=None):
        self.root, self.runner = root, runner or command_output
        self.euid = os.geteuid() if euid is None else euid
        self.user = user or os.environ.get("SUDO_USER") or getpass.getuser()
        self.now = now or time.time()

    def path(self, p):
        return os.path.join(self.root, p.lstrip("/"))

    def read(self, p):
        """Text of a file; None if missing; PermissionError is raised so a check can say it needs root."""
        try:
            with open(self.path(p), "r", encoding="utf-8", errors="replace") as f:
                return f.read()
        except (FileNotFoundError, NotADirectoryError, IsADirectoryError):
            return None

    def exists(self, p):
        return os.path.lexists(self.path(p))

    def glob(self, pattern):
        import glob as _glob
        return sorted(_glob.glob(self.path(pattern)))

    def run(self, cmd):
        return self.runner(cmd)


def _ctl_updates(probe, ctl):
    out = probe.run(["env", "LC_ALL=C", "apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"])
    lists = probe.glob("/var/lib/apt/lists/*_InRelease")
    newest = max((os.path.getmtime(p) for p in lists), default=0)
    reboot = probe.exists("/var/run/reboot-required")
    if not out.strip():
        return "UNKNOWN", "apt-get could not be run"
    inst = [l for l in out.splitlines() if l.startswith("Inst ")]
    sec = [l.split()[1] for l in inst if "-security" in l]
    age = (probe.now - newest) / 86400 if newest else None
    detail = (f"{len(sec)} security update(s) pending" + (f" ({', '.join(sec[:5])}{', ...' if len(sec) > 5 else ''})" if sec else "")
              + f", {len(inst)} update(s) in all; package lists refreshed "
              + (f"{age:.0f} day(s) ago" if age is not None else "never") + ("; a restart is pending" if reboot else ""))
    if sec:
        return "FAIL", detail
    if reboot or age is None or age * 86400 > APT_LISTS_MAX_AGE:
        return "PARTIAL", detail + ("" if not (age is None or age * 86400 > APT_LISTS_MAX_AGE)
                                    else ": the lists are old, so pending updates may not be known yet")
    return "PASS", detail


def _ctl_autoupdate(probe, ctl):
    if probe.exists("/var/lib/linuxmint/mintupdate-automatic-upgrades-enabled") or \
            probe.exists("/etc/systemd/system/timers.target.wants/mintupdate-automation-upgrade.timer"):
        return "PASS", "Linux Mint's automatic updates are enabled (Update Manager > Preferences > Automation)"
    for f in probe.glob("/etc/apt/apt.conf.d/*"):
        try:
            with open(f, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        if re.search(r'^\s*APT::Periodic::Unattended-Upgrade\s+"1"', text, re.M) and probe.exists("/usr/bin/unattended-upgrade"):
            return "PASS", f"unattended-upgrades enabled ({os.path.basename(f)})"
    return "FAIL", "neither Linux Mint's automatic updates nor unattended-upgrades is enabled"


def _os_release(probe):
    text = probe.read("/etc/os-release") or ""
    return {k: v.strip('"') for k, v in re.findall(r"^(\w+)=(.*)$", text, re.M)}


def _ctl_eol(probe, ctl):
    rel = _os_release(probe)
    name, ver = rel.get("NAME", ""), rel.get("VERSION_ID", "")
    key = f"{name} {ver.split('.')[0]}".strip()
    end = (ctl.get("eol") or {}).get(key)
    if not end:
        return "UNKNOWN", f"{name or 'unknown system'} {ver}: no end-of-support date in this content (supported: " \
                          f"{', '.join(sorted(ctl.get('eol') or {}))})"
    days = (datetime.strptime(end, "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp() - probe.now) / 86400
    detail = f"{name} {ver}: security support until {end}" + (f" ({days:.0f} days left)" if days >= 0 else f" (ended {-days:.0f} days ago)")
    if days < 0:
        return "FAIL", detail + ": no security fixes any more"
    return ("PARTIAL", detail + ": plan the upgrade") if days < EOL_WARN_DAYS else ("PASS", detail)


def _ctl_encryption(probe, ctl):
    src = probe.run(["findmnt", "-no", "SOURCE", "/"]).strip()
    if not src:
        return "UNKNOWN", "findmnt could not tell which device holds /"
    types = probe.run(["lsblk", "-s", "-n", "-o", "TYPE", src]).split()
    if not types:
        return "UNKNOWN", f"/ is on {src}; lsblk could not show what is under it"
    if "crypt" in types:
        return "PASS", f"/ is on {src}, inside an encrypted (LUKS) container"
    return "FAIL", f"/ is on {src}, with no encrypted layer under it ({' <- '.join(types)})"


def _ctl_firewall(probe, ctl):
    if not probe.exists("/usr/sbin/ufw"):
        return "FAIL", "ufw is not installed (another firewall, if any, is not assessed)"
    conf, default = probe.read("/etc/ufw/ufw.conf") or "", probe.read("/etc/default/ufw") or ""
    on = re.search(r"^\s*ENABLED\s*=\s*yes", conf, re.M | re.I)
    m = re.search(r'^\s*DEFAULT_INPUT_POLICY\s*=\s*"?(\w+)', default, re.M)
    policy = (m.group(1) if m else "?").upper()
    if on and policy in ("DROP", "REJECT"):
        return "PASS", f"ufw is enabled and refuses incoming connections by default ({policy})"
    if on:
        return "PARTIAL", f"ufw is enabled but its default for incoming connections is {policy}"
    return "FAIL", "ufw is installed but switched off"


def _sshd_password_auth(probe):
    """sshd uses the first value it reads; Debian and Ubuntu include sshd_config.d/*.conf at the top of sshd_config."""
    files = probe.glob("/etc/ssh/sshd_config.d/*.conf") + [probe.path("/etc/ssh/sshd_config")]
    for f in files:
        try:
            text = open(f, "r", encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        m = re.search(r"^\s*PasswordAuthentication\s+(\w+)", text, re.M | re.I)
        if m:
            return m.group(1).lower() == "yes", os.path.basename(f)
    return True, "default"


def _ctl_remote(probe, ctl):
    out = probe.run(["ss", "-H", "-tln"])
    exposed = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        addr, _, port = parts[3].rpartition(":")
        addr = addr.strip("[]").split("%")[0]
        if not port.isdigit() or addr.startswith("127.") or addr in ("::1", "localhost"):
            continue
        exposed.setdefault(int(port), addr)
    desktops = sorted(f"{REMOTE_DESKTOP_PORTS[p]} on port {p}" for p in exposed if p in REMOTE_DESKTOP_PORTS)
    others = sorted(p for p in exposed if p != 22 and p not in REMOTE_DESKTOP_PORTS)
    extra = f"; other ports listening on the network: {', '.join(map(str, others))}" if others else ""
    if desktops:
        return "FAIL", f"remote desktop open to the network: {', '.join(desktops)}" + extra
    if 22 in exposed:
        pw, where = _sshd_password_auth(probe)
        if pw:
            return "FAIL", f"SSH is open to the network and accepts passwords ({where})" + extra
        return "PARTIAL", f"SSH is open to the network with keys only ({where})" + extra
    return "PASS", "no SSH or remote desktop listening on the network" + extra


def _gsettings(probe, schema, key):
    """A desktop setting. Under sudo, the setting of the person who ran sudo (their session bus), not root's."""
    user, uid = os.environ.get("SUDO_USER"), os.environ.get("SUDO_UID")
    if probe.euid == 0 and user and uid and uid.isdigit():
        return probe.run(["runuser", "-u", user, "--", "env", f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus",
                          "gsettings", "get", schema, key]).strip()
    return probe.run(["gsettings", "get", schema, key]).strip()


def _ctl_backup(probe, ctl):
    found, system_only, ts_denied = [], False, False
    try:
        ts = probe.read("/etc/timeshift/timeshift.json")
    except PermissionError:
        ts, ts_denied = None, True
    if ts:
        try:
            cfg = json.loads(ts)
            on = [k[9:] for k in ("schedule_boot", "schedule_hourly", "schedule_daily", "schedule_weekly", "schedule_monthly")
                  if str(cfg.get(k, "false")).lower() == "true"]
            if on:
                home = bool(cfg.get("include_btrfs_home_for_backup") == "true" or [x for x in cfg.get("exclude", []) if x.startswith("+/home")])
                found.append(f"Timeshift snapshots ({', '.join(on)})" + ("" if home else ", system files only"))
                system_only = not home
        except ValueError:
            pass
    if probe.euid != 0 and _gsettings(probe, "org.gnome.DejaDup", "periodic") == "true":
        last = _gsettings(probe, "org.gnome.DejaDup", "last-backup").strip("'") or "never"
        found.append(f"Déjà Dup scheduled (last backup: {last})")
        system_only = False
    manual = (getattr(probe, "answers", None) or {}).get("CTL-BACKUP-MANUAL")
    if not found:
        if manual in ("yes", "partly"):
            return "PARTIAL", ("no automatic backup found; you declared " + ("regular" if manual == "yes" else "occasional") +
                               " copies by hand to an external disk (they depend on remembering)"
                               + ("; Timeshift settings are readable by root only" if ts_denied else ""))
        if ts_denied:
            return "UNKNOWN", "Timeshift settings are readable by root only: sudo cybershield --controls CTL-BACKUP"
        return "FAIL", "no scheduled backup found (Timeshift schedule or Déjà Dup)"
    return ("PARTIAL" if system_only else "PASS"), "; ".join(found) + (": your personal files are not in it" if system_only else "")


def _ctl_screenlock(probe, ctl):
    if probe.euid == 0 and not os.environ.get("SUDO_USER"):
        return "UNKNOWN", "a desktop setting: run cybershield --controls without sudo"
    for base in ("org.cinnamon.desktop", "org.gnome.desktop"):
        lock = _gsettings(probe, base + ".screensaver", "lock-enabled")
        if lock in ("true", "false"):
            delay = _gsettings(probe, base + ".session", "idle-delay").split()[-1:]
            secs = int(delay[0]) if delay and delay[0].isdigit() else 0
            when = f"after {secs // 60} min of inactivity" if secs else "never automatically (idle delay off)"
            if lock == "false":
                return "FAIL", f"the screen does not lock (screen off {when})"
            if 0 < secs <= SCREENLOCK_MAX_SEC:
                return "PASS", f"the screen locks {when}"
            return "PARTIAL", f"the screen locks {when}: CIS asks for at most {SCREENLOCK_MAX_SEC // 60} min"
    return "UNKNOWN", "no Cinnamon or GNOME screen settings found"


def _ctl_admin(probe, ctl):
    import grp
    members = set()
    for g in ("sudo", "admin", "wheel"):
        try:
            members.update(grp.getgrnam(g).gr_mem)
        except KeyError:
            pass
    if probe.user in members:
        return "PARTIAL", f"your daily account ({probe.user}) is an administrator; administrators: {', '.join(sorted(members))}"
    return "PASS", f"{probe.user} is not an administrator; administrators: {', '.join(sorted(members)) or 'none listed'}"


def _ctl_sudomfa(probe, ctl):
    """Does sudo ask for a second factor? pam_u2f (security key) = PASS, a time-based code = PARTIAL, nothing = FAIL."""
    found = {}
    for f in ("/etc/pam.d/sudo", "/etc/pam.d/common-auth", "/etc/pam.d/polkit-1"):
        try:
            text = probe.read(f) or ""
        except PermissionError:
            continue
        for line in text.splitlines():
            line = line.split("#", 1)[0]
            for mod in ("pam_u2f.so", "pam_google_authenticator.so", "pam_oath.so"):
                if mod in line and line.split()[:1] == ["auth"]:
                    found.setdefault(mod, []).append(os.path.basename(f))
    if "pam_u2f.so" in found:
        return "PASS", "sudo asks for a security key (pam_u2f in " + ", ".join(sorted(set(found["pam_u2f.so"]))) + ")"
    if found:
        return "PARTIAL", "a time-based code is required (" + ", ".join(f"{k} in {', '.join(v)}" for k, v in found.items()) + "); a security key resists phishing and screen capture"
    return "FAIL", "sudo asks only for your password (no pam_u2f, TOTP or OATH module in /etc/pam.d/sudo or common-auth)"


def _ctl_smart(probe, ctl):
    """Disk health from SMART: every disk PASSED = PASS, a disk FAILED = FAIL; smartmontools missing = FAIL (nobody reads
    the warnings); without root the answer is UNKNOWN (smartctl needs it)."""
    if not (probe.exists("/usr/sbin/smartctl") or probe.exists("/usr/bin/smartctl")):
        return "FAIL", "smartmontools is not installed: nothing reads the disks' own warnings"
    if probe.euid != 0:
        return "UNKNOWN", "smartctl needs root: sudo cybershield --controls"
    devs = [l.split()[0] for l in probe.run(["smartctl", "--scan"]).splitlines() if l.startswith("/dev/")]
    if not devs:
        return "UNKNOWN", "smartctl --scan found no disk it can read"
    res = {}
    for d in devs:
        out = probe.run(["smartctl", "-H", d])
        res[d] = "PASSED" if re.search(r"PASSED|: OK\b", out) else "FAILED" if re.search(r"FAILED", out) else "?"
    detail = ", ".join(f"{d} {v}" for d, v in res.items())
    if any(v == "FAILED" for v in res.values()):
        return "FAIL", f"a disk reports failure: {detail} (copy your data now)"
    smartd = probe.run(["systemctl", "is-active", "smartd.service"]).strip() == "active"
    if all(v == "PASSED" for v in res.values()):
        return ("PASS" if smartd else "PARTIAL"), detail + ("; smartd watches them" if smartd else "; smartd is not running, so nobody is warned between checks")
    return "PARTIAL", detail + " (some disks give no health status)"


def _ctl_monitoring(probe, ctl):
    parts = {"CyberShield": probe.run(["systemctl", "is-active", "cybershield-dfir.service"]).strip() == "active",
             "auditd": probe.run(["systemctl", "is-active", "auditd.service"]).strip() == "active",
             "clock synchronised": probe.run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"]).strip() == "yes"}
    ok = [k for k, v in parts.items() if v]
    detail = ", ".join(f"{k} {'yes' if v else 'NO'}" for k, v in parts.items())
    return ("PASS" if len(ok) == len(parts) else "PARTIAL" if ok else "FAIL"), detail


def _ctl_apparmor(probe, ctl):
    state = (probe.read("/sys/module/apparmor/parameters/enabled") or "").strip()
    if state == "Y":
        return "PASS", "AppArmor is enabled in the kernel"
    return ("FAIL", "AppArmor is disabled") if state else ("UNKNOWN", "AppArmor is not available on this kernel")
