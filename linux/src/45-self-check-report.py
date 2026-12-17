

# --------------------------------------------------------------------------- self-check report (v4.12)

def doctor(cfg, runner=command_output, now=None):
    """[(status, check, detail)] with status OK / WARN / FAIL: is the sensor really working?"""
    now = now or time.time()
    res = []
    add = lambda st, name, detail: res.append((st, name, detail))  # noqa: E731
    root = os.geteuid() == 0

    state = runner(["systemctl", "is-active", "cybershield-dfir.service"]).strip()
    add("OK" if state == "active" else "FAIL", "Detection service", f"cybershield-dfir.service is {state or 'unknown'}")
    res.extend(security_layer_checks(runner))

    rules = load_sigma_rules("linux")
    add("OK" if rules else "FAIL", "Rules", f"{len(rules)} Linux rules loaded, SHA-256 {rules_digest()[:16] or '?'}…")

    for path in watch_paths(rules, cfg):
        name = f"Log {path}"
        if not os.path.exists(path) and path == HEALTH_LOG:
            add("OK", name, "not created: no clock problem recorded so far")
        elif not os.path.exists(path):
            hint = {"/var/log/audit/audit.log": "auditd not installed: cs-lin-017/018/019/021 inactive (sudo apt install auditd, then reinstall)",
                    "/var/log/suricata/fast.log": "Suricata not installed: network rules inactive",
                    INTEL_LOG: "no indicator seen yet (feeds: sudo cybershield --intel status)"}.get(path, "not created yet")
            add("WARN", name, hint)
        elif not root and not os.access(path, os.R_OK):
            add("OK", name, "present (readable by the service; run with sudo to check its contents)")
        else:
            age = now - os.path.getmtime(path)
            add("OK", name, f"present, last written {_ago(age)}")

    if shutil_which("auditctl"):
        if root:
            loaded = runner(["auditctl", "-l"])
            want = ["cs_identity", "cs_logwipe", "cs_exec", "cs_persist"]
            decoys = honeytokens()
            if decoys:
                want.append("cs_honeytoken")
            cdirs = canary_dirs()
            if cdirs:
                want.append("cs_canary")
            missing = [k for k in want if k not in loaded]
            add("FAIL" if missing else "OK", "auditd rules",
                f"missing {', '.join(missing)}: sudo augenrules --load (or reinstall)" if missing
                else f"{loaded.count('cs_')} CyberShield rules loaded ({', '.join(k[3:] for k in want)})")
            add("OK" if decoys else "WARN", "Decoy credentials",
                f"{len(decoys)} watched: " + ", ".join(decoys) if decoys
                else "none planted (reinstall without --no-honeytokens to add them)")
            gone = [d for d in cdirs if not os.path.isdir(d)]
            add("OK" if cdirs and not gone else "WARN", "Ransomware canaries",
                f"{len(cdirs)} folder(s) watched for changes: " + ", ".join(cdirs) if cdirs and not gone
                else f"folder(s) missing: {', '.join(gone)} (reinstall to plant them again)" if gone
                else "none planted (reinstall and answer Y to the canary question, or --canaries)")
        else:
            add("OK", "auditd rules", "auditd installed (run with sudo to check the loaded rules)")

    if os.geteuid() == 0 and shutil_which("journalctl"):    # journald's trusted fields: who really wrote a log line
        try:
            j = json.loads((runner(["journalctl", "-n", "1", "-o", "json", "--no-pager"]) or "").splitlines()[-1])
        except (ValueError, IndexError):
            j = None
        if isinstance(j, dict) and j.get("_TRANSPORT"):
            add("OK", "Log origin check", "journald readable with its trusted fields (_EXE, _UID, _TRANSPORT): forged "
                                          "lines raise cs-lin-043 and alerts say whether journald confirms them")
        else:
            add("WARN", "Log origin check", "journald could not be read: forged log lines (logger -t sshd …) go unnoticed")

    osn = opensnitch_logging()
    if osn != "absent":
        add("OK" if osn == "on" else "WARN", "OpenSnitch events", "connection events logged to syslog (cs-lin-027/028)"
            if osn == "on" else "OpenSnitch does not log connections: sudo cybershield --opensnitch-logging")

    code, msg = check_vault(cfg)
    vstate = os.path.join(vault_paths(cfg)["dir"], "vault-verified.json")
    if code in (0, 2):                     # root verified it: leave the result where the dashboard (a normal user) can read it
        try:
            tmp = vstate + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"ts": now, "code": code, "message": msg}, f)
            os.chmod(tmp, 0o644)
            os.replace(tmp, vstate)
        except OSError:
            pass
    elif code == 3:                        # the key is root-only: show the last verification root made, if recent
        try:
            with open(vstate, "r", encoding="utf-8") as f:
                last = json.load(f)
            if now - float(last["ts"]) <= 36 * 3600:
                code = int(last["code"])
                msg = f"verified by root {_ago(now - float(last['ts']))}: {last['message']}"
        except (OSError, ValueError, KeyError, TypeError):
            pass
    add({0: "OK", 2: "FAIL"}.get(code, "WARN"), "Audit vault", msg)

    base = os.path.join(vault_paths(cfg)["dir"], "fim-baseline.json")
    try:
        age = now - os.path.getmtime(base)
        add("OK" if age < 5 * 60 else "FAIL", "File integrity monitoring",
            f"baseline updated {_ago(age)}" + ("" if age < 5 * 60 else ": the daemon is not scanning"))
    except FileNotFoundError:
        add("WARN", "File integrity monitoring", "no baseline yet (created by the daemon within a minute of starting)")
    except PermissionError:
        add("OK", "File integrity monitoring", "baseline is root-only (run with sudo to check its age)")

    try:
        hb = last_heartbeat(cfg)
        if hb is None:
            add("WARN", "Heartbeat", "no heartbeat in the SIEM export yet (the daemon writes one at start, then every 15 min)")
        else:
            age = now - datetime.strptime(hb["timestamp"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
            ok = age <= HEARTBEAT_SEC * 2
            add("OK" if ok else "FAIL", "Heartbeat", f"last {_ago(age)}, version {hb.get('version')}"
                + ("" if hb.get("version") == __version__ else f" (installed {__version__}: restart the service)")
                + ("" if ok else ": the daemon has stopped writing"))
    except PermissionError:
        add("WARN", "Heartbeat", "no access to the SIEM export (join the 'cybershield' group)")
    except (KeyError, ValueError):
        add("WARN", "Heartbeat", "last heartbeat unreadable")

    ntp = ntp_status()
    add({"yes": "OK", "no": "FAIL"}.get(ntp, "WARN"), "Clock (NTP)",
        {"yes": "synchronised", "no": "NOT synchronised: evidence times may be wrong (timedatectl status)"}.get(ntp, "timedatectl not available"))
    add(*rtc_check(now=now))
    add(*exceptions_check(cfg, now=now))
    add(*content_check(cfg, now=now))
    add(*quarantine_check())

    try:
        where = vault_paths(cfg)["dir"]
        while not os.path.exists(where) and os.path.dirname(where) != where:
            where = os.path.dirname(where)
        st = os.statvfs(where)
        free = st.f_bavail * st.f_frsize
        pct = 100.0 * st.f_bavail / max(1, st.f_blocks)
        add("OK" if pct >= 5 and free >= 500 * 2**20 else "FAIL", "Vault disk space", f"{free // 2**20} MiB free ({pct:.0f}%)")
    except OSError as e:
        add("WARN", "Vault disk space", str(e))
    add(*system_disk_check())
    add(*resources_check(runner))
    if os.path.exists(AUDIT_LOG):
        add(*audit_rate_check(runner, now=now))
    add(*log_retention_check(runner, now=now))
    add(*yara_check())
    add(*blackbox_check(cfg, runner, now))
    add(*memory_check())
    if root:
        res.extend(assistant_isolation_check(runner))
    add(*log_sizes_check(cfg))
    add(*logrotate_check())

    unreadable, orphans = apt_trust_issues()
    add("WARN" if unreadable else "OK", "APT files readable",
        "not readable by normal users (the Update Manager reports 'APT configuration is corrupt'): "
        + ", ".join(unreadable) + " -> sudo chmod 644 FILE" if unreadable
        else "sources, keys and hooks are world-readable, as APT needs")
    add("WARN" if orphans else "OK", "APT keys in use",
        "keys no source uses (a forgotten trust anchor; remove if you no longer use that repository): " + ", ".join(orphans)
        if orphans else "every key in /etc/apt/keyrings is used by a source")

    net = str(cfg.get("net_log_dir") or "").strip()
    if net:
        add("OK" if os.path.isdir(net) else "WARN", "Remote mirror", f"{net} " + ("mounted" if os.path.isdir(net)
            else "not found (volume not mounted?): entries are caught up when it returns"))
    return res


OPENSNITCH_CONFIG = "/etc/opensnitchd/default-config.json"
OPENSNITCH_LOGGER = {"Name": "syslog", "Server": "", "Protocol": "", "Format": "rfc5424", "Tag": "opensnitch-events"}


def opensnitch_logging(path=None):
    """'absent' (no OpenSnitch), 'on' (connection events go to syslog) or 'off'."""
    try:
        with open(path or OPENSNITCH_CONFIG, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except FileNotFoundError:
        return "absent"
    except (OSError, ValueError):
        return "off"
    loggers = (cfg.get("Server") or {}).get("Loggers") or []
    return "on" if any(str(l.get("Name", "")).lower() == "syslog" and not l.get("Server") for l in loggers) else "off"


def enable_opensnitch_logging(path=None, restart=True):
    """Root: add a local syslog logger (rfc5424) to OpenSnitch, keeping a copy of the original configuration."""
    path = path or OPENSNITCH_CONFIG
    state = opensnitch_logging(path)
    if state == "absent":
        return False, f"OpenSnitch is not installed ({path} not found)."
    if state == "on":
        return True, "[OK] OpenSnitch already logs its connection events to syslog."
    if os.geteuid() != 0:
        return False, "Needs root: sudo cybershield --opensnitch-logging"
    with open(path, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    backup = path + ".before-cybershield"
    legacy = path + ".antes-cybershield"                    # name used up to v4.16 (kept if present)
    if os.path.exists(legacy) and not os.path.exists(backup):
        backup = legacy
    if not os.path.exists(backup):
        shutil.copy2(path, backup)
    cfg.setdefault("Server", {}).setdefault("Loggers", [])
    if cfg["Server"]["Loggers"] is None:
        cfg["Server"]["Loggers"] = []
    cfg["Server"]["Loggers"].append(dict(OPENSNITCH_LOGGER))
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=4)
    st = os.stat(path)
    os.chmod(tmp, st.st_mode & 0o7777)
    os.replace(tmp, path)
    if restart:
        run_safe(["systemctl", "restart", "opensnitch.service"])
    return True, f"[OK] OpenSnitch now logs connection events to syslog (original kept in {backup})."
