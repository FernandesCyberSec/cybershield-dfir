

# --------------------------------------------------------------------------- what changed, explained (v5.0)
# A snapshot of what decides who can do what on this computer (accounts, privileged groups, sudo rules, SUID programs,
# autostart entries, exposed network ports, packages and the persistence files the FIM watches), compared with the
# previous one. Every change is matched against what could explain it: the package that owns the file installed or
# upgraded at that time (dpkg.log), the CyberShield installer (its log), or a maintenance window someone declared.
# Changes nothing explains, in the categories the FIM does not already alert on, become a detection (cs-lin-039).

DRIFT_INTERVAL_SEC = 6 * 3600
DRIFT_KEEP = 30
DRIFT_NEAR_SEC = 15 * 60                    # a package or installer this close to the file's modification explains it
PRIV_GROUPS = ("root", "sudo", "wheel", "adm", "admin", "docker", "lxd", "libvirt", "disk", "shadow", "kvm")
SUID_DIRS = ("/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/lib", "/usr/libexec", "/opt")
AUTOSTART_GLOBS = ("/etc/xdg/autostart/*.desktop", "/home/*/.config/autostart/*.desktop", "/root/.config/autostart/*.desktop")
DRIFT_FILE_CATS = ("ssh_keys", "cron", "systemd", "preload", "apt")          # from FIM_TARGETS
def _ephemeral_ports(root="/"):
    """The kernel's range for ports chosen at random by programs (net.ipv4.ip_local_port_range)."""
    try:
        with open(_rooted(root, "/proc/sys/net/ipv4/ip_local_port_range"), "r", encoding="utf-8") as f:
            lo, hi = (int(x) for x in f.read().split()[:2])
            return lo, hi
    except (OSError, ValueError):
        return 32768, 60999


DRIFT_ALERT_CATS = ("account", "group", "sudoers", "suid", "autostart", "port")   # the FIM already alerts on the others
DRIFT_ATTACK = {"account": "T1136.001 Create Account: Local Account", "group": "T1098 Account Manipulation",
                "sudoers": "T1548.003 Sudo and Sudo Caching", "suid": "T1548.001 Setuid and Setgid",
                "autostart": "T1547.013 XDG Autostart Entries", "port": "T1205 / T1571 a new listening service",
                "ssh_keys": "T1098.004 SSH Authorized Keys", "cron": "T1053.003 Cron", "systemd": "T1543.002 Systemd Service",
                "preload": "T1574.006 Dynamic Linker Hijacking", "apt": "T1195 / package trust", "package": "-"}
DRIFT_CHECK = {"account": "getent passwd {name}; sudo grep {name} /var/log/auth.log | tail",
               "group": "getent group {name}", "sudoers": "sudo cat {path}; sudo visudo -c",
               "suid": "ls -l {path}; dpkg -S {path}", "autostart": "cat {path}",
               "port": "sudo ss -ltnup | grep ':{port} '", "package": "grep ' {name}' /var/log/dpkg.log | tail",
               "ssh_keys": "cat {path}", "cron": "cat {path}", "systemd": "systemctl cat $(basename {path})",
               "preload": "cat {path}", "apt": "cat {path}"}


def _rooted(root, p):
    return os.path.join(root, p.lstrip("/")) if root and root != "/" else p


def _sha_or_none(path):
    try:
        return sha256_file(path)
    except OSError:
        return None


def drift_snapshot(root="/", runner=None, now=None, suid_dirs=SUID_DIRS):
    """{"taken": epoch, "items": {key: {"cat", "v", "path", "mtime", "exposed"}}}; `root` and `runner` are for tests."""
    import glob as _glob
    runner = runner or command_output
    items = {}

    def add(key, cat, v, path=None, exposed=None):
        mt = None
        if path:
            try:
                mt = os.lstat(_rooted(root, path)).st_mtime
            except OSError:
                pass
        items[key] = {"cat": cat, "v": v, "path": path, "mtime": mt, "exposed": exposed}

    try:
        with open(_rooted(root, "/etc/passwd"), encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.rstrip("\n").split(":")
                if len(parts) >= 7 and parts[0]:
                    add(f"account:{parts[0]}", "account", f"uid={parts[2]} gid={parts[3]} home={parts[5]} shell={parts[6]}",
                        "/etc/passwd")
    except OSError:
        pass
    try:
        with open(_rooted(root, "/etc/group"), encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.rstrip("\n").split(":")
                if len(parts) >= 4 and parts[0] in PRIV_GROUPS:
                    add(f"group:{parts[0]}", "group", ",".join(sorted(m for m in parts[3].split(",") if m)), "/etc/group")
    except OSError:
        pass
    for pat in ("/etc/sudoers", "/etc/sudoers.d/*"):
        for real in sorted(_glob.glob(_rooted(root, pat))):
            path = "/" + os.path.relpath(real, root).lstrip("./") if root not in ("/", "") else real
            add(f"sudoers:{path}", "sudoers", _sha_or_none(real) or "unreadable", path)
    for pat in AUTOSTART_GLOBS:
        for real in sorted(_glob.glob(_rooted(root, pat))):
            path = "/" + os.path.relpath(real, root) if root not in ("/", "") else real
            add(f"autostart:{path}", "autostart", _sha_or_none(real) or "unreadable", path)
    for cat, patterns in FIM_TARGETS:
        if cat not in DRIFT_FILE_CATS:
            continue
        for pat in patterns:
            for real in sorted(_glob.glob(_rooted(root, pat))):
                if os.path.isfile(real):
                    path = "/" + os.path.relpath(real, root) if root not in ("/", "") else real
                    add(f"{cat}:{path}", cat, _sha_or_none(real) or "unreadable", path)
    for d in suid_dirs:
        for dp, dns, fns in os.walk(_rooted(root, d)):
            for fn in fns:
                real = os.path.join(dp, fn)
                try:
                    st = os.lstat(real)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_mode & (stat.S_ISUID | stat.S_ISGID):
                    path = "/" + os.path.relpath(real, root) if root not in ("/", "") else real
                    add(f"suid:{path}", "suid", f"mode={stat.S_IMODE(st.st_mode):o} owner={st.st_uid} sha256={_sha_or_none(real)}", path)
    eph = _ephemeral_ports(root)
    for line in runner(["ss", "-H", "-ltnup"]).splitlines():
        f = line.split()
        if len(f) < 5:
            continue
        proto, local = f[0], f[4]
        addr, _, port = local.rpartition(":")
        addr = "[::]" if addr == "*" else addr           # ss writes the IPv6 wildcard as * or [::] depending on its source
        proc = re.search(r'users:\(\("([^"]+)"', line)
        bare = addr.strip("[]").split("%", 1)[0]
        exposed = not (bare.startswith("127.") or bare.startswith("::ffff:127.") or bare in ("::1", "localhost"))
        prog = proc.group(1) if proc else "?"
        if proto == "udp" and port.isdigit() and eph[0] <= int(port) <= eph[1]:
            # Browsers (WebRTC, QUIC), DNS and mDNS clients open UDP sockets on random ports in the ephemeral range all
            # the time: one item per program and address, so only a new program receiving there is a change.
            if prog != "?":
                add(f"port:udp:{addr}:ephemeral:{prog}", "port", prog, None, exposed)
            continue
        add(f"port:{proto}:{addr}:{port}", "port", prog, None, exposed)
    for line in runner(["dpkg-query", "-W", "-f", "${Package}\t${Version}\n"]).splitlines():
        if "\t" in line:
            name, ver = line.split("\t", 1)
            add(f"package:{name}", "package", ver)
    return {"taken": now or time.time(), "items": items, "full_procs": _can_name_every_program()}


def _can_name_every_program(status="/proc/self/status"):
    """True when this process may look inside every program (CAP_SYS_PTRACE effective, as with sudo): only then does ss
    name the owner of every socket. The service has no such right; it still names the programs of its own user (root),
    so a snapshot that names some programs is not proof that it could name them all (seen on 2026-12-13)."""
    try:
        with open(status, "r", encoding="utf-8") as f:
            eff = next((l.split()[1] for l in f if l.startswith("CapEff:")), "0")
        return bool(int(eff, 16) >> 19 & 1)
    except (OSError, ValueError):
        return False


def _sees_programs(items):
    """Did the snapshot see which program owns each socket? The service runs without the right to look inside other
    users' programs (no CAP_SYS_PTRACE) and without netlink, so its snapshots name none ("?"); sudo cybershield
    --changes names them. Comparing one kind with the other must not turn "unknown" into a change."""
    return any(it.get("cat") == "port" and it.get("v", "?") != "?" for it in items.values())


def _ports_by_program(items, eph):
    """Snapshots from before 5.3.2 kept every UDP port in the ephemeral range: compared in today's form (one item per
    program and address), so a change of format is never reported as a change of the computer."""
    out = {}
    for k, it in items.items():
        m = re.match(r"^port:udp:(.+):(\d+)$", k)
        if it.get("cat") == "port" and m and eph[0] <= int(m.group(2)) <= eph[1]:
            if it.get("v", "?") != "?":
                out.setdefault(f"port:udp:{m.group(1)}:ephemeral:{it['v']}", it)
            continue
        out[k] = it
    return out


def drift_diff(old, new, eph=None):
    """[(key, cat, change, before, after)] with change in added, removed, changed."""
    eph = eph or _ephemeral_ports()
    a, b = _ports_by_program(old.get("items", {}), eph), _ports_by_program(new.get("items", {}), eph)
    if not (old.get("full_procs") and new.get("full_procs")):
        # one side could not name programs: random UDP ports cannot be compared program by program, and the old form
        # wrote the wildcard as *
        a = {k.replace("port:udp:*:", "port:udp:[::]:").replace("port:tcp:*:", "port:tcp:[::]:"): v for k, v in a.items()
             if ":ephemeral:" not in k}
        b = {k.replace("port:udp:*:", "port:udp:[::]:").replace("port:tcp:*:", "port:tcp:[::]:"): v for k, v in b.items()
             if ":ephemeral:" not in k}
    else:
        a = {k.replace(":*:", ":[::]:", 1) if k.startswith("port:") else k: v for k, v in a.items()}
        b = {k.replace(":*:", ":[::]:", 1) if k.startswith("port:") else k: v for k, v in b.items()}
    out = []
    for k in sorted(set(a) | set(b)):
        if k in a and k in b and a[k].get("cat") == "port" and "?" in (a[k].get("v"), b[k].get("v")):
            continue                                       # the same socket, its program unknown on one side
        if k not in a:
            out.append((k, b[k]["cat"], "added", None, b[k]))
        elif k not in b:
            out.append((k, a[k]["cat"], "removed", a[k], None))
        elif a[k]["v"] != b[k]["v"]:
            out.append((k, b[k]["cat"], "changed", a[k], b[k]))
    return out


def dpkg_activity(start, end, logs=("/var/log/dpkg.log.1", "/var/log/dpkg.log")):
    """[(epoch, action, package)] of installs, upgrades and removals between two times (dpkg.log is in local time)."""
    out = []
    for p in logs:
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 4 and parts[2] in ("install", "upgrade", "remove", "purge"):
                        try:
                            t = time.mktime(time.strptime(f"{parts[0]} {parts[1]}", "%Y-%m-%d %H:%M:%S"))
                        except ValueError:
                            continue
                        if start - DRIFT_NEAR_SEC <= t <= end + DRIFT_NEAR_SEC:
                            out.append((t, parts[2], parts[3].split(":")[0]))
        except OSError:
            continue
    return out


def installer_activity(start, end, log="/var/log/cybershield/installer.log"):
    out = []
    try:
        with open(log, encoding="utf-8", errors="replace") as f:
            for line in f:
                t = _utc_epoch(line[:20])
                if t and start - DRIFT_NEAR_SEC <= t <= end + DRIFT_NEAR_SEC:
                    out.append((t, line.strip()[21:120]))
    except OSError:
        pass
    return out


def maintenance_history_path(cfg):
    return os.path.join(vault_paths(cfg)["dir"], "maintenance-history.jsonl")


def maintenance_windows(cfg, start, end):
    """Windows declared that overlap [start, end]; a window closed early counts until it was closed."""
    by_start = {}
    try:
        with open(maintenance_history_path(cfg), encoding="utf-8") as f:
            for line in f:
                try:
                    w = json.loads(line)
                except ValueError:
                    continue
                by_start[w.get("start")] = w                   # the later line (closed early) replaces the first
    except OSError:
        pass
    return [w for w in by_start.values() if _utc_epoch(w.get("start")) <= end and _utc_epoch(w.get("end")) >= start]


def dpkg_owners(paths, runner=None):
    """{path: package} for the paths a package ships (one dpkg-query call)."""
    paths = [p for p in paths if p]
    if not paths:
        return {}
    out = {}
    for line in (runner or command_output)(["dpkg-query", "-S"] + paths).splitlines():
        if ": " in line:
            pkgs, path = line.split(": ", 1)
            out[path.strip()] = pkgs.split(",")[0].split(":")[0].strip()
    return out


def explain_changes(changes, start, end, dpkg=None, installer=None, windows=None, owners=None):
    """[(change, verdict, why)]: verdict explained, confirm (a maintenance window was open in the interval but the
    change cannot be tied to it) or unexplained; loopback-only ports are info."""
    dpkg = dpkg if dpkg is not None else []
    installer = installer if installer is not None else []
    windows = windows if windows is not None else []
    owners = owners or {}
    by_pkg = {}
    for t, act, pkg in dpkg:
        by_pkg.setdefault(pkg, []).append((t, act))
    out = []
    for ch in changes:
        key, cat, change, before, after = ch
        item = after or before
        path, name = item.get("path"), key.split(":", 1)[1]
        t = (after or {}).get("mtime") or None
        verdict, why = "unexplained", ""
        if cat == "package":
            hits = by_pkg.get(name)
            if hits:
                verdict, why = "explained", f"dpkg {hits[-1][1]} {name} at {time.strftime('%Y-%m-%d %H:%M', time.localtime(hits[-1][0]))}"
        elif cat == "port" and not item.get("exposed"):
            verdict, why = "info", "listening on this computer only (loopback): not reachable from the network"
        else:
            pkg = owners.get(path or "")
            if pkg and pkg in by_pkg:
                verdict, why = "explained", f"shipped by package {pkg}, {by_pkg[pkg][-1][1]} at {time.strftime('%Y-%m-%d %H:%M', time.localtime(by_pkg[pkg][-1][0]))}"
            elif path and "cybershield" in path and installer and (t is None or any(abs(t - it) <= DRIFT_NEAR_SEC for it, _ in installer)):
                verdict, why = "explained", f"CyberShield installer: {installer[-1][1]}"
            elif cat == "account" and change == "added" and dpkg and re.search(r"uid=(\d+)", item["v"]) and int(re.search(r"uid=(\d+)", item["v"]).group(1)) < 1000:
                verdict, why = "explained", f"system account created by a package's install script ({', '.join(sorted({p for _, _, p in dpkg})[:3])} installed then)"
            elif t is not None and dpkg and pkg and any(abs(t - dt) <= DRIFT_NEAR_SEC for dt, _, _ in dpkg):
                verdict, why = "explained", "changed during a package installation (dpkg.log at the same time)"
            if verdict == "unexplained":
                w = [w for w in windows if t is None or _utc_epoch(w.get("start")) - 60 <= t <= _utc_epoch(w.get("end")) + 60]
                if w and t is not None:
                    verdict, why = "explained", f"maintenance window by {w[0].get('by')}: {w[0].get('reason')}"
                elif w:
                    verdict, why = "confirm", f"a maintenance window was open ({w[0].get('reason')}); confirm this was part of it"
        out.append((ch, verdict, why))
    return out


def _drift_dir(cfg):
    return os.path.join(vault_paths(cfg)["dir"], "snapshots")


def load_last_snapshot(cfg):
    d = _drift_dir(cfg)
    try:
        names = sorted(n for n in os.listdir(d) if n.startswith("snapshot-") and n.endswith(".json"))
    except OSError:
        return None
    for n in reversed(names):
        try:
            with open(os.path.join(d, n), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            continue
    return None


def save_snapshot(cfg, snap):
    d = _drift_dir(cfg)
    os.makedirs(d, mode=0o700, exist_ok=True)
    name = time.strftime("snapshot-%Y%m%dT%H%M%SZ.json", time.gmtime(snap["taken"]))
    fd = os.open(os.path.join(d, name), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(snap, f)
    names = sorted(n for n in os.listdir(d) if n.startswith("snapshot-"))
    for n in names[:-DRIFT_KEEP]:
        try:
            os.remove(os.path.join(d, n))
        except OSError:
            pass


def drift_lines(explained, host=None):
    """Behaviour-log lines (read back by the daemon, rule cs-lin-039) for unexplained changes in the alert categories."""
    host = host or sanitize_field(os.uname().nodename, 64)
    out = []
    for (key, cat, change, before, after), verdict, _ in explained:
        if verdict == "unexplained" and cat in DRIFT_ALERT_CATS:
            item = after or before
            out.append(f"{iso_utc()} {host} cybershield-drift: UNEXPLAINED category={cat} change={change} "
                       f"item=\"{sanitize_field(key.split(':', 1)[1], 200)}\" detail=\"{sanitize_field(item.get('v', ''), 200)}\"")
    return out


def run_drift(cfg, root="/", runner=None, now=None, write=True):
    """Takes a snapshot, compares it with the previous one, explains each change and saves it. Returns
    (previous_taken or None, [(change, verdict, why)])."""
    now = now or time.time()
    old = load_last_snapshot(cfg)
    new = drift_snapshot(root, runner, now)
    if old is None:
        save_snapshot(cfg, new)
        return None, []
    changes = drift_diff(old, new)
    start = old.get("taken", now)
    owners = dpkg_owners(sorted({(c[3] or c[4]).get("path") for c in changes if (c[3] or c[4]).get("path")}), runner)
    explained = explain_changes(changes, start, now, dpkg_activity(start, now), installer_activity(start, now),
                                maintenance_windows(cfg, start, now), owners)
    save_snapshot(cfg, new)
    if write:
        try:
            write_behaviour(drift_lines(explained))
        except OSError as e:
            warn(f"drift: {e}")
    return start, explained


def changes_text(previous, explained, now=None):
    now = now or time.time()
    if previous is None:
        return ("Baseline taken: this is the first snapshot of accounts, privileges, autostart, exposed ports, packages and "
                "persistence files. Run sudo cybershield --changes again later (the service also does it every 6 hours) to "
                "see what changed and why.")
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(previous))
    count = {v: sum(1 for _, x, _ in explained if x == v) for v in ("explained", "confirm", "unexplained", "info")}
    out = [f"WHAT CHANGED SINCE {when} — {len(explained)} change(s): {count['explained']} explained, "
           f"{count['confirm']} to confirm, {count['unexplained']} unexplained"
           + (f", {count['info']} local-only" if count["info"] else ""), ""]
    order = {"unexplained": 0, "confirm": 1, "explained": 2, "info": 3}
    for (key, cat, change, before, after), verdict, why in sorted(explained, key=lambda x: (order[x[1]], x[0][0])):
        item = after or before
        name = key.split(":", 1)[1]
        out.append(f"[{verdict.upper():<11}] {cat:<9} {change:<8} {name}")
        if change == "changed":
            out.append(f"              before: {before['v'][:110]}")
            out.append(f"              after:  {after['v'][:110]}")
        elif item.get("v") and cat not in ("sudoers", "autostart", "ssh_keys", "cron", "systemd", "preload", "apt"):
            out.append(f"              {item['v'][:110]}")
        if why:
            out.append(f"              why: {why}")
        if verdict in ("unexplained", "confirm"):
            port = name.rsplit(":", 1)[-1]
            out.append(f"              ATT&CK: {DRIFT_ATTACK.get(cat, '-')}")
            out.append("              check: " + DRIFT_CHECK.get(cat, "").format(name=name, path=item.get("path") or name, port=port))
    if not explained:
        out.append("Nothing changed.")
    out += ["", "Explained = tied to a package installation (dpkg.log), the CyberShield installer or a maintenance window. "
            "Unexplained changes to accounts, privileged groups, sudo rules, SUID programs, autostart entries or exposed ports "
            "become alert cs-lin-039; persistence files are already alerted by the file integrity monitor.",
            "Method: baseline drift, as osquery or Tripwire do, plus the explanation step most tools leave to you."]
    return "\n".join(out)


def dpkg_owns(path, _follow=True):
    """True if an installed package ships this file (dpkg -S). Files written by maintainer scripts are not owned, with
    one exception: a symlink a package's script makes to enable a unit (/etc/systemd/system/*.wants/x.service ->
    /usr/lib/systemd/system/x.service) counts as the package's when the unit it points to is a packaged file."""
    exe = shutil.which("dpkg-query")
    if not exe:
        return True                                   # not a dpkg system: keep the time-window context
    try:
        r = subprocess.run([exe, "-S", path], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return True
    if r.returncode == 0 and bool(r.stdout.strip()):
        return True
    if _follow and os.path.islink(path):
        target = os.path.realpath(path)
        if target in CYBERSHIELD_UNITS:
            return True
        if target != path and target.startswith(("/usr/lib/systemd/", "/lib/systemd/")):
            return dpkg_owns(target, _follow=False)
    return path in CYBERSHIELD_UNITS


def _owner_name(uid):
    try:
        import pwd
        return pwd.getpwuid(uid).pw_name
    except (KeyError, ImportError):
        return str(uid)


def fim_diff(old, new, package_context=False, owned=None):
    """Change lines between two snapshots. History files only report shrinking or deletion (growth is normal).
    APT sources, keys and hooks (and, since v4.20.1, cron jobs, ld.so.preload and SSH keys) created or changed during a
    package run count as the package's only if a package owns
    them (`owned`, default dpkg -S); otherwise they are marked context=package-script and still alert (v4.16.1): being
    inside the package time window is not enough proof for files that decide what root installs and runs."""
    host = sanitize_field(os.uname().nodename, 64)
    ctx = "package-manager" if package_context else "interactive"
    owned = owned or dpkg_owns
    lines = []
    for path in sorted(set(old) | set(new)):
        a, b = old.get(path), new.get(path)
        cat = (b or a)["category"]
        if cat == "attr":                               # attribute lines: what was protected and is not any more
            fa, fb = (a or {}).get("flags", ""), (b or {}).get("flags", "")
            removed = "".join(ch for ch in fa if ch not in fb)
            added = "".join(ch for ch in fb if ch not in fa)
            real = path[len("attr:"):]
            for event, flags in (("ATTR_REMOVED", removed), ("ATTR_ADDED", added)):
                if flags:
                    lines.append(f"{iso_utc()} {host} cybershield-fim: {event} category=attr path={sanitize_field(real, 200)} "
                                 f"flags={flags} now={fb or '-'} owner={_owner_name((b or a)['owner'])} context={ctx}")
            continue
        if a and not b:
            event = "DELETED"
        elif b and not a:
            event = "CREATED"
        elif a["sha256"] != b["sha256"]:
            event = "TRUNCATED" if cat == "history" and b["size"] < a["size"] else "MODIFIED"
            if event == "TRUNCATED" and history_trimmed(a.get("lines"), b.get("lines")):
                event = "TRIMMED"                          # the shell keeping its last N lines: recorded, not an alert
        else:
            continue
        if cat == "history" and event not in ("TRUNCATED", "TRIMMED", "DELETED"):
            continue
        sizes = f"{a['size'] if a else '-'}->{b['size'] if b else '-'}"
        hashes = f"{a['sha256'][:12] if a else '-'}->{b['sha256'][:12] if b else '-'}"
        owner = _owner_name((b or a)["owner"])
        link = f" link={b['link']}" if b and b.get("link") else ""
        line_ctx = ctx
        if cat in UNOWNED_ALERT_CATEGORIES and package_context and b and not owned(path):
            line_ctx = "package-script"
        perm = ""
        if cat == "apt" and b and b.get("mode") is not None:   # APT reads these as a normal user too: must be world-readable
            perm = f" mode={b['mode']:04o} readable={'yes' if b['mode'] & 0o004 else 'no'}"
        hist = ""
        if cat == "history" and event in ("TRUNCATED", "TRIMMED") and a and b:
            ch = history_change(a.get("lines"), b.get("lines"))
            if ch:                                         # evidence for the analyst: never the commands, only counts
                hist = f" lines_removed={ch[0]} lines_added={ch[1]} removed_from={ch[2].replace(' ', '-')}"
        lines.append(f"{iso_utc()} {host} cybershield-fim: {event} category={cat} path={sanitize_field(path, 200)} size={sizes} "
                     f"sha256={hashes} owner={owner}{link}{perm}{hist} context={line_ctx}")
    return lines


class FileIntegrityMonitor:
    """Keeps the baseline in the vault folder (root-only) and appends change lines to the FIM log."""

    def __init__(self, cfg, log_path=FIM_LOG, targets=FIM_TARGETS, attrs=ATTR_TARGETS):
        self.cfg, self.log_path, self.targets, self.attrs = cfg, log_path, targets, attrs
        self.baseline_path = os.path.join(vault_paths(cfg)["dir"], "fim-baseline.json")
        self.last = 0.0

    def _load(self):
        try:
            with open(self.baseline_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    def _save(self, snap):
        tmp = self.baseline_path + ".tmp"
        _write_private(tmp, json.dumps(snap))
        os.replace(tmp, self.baseline_path)

    @staticmethod
    def _ai_scan(old, new):
        """New or changed downloads that embed AI API keys, or executables that call AI APIs (LLM-enabled malware)."""
        host = sanitize_field(os.uname().nodename, 64)
        out = []
        for path, entry in sorted(new.items()):
            if entry.get("category") != "downloads" or (old.get(path) or {}).get("sha256") == entry["sha256"]:
                continue
            verdict, found, executable = ai_indicators(path)
            if verdict:
                out.append(f"{iso_utc()} {host} cybershield-fim: AI_INDICATORS category=downloads path={sanitize_field(path, 200)} "
                           f"verdict={verdict} indicators={','.join(found)} exec={'yes' if executable else 'no'} "
                           f"sha256={entry['sha256'][:16]} owner={_owner_name(entry['owner'])}")
        return out

    def scan(self, force=False):
        """Returns the change lines written (empty on the first run, which only records the baseline)."""
        if not force and time.monotonic() - self.last < FIM_INTERVAL_SEC:
            return []
        self.last = time.monotonic()
        old = self._load()
        meta = (old or {}).pop("__meta__", None) or {}
        new = fim_snapshot(self.targets, previous=old, attrs=self.attrs)
        categories = sorted({c for c, _ in self.targets} | ({"attr"} if self.attrs else set()))
        os.makedirs(os.path.dirname(self.log_path), mode=0o750, exist_ok=True)
        host = sanitize_field(os.uname().nodename, 64)
        if old is None:
            lines = [f"{iso_utc()} {host} cybershield-fim: BASELINE files={len(new)}"]
        else:
            # Categories added by an upgrade (v4.14: attributes, Downloads) start with a baseline, not with alerts.
            known = set(meta.get("categories") or {e.get("category") for e in old.values()})
            fresh = [c for c in categories if c not in known]
            for path, entry in new.items():
                if entry["category"] in fresh:
                    old[path] = entry
            lines = [f"{iso_utc()} {host} cybershield-fim: BASELINE categories={','.join(fresh)}"] if fresh else []
            lines += fim_diff(old, new, package_manager_active())
            lines += self._ai_scan(old, new)
        if lines:
            _append_private(self.log_path, "\n".join(lines) + "\n")
        self._save(dict(new, __meta__={"categories": categories, "version": __version__}))
        return [] if old is None else [l for l in lines if "cybershield-fim: BASELINE" not in l]


def system_shutting_down():
    state = run_safe(["systemctl", "is-system-running"]).strip()
    return state == "stopping"
