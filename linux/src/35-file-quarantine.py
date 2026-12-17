

# --------------------------------------------------------------------------- file quarantine (v4.26)

QUARANTINE_DIR = "/var/lib/cybershield-quarantine"
QUARANTINE_MAX_BYTES = 512 * 1024 * 1024
YARA_RULES_DIR = "/etc/cybershield/yara"
QID_RE = re.compile(r"^Q-\d{8}-\d{6}-[0-9a-f]{8}$")
# Never quarantined: removing them would break the system (contain by other means and rebuild instead).
QUARANTINE_PROTECTED = re.compile(r"^/(bin|sbin|lib|lib32|lib64|libx32|boot|proc|sys|dev|run)(/|$)|^/usr/(bin|sbin|lib|lib32|lib64|libexec)/|"
                                  r"^/etc/(passwd|shadow|group|gshadow|sudoers|fstab|hostname|hosts|ld\.so\.cache)$|^/var/lib/cybershield")


def _file_type(data):
    try:
        r = subprocess.run(["file", "-b", "-"], input=data[:65536], capture_output=True, timeout=10)
        return r.stdout.decode("utf-8", "replace").strip()[:200]
    except (OSError, subprocess.SubprocessError):
        return ""


def yara_check(rules_dir=YARA_RULES_DIR):
    """The doctor's line on YARA: the rules are installed with CyberShield; the yara program comes from the distribution."""
    try:
        n = len([f for f in os.listdir(rules_dir) if f.endswith((".yar", ".yara"))])
    except OSError:
        n = 0
    if not n:
        return ("WARN", "YARA rules", f"no rules in {rules_dir} (reinstall CyberShield)")
    if not shutil.which("yara"):
        return ("OK", "YARA rules", f"{n} rule file(s) installed; the yara program is not, so files are checked without them "
                "(sudo apt install yara)")
    return ("OK", "YARA rules", f"{n} rule file(s) in {rules_dir}, used by the quarantine and an alert's file details")


def yara_scan(path, rules_dir=YARA_RULES_DIR):
    """Names of the YARA rules (from rules_dir, if yara is installed) that match a file; [] if none or unavailable."""
    yara = shutil.which("yara")
    try:
        rule_files = sorted(os.path.join(rules_dir, f) for f in os.listdir(rules_dir) if f.endswith((".yar", ".yara")))
    except OSError:
        rule_files = []
    if not yara or not rule_files:
        return []
    hits = []
    for rf in rule_files:
        try:
            r = subprocess.run([yara, "-w", rf, path], capture_output=True, text=True, timeout=60)
            hits += [line.split()[0] for line in r.stdout.splitlines() if line.strip()]
        except (OSError, subprocess.SubprocessError):
            continue
    return sorted(set(hits))


def processes_running(path, proc="/proc"):
    """PIDs whose program is this file (it keeps running after the file is moved: stop it separately)."""
    real = os.path.realpath(path)
    pids = []
    try:
        for d in os.listdir(proc):
            if d.isdigit():
                try:
                    exe = os.readlink(f"{proc}/{d}/exe")
                except OSError:
                    continue
                if exe == real or exe == real + " (deleted)":
                    pids.append(int(d))
    except OSError:
        pass
    return pids


def quarantine_file(cfg, path, reason, qdir=QUARANTINE_DIR, now=None):
    """Root: moves a suspicious file into the quarantine (compressed, not executable, root-only), with its hash, owner,
    permissions, times, type, AI indicators and YARA matches; recorded in the vault. Returns (ok, message)."""
    if os.geteuid() != 0:
        return False, "Quarantine needs root: sudo cybershield --quarantine PATH --reason TEXT"
    reason = sanitize_field(reason or "", 300)
    if len(reason) < 10:
        return False, "Give the reason with --reason (at least 10 characters): it is recorded with the file."
    path = os.path.abspath(path or "")
    try:
        st = os.lstat(path)
    except OSError as e:
        return False, f"Cannot read {path}: {e.strerror}"
    if stat.S_ISLNK(st.st_mode):
        return False, f"{path} is a symbolic link to {os.readlink(path)}: quarantine the target, or remove the link."
    if not stat.S_ISREG(st.st_mode):
        return False, f"{path} is not a regular file."
    if QUARANTINE_PROTECTED.search(os.path.realpath(path)):
        return False, (f"{path} is part of the operating system or of CyberShield: moving it could break the machine. "
                       "Contain it another way (stop the process, block its network) and rebuild from trusted media.")
    if st.st_size > QUARANTINE_MAX_BYTES:
        return False, f"{path} is larger than {QUARANTINE_MAX_BYTES // 1024 // 1024} MiB: image the disk instead."
    with open(path, "rb") as f:
        data = f.read()
    digest = hashlib.sha256(data).hexdigest()
    when = datetime.fromtimestamp(now or time.time(), timezone.utc)
    qid = f"Q-{when:%Y%m%d-%H%M%S}-{digest[:8]}"
    dest = os.path.join(qdir, qid)
    os.makedirs(qdir, mode=0o700, exist_ok=True)
    os.chmod(qdir, 0o700)
    os.makedirs(dest, mode=0o700)
    payload = os.path.join(dest, "payload.gz")
    with gzip.open(payload, "wb", compresslevel=6) as g:
        g.write(data)
    os.chmod(payload, 0o400)
    with gzip.open(payload, "rb") as g:
        if hashlib.sha256(g.read()).hexdigest() != digest:
            shutil.rmtree(dest, ignore_errors=True)
            return False, "The quarantined copy does not match the original; nothing was moved."
    verdict, found, executable = ai_indicators(path)
    meta = {"id": qid, "path": path, "sha256": digest, "md5": hashlib.md5(data).hexdigest(),
            "size": st.st_size, "mode": f"{stat.S_IMODE(st.st_mode):04o}", "uid": st.st_uid, "gid": st.st_gid,
            "owner": _owner_name(st.st_uid), "mtime": datetime.fromtimestamp(st.st_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "ctime": datetime.fromtimestamp(st.st_ctime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "quarantined": when.strftime("%Y-%m-%dT%H:%M:%SZ"), "by": sanitize_field(_acting_user(), 40), "reason": reason,
            "type": _file_type(data), "ai_indicators": {"verdict": verdict, "found": found, "executable": executable},
            "yara": yara_scan(path), "running_pids": processes_running(path)}
    with open(os.path.join(dest, "metadata.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=1)
    os.chmod(os.path.join(dest, "metadata.json"), 0o600)
    os.unlink(path)
    append_tamper_evident_log(cfg, 0.0, "CONTAINED", "-", f"Quarantined {qid}: {path} SHA256:{digest} size {st.st_size} by "
                              f"{meta['by']}: {reason}", queue=False)
    msg = [f"[OK] {path} moved to quarantine {qid} (SHA-256 {digest}); recorded in the audit vault.",
           f"     Type: {meta['type'] or 'unknown'}" + (f" | AI indicators: {verdict} ({', '.join(found)})" if verdict else "")
           + (f" | YARA: {', '.join(meta['yara'])}" if meta["yara"] else "")]
    if meta["running_pids"]:
        msg.append(f"[!!] Still running from this file: PID {', '.join(map(str, meta['running_pids']))}. Moving the file does "
                   "not stop them: see the process tree, then stop them (sudo kill PID) once the evidence is kept.")
    msg.append(f"     Undo: sudo cybershield --restore {qid} --reason TEXT")
    return True, "\n".join(msg)


def _load_quarantine(qid, qdir=QUARANTINE_DIR):
    if not QID_RE.match(str(qid or "")):
        return None, "Give the quarantine id (Q-YYYYMMDD-HHMMSS-xxxxxxxx, see sudo cybershield --quarantine-list)."
    try:
        with open(os.path.join(qdir, qid, "metadata.json"), "r", encoding="utf-8") as f:
            return json.load(f), ""
    except (OSError, ValueError):
        return None, f"No quarantined item {qid}."


def restore_file(cfg, qid, reason, to=None, qdir=QUARANTINE_DIR):
    """Root: puts a quarantined file back (original or given path) with its owner, permissions and times; recorded."""
    if os.geteuid() != 0:
        return False, "Restoring needs root."
    reason = sanitize_field(reason or "", 300)
    if len(reason) < 10:
        return False, "Give the reason with --reason (at least 10 characters)."
    meta, err = _load_quarantine(qid, qdir)
    if err:
        return False, err
    if meta.get("restored"):
        return False, f"{qid} was already restored on {meta['restored']}."
    target = os.path.abspath(to or meta["path"])
    if os.path.lexists(target):
        return False, f"{target} exists: restore elsewhere with --to PATH."
    with gzip.open(os.path.join(qdir, qid, "payload.gz"), "rb") as g:
        data = g.read()
    if hashlib.sha256(data).hexdigest() != meta["sha256"]:
        return False, f"The quarantined copy of {qid} no longer matches its recorded SHA-256; not restored."
    os.makedirs(os.path.dirname(target), exist_ok=True)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chown(target, int(meta["uid"]), int(meta["gid"]))
    os.chmod(target, int(meta["mode"], 8))
    mt = _utc_epoch(meta["mtime"])
    os.utime(target, (mt, mt))
    meta.update(restored=utc_stamp(), restored_to=target, restored_by=sanitize_field(_acting_user(), 40), restore_reason=reason)
    mpath = os.path.join(qdir, qid, "metadata.json")
    os.chmod(mpath, 0o600)
    with open(mpath, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=1)
    append_tamper_evident_log(cfg, 0.0, "CONTAINED", "-", f"Restored {qid} to {target} SHA256:{meta['sha256']} by "
                              f"{meta['restored_by']}: {reason}", queue=False)
    return True, f"[OK] {qid} restored to {target} (owner, permissions and modification time as before); recorded in the vault."


def quarantine_list(qdir=QUARANTINE_DIR):
    if os.geteuid() != 0:
        return "The quarantine is readable by root only: sudo cybershield --quarantine-list"
    try:
        ids = sorted((d for d in os.listdir(qdir) if QID_RE.match(d)), reverse=True)
    except OSError:
        ids = []
    if not ids:
        return "The quarantine is empty."
    out = ["Quarantine (newest first): compressed, root-only, never executable.", ""]
    for qid in ids:
        meta, _ = _load_quarantine(qid, qdir)
        if not meta:
            continue
        state = f"restored to {meta['restored_to']} on {meta['restored']}" if meta.get("restored") else "in quarantine"
        out += [f"  {qid}  {meta['path']}  ({meta['size']} bytes, {meta.get('type', '')[:50]})",
                f"      SHA-256 {meta['sha256']} | {state} | by {meta['by']}: {meta['reason']}"]
        extra = [f"AI {meta['ai_indicators']['verdict']}" if meta.get("ai_indicators", {}).get("verdict") else "",
                 f"YARA {', '.join(meta['yara'])}" if meta.get("yara") else ""]
        if any(extra):
            out.append("      " + " | ".join(x for x in extra if x))
    out += ["", "Restore: sudo cybershield --restore ID --reason TEXT [--to PATH]   |   analyse a copy offline, never run it."]
    return "\n".join(out)


def quarantine_check(qdir=QUARANTINE_DIR):
    """(status, check, detail) for --doctor: the quarantine folder must stay root-only."""
    name = "Quarantine"
    try:
        st = os.stat(qdir)
    except OSError:
        return ("OK", name, "empty (no folder yet)")
    if st.st_uid != 0 or stat.S_IMODE(st.st_mode) & 0o077:
        return ("FAIL", name, f"{qdir} must be owned by root with mode 0700 (is {stat.S_IMODE(st.st_mode):04o}): sudo chmod 700 {qdir}")
    try:
        n = sum(1 for d in os.listdir(qdir) if QID_RE.match(d))
    except OSError:
        n = 0
    return ("OK", name, f"{n} item(s), root-only")


AUTO_OPEN_PRESETS = (9.0, 7.0, 4.0, 0.1, None)   # CVSS v3.1 band floors (critical, high, medium, low) and off


def parse_auto_open(value):
    """'off' -> None, '0'..'10' -> float; ValueError otherwise."""
    text = str(value).strip().lower().replace(",", ".")
    if text in ("off", "none", "no", "false", ""):
        return None
    v = round(float(text), 1)
    if not 0.0 <= v <= 10.0:
        raise ValueError("the score must be between 0 and 10")
    return v
