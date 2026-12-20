

# --------------------------------------------------------------------------- black box and offline copies (v5.7.1)

# ---- the black box: a copy of every log line the service reads, kept where log-wiping scripts do not look ------------
BLACKBOX_DAYS = 30                      # days kept; older segments are removed, yesterday's are compressed
BLACKBOX_CHECKPOINT_SEC = 3600          # an hourly checkpoint (lines, bytes, SHA-256) goes into the chained vault
BLACKBOX_CHECK_RE = re.compile(r"^Black box (blackbox-\d{4}-\d\d-\d\d(?:\.\d+)?\.log): (\d+) lines, (\d+) bytes, "
                               r"sha256 ([0-9a-f]{64})$")


def _chattr(flag, path, runner=None):
    """Append-only (+a) or not (-a); False where the file system has no such attribute."""
    try:
        r = (runner or subprocess.run)(["chattr", flag, path], capture_output=True, text=True)
        return getattr(r, "returncode", 1) == 0
    except (OSError, FileNotFoundError):
        return False


def health_line(check, detail, host=None):
    host = host or sanitize_field(os.uname().nodename, 64)
    return (f"{iso_utc()} {host} cybershield-health: LAYER_FAIL check=\"{sanitize_field(check, 80)}\" "
            f"detail=\"{sanitize_field(detail, 200)}\"")


class BlackBox:
    """Every line the service reads from the watched logs, copied as it is read into a root-only folder outside
    /var/log (and to the mirror's folder when it is mounted). Each day's file is append-only (chattr +a); every hour its
    line count, size and SHA-256 go into the HMAC-chained vault, so a cut or an edit shows (--blackbox-verify), and a
    file that shrinks or is replaced raises cs-lin-040. It survives the scripts that wipe /var/log; root who looks for it
    can still remove it, which only logs sent off the computer prevent (NIST SP 800-92; ATT&CK T1070.002)."""

    def __init__(self, cfg, now=None, runner=None, health_log=None):
        self.cfg, self.runner = cfg, runner
        self.dir = os.path.join(vault_paths(cfg)["dir"], "blackbox")
        net = str(cfg.get("net_log_dir", "") or "").strip()
        self.mirror_dir = os.path.join(net, f"blackbox-{sanitize_field(os.uname().nodename, 64)}") if net else ""
        self.health_log = health_log or HEALTH_LOG
        self.day, self.path, self.f, self.sha, self.lines, self.size, self.ino = None, None, None, None, 0, 0, None
        self.mf = None                                            # the mirror's copy, kept open while it is mounted
        self.last_check = time.monotonic()
        self._open(now or time.time())

    def _name(self, now, n=0):
        return f"blackbox-{time.strftime('%Y-%m-%d', time.gmtime(now))}" + (f".{n}" if n else "") + ".log"

    def _open(self, now, n=0):
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        self.day = time.strftime("%Y-%m-%d", time.gmtime(now))
        self.path = os.path.join(self.dir, self._name(now, n))
        self.sha, self.lines, self.size = hashlib.sha256(), 0, 0
        try:
            with open(self.path, "rb") as f:                      # a restart continues the day's running hash
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    self.sha.update(chunk)
                    self.size += len(chunk)
                    self.lines += chunk.count(b"\n")
        except FileNotFoundError:
            pass
        self.f = open(self.path, "ab", buffering=0)
        os.chmod(self.path, 0o600)
        _chattr("+a", self.path, self.runner)
        self.ino = os.fstat(self.f.fileno()).st_ino

    def write(self, source, line, now=None):
        now = now or time.time()
        if time.strftime("%Y-%m-%d", time.gmtime(now)) != self.day:
            self.rotate(now)
        data = (f"{source}\t{line}".replace("\n", " ") + "\n").encode("utf-8", "replace")
        self.f.write(data)
        self.sha.update(data)
        self.lines += 1
        self.size += len(data)
        if self.mirror_dir and os.path.isdir(os.path.dirname(self.mirror_dir)):
            try:
                if self.mf is None:
                    os.makedirs(self.mirror_dir, exist_ok=True)
                    self.mf = open(os.path.join(self.mirror_dir, os.path.basename(self.path)), "ab", buffering=0)
                self.mf.write(data)
            except OSError:
                self.mf = None                                    # unmounted: tried again on the next line
        elif self.mf is not None:
            self.mf = None

    def checkpoint(self):
        if self.lines:
            append_tamper_evident_log(self.cfg, 0.0, "SEALED", "-", f"Black box {os.path.basename(self.path)}: {self.lines} "
                                      f"lines, {self.size} bytes, sha256 {self.sha.hexdigest()}", alert=None, queue=False)
        self.last_check = time.monotonic()

    def tampered(self):
        """A reason when the file was removed, replaced or cut since the last write, else ''."""
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return "the black box file was removed"
        if st.st_ino != self.ino:
            return "the black box file was replaced"
        if st.st_size < self.size:
            return f"the black box file was cut from {self.size} to {st.st_size} bytes"
        return ""

    def tick(self, now=None):
        why = self.tampered()
        if why:
            try:
                with open(self.health_log, "a", encoding="utf-8") as h:
                    h.write(health_line("Black box", f"{why}: {self.path}") + "\n")
            except OSError:
                pass
            self.f.close()
            n = 1
            while os.path.exists(os.path.join(self.dir, self._name(now or time.time(), n))):
                n += 1
            self._open(now or time.time(), n)                    # carry on in a new segment; the vault keeps the old hashes
        if time.monotonic() - self.last_check >= BLACKBOX_CHECKPOINT_SEC:
            self.checkpoint()

    def rotate(self, now):
        self.checkpoint()
        self.f.close()
        if self.mf is not None:
            self.mf.close()
            self.mf = None
        self._open(now)                       # yesterday's file is compressed by --blackbox-seal (root, every 5 min)

def blackbox_seal(cfg, now=None, runner=None):
    """Run as root by cybershield-blackbox.timer every 5 minutes, outside the service's sandbox. Setting or removing
    append-only takes CAP_LINUX_IMMUTABLE, which the detection service is not given: with it, a compromised service could
    also lift the immutable flag from /root or the vault (least privilege, NIST SP 800-53 AC-6). Today's files become
    append-only; older days are compressed; files older than BLACKBOX_DAYS are removed. Returns what was done."""
    now = now or time.time()
    d = os.path.join(vault_paths(cfg)["dir"], "blackbox")
    today = f"blackbox-{time.strftime('%Y-%m-%d', time.gmtime(now))}"
    done = {"sealed": 0, "compressed": 0, "removed": 0, "failed": 0}
    try:
        names = sorted(os.listdir(d))
    except OSError:
        return done
    for n in names:
        p = os.path.join(d, n)
        m = re.match(r"blackbox-(\d{4}-\d\d-\d\d)", n)
        if not m:
            continue
        if n.startswith(today):
            done["sealed" if _chattr("+a", p, runner) else "failed"] += 1
            continue
        age = now - calendar.timegm(time.strptime(m.group(1), "%Y-%m-%d"))
        if age > BLACKBOX_DAYS * 86400:
            _chattr("-a", p, runner)
            try:
                os.remove(p)
                done["removed"] += 1
            except OSError:
                done["failed"] += 1
        elif n.endswith(".log"):
            _chattr("-a", p, runner)
            try:
                with open(p, "rb") as src, gzip.open(p + ".gz", "wb") as dst:
                    shutil.copyfileobj(src, dst)
                os.chmod(p + ".gz", 0o600)
                os.remove(p)
                _chattr("+a", p + ".gz", runner)
                done["compressed"] += 1
            except OSError:
                _chattr("+a", p, runner)
                done["failed"] += 1
        else:
            _chattr("+a", p, runner)
    return done


def _disk_of(path, runner=None):
    """(physical disk, file system type) behind a path, e.g. ('nvme0n1', 'ext4'); ('', '') when unknown."""
    run = runner or command_output
    src, fstype = ((run(["findmnt", "-no", "SOURCE,FSTYPE", "-T", path]) or "").split() + ["", ""])[:2]
    if not src.startswith("/dev/"):
        return "", fstype
    disk = (run(["lsblk", "-sno", "NAME", src]) or "").split()     # the device, then its parents up to the disk
    return (disk[-1].lstrip("└─├│ ") if disk else ""), fstype


# Chain of custody after acquisition (v6.5.2). ACQUISITION.log records how each exhibit was taken; CUSTODY.log, next to
# 01_IMMUTABLE_MASTER, records every later movement: who, when, from where to where, why, and whether every file still
# matched its digest on arrival (NIST SP 800-86 §3.1.2: a log of everyone who had custody and what they did;
# ISO/IEC 27037:2012 6.1). A transfer copies only evidence that still matches its acquisition digests.
CUSTODY_LOG = "CUSTODY.log"
CUSTODY_COLUMNS = ("utc", "action", "by", "from", "to", "purpose", "files", "result", "manifest_sha256")


def _case_paths(case):
    root = os.path.abspath(str(case).rstrip("/"))
    if os.path.basename(root) == "01_IMMUTABLE_MASTER":
        root = os.path.dirname(root)
    return root, os.path.join(root, "01_IMMUTABLE_MASTER")


def verify_master(master):
    """(ok, changed, missing): the exhibits of a case checked against ACQUISITION.sha256."""
    ok, changed, missing = [], [], []
    with open(os.path.join(master, "ACQUISITION.sha256"), encoding="utf-8") as f:
        for line in f:
            digest, _, name = line.rstrip("\n").partition("  ")
            if not name:
                continue
            path = os.path.join(master, name)
            if not os.path.isfile(path):
                missing.append(name)
            elif sha256_file(path) != digest:
                changed.append(name)
            else:
                ok.append(name)
    return ok, changed, missing


def _append_custody(root, row):
    path = os.path.join(root, CUSTODY_LOG)
    new = not os.path.exists(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        if new:
            f.write("# CyberShield DFIR custody log | " + "\t".join(CUSTODY_COLUMNS) + "\n")
        f.write("\t".join(" ".join(str(row[c]).split()) for c in CUSTODY_COLUMNS) + "\n")


def _case_files(root):
    out = []
    for d, _, files in os.walk(root):
        out += [os.path.relpath(os.path.join(d, f), root) for f in files]
    return sorted(out)


def custody_transfer(cfg, case, dest, purpose, runner=None):
    """sudo cybershield --custody-transfer CASE --to DIR --purpose TEXT: copies a case to DIR (another disk, the NAS),
    checks every file on arrival against the digest taken before the copy, and records the movement in CUSTODY.log
    (in the case and in the copy) and in the vault. Returns (ok, lines)."""
    root, master = _case_paths(case)
    if not os.path.isfile(os.path.join(master, "ACQUISITION.sha256")):
        return False, [f"[ERROR] {root} is not a CyberShield case (no 01_IMMUTABLE_MASTER/ACQUISITION.sha256)."]
    purpose = " ".join(str(purpose or "").split())
    if len(purpose) < 5:
        return False, ["[ERROR] Say why the evidence moves: --purpose \"...\" (the custody record must state the purpose)."]
    dest = os.path.abspath(dest)
    if not os.path.isdir(dest):
        return False, [f"[ERROR] {dest} not found: is the disk plugged in and mounted?"]
    if read_only_problem(dest):
        return False, [read_only_problem(dest)]
    if dest == root or dest.startswith(root + os.sep):
        return False, ["[ERROR] The destination is inside the case itself."]
    case_id = os.path.basename(root)
    target = os.path.join(dest, case_id)
    if os.path.exists(target):
        return False, [f"[ERROR] {target} already exists: a copy is never overwritten. Use another folder."]
    ok, changed, missing = verify_master(master)
    who = f"{_acting_user()}@{sanitize_field(os.uname().nodename, 64)}"
    if changed or missing:
        append_tamper_evident_log(cfg, 0.0, "SEALED", "-", f"Custody check failed: {sanitize_field(case_id, 80)} CHANGED:"
                                  f"{len(changed)} MISSING:{len(missing)} BY:{who}", queue=False)
        return False, [f"[ERROR] The master no longer matches its acquisition digests ({len(changed)} changed, "
                       f"{len(missing)} missing: {', '.join((changed + missing)[:5])}). Nothing was copied, and the "
                       "failed check is in the vault. Treat this as an integrity incident."]
    files = _case_files(root)
    before = {rel: sha256_file(os.path.join(root, rel)) for rel in files}
    shutil.copytree(root, target, copy_function=shutil.copy2)
    os.chmod(target, 0o700)
    after = {rel: sha256_file(os.path.join(target, rel)) if os.path.isfile(os.path.join(target, rel)) else ""
             for rel in files}
    bad = [rel for rel in files if after[rel] != before[rel]]
    manifest = os.path.join(target, f"TRANSFER-{utc_stamp('%Y%m%dT%H%M%SZ')}.sha256")
    _write_private(manifest, "".join(f"{after[rel]}  {rel}\n" for rel in files))
    msha = sha256_file(manifest)
    for name in os.listdir(os.path.join(target, "01_IMMUTABLE_MASTER")):
        os.chmod(os.path.join(target, "01_IMMUTABLE_MASTER", name), 0o444)
    os.chmod(manifest, 0o444)
    result = f"OK {len(files)}/{len(files)} verified" if not bad else f"MISMATCH {len(bad)} of {len(files)}"
    row = {"utc": iso_utc(), "action": "transfer (copy)", "by": who, "from": storage_label(root, runner),
           "to": storage_label(target, runner), "purpose": purpose, "files": len(files), "result": result,
           "manifest_sha256": msha}
    _append_custody(root, row)
    _append_custody(target, row)
    append_tamper_evident_log(cfg, 0.0, "SEALED", "-", f"Custody transfer: {sanitize_field(case_id, 80)} FILES:{len(files)} "
                              f"RESULT:{'OK' if not bad else 'MISMATCH'} TO:{sanitize_field(target, 120).replace(' ', '_')} "
                              f"BY:{who} MANIFEST_SHA256:{msha}", queue=False)
    lines = [f"[{'OK' if not bad else 'MISMATCH'}] {case_id}: {len(files)} file(s) copied to {target}, "
             + ("each one checked on arrival." if not bad else f"{len(bad)} differ: {', '.join(bad[:5])}."),
             f"  from: {row['from']}", f"  to:   {row['to']}", f"  why:  {purpose}",
             f"  manifest of the copy: {manifest} (SHA-256 {msha})",
             "Recorded in CUSTODY.log (in the case and in the copy) and in the vault."]
    return not bad, lines


def custody_text(cfg, case):
    """sudo cybershield --custody CASE: the whole chain of custody of one case, checked now."""
    root, master = _case_paths(case)
    if not os.path.isfile(os.path.join(master, "ACQUISITION.sha256")):
        return 2, f"[ERROR] {root} is not a CyberShield case (no 01_IMMUTABLE_MASTER/ACQUISITION.sha256)."
    case_id = os.path.basename(root)
    out = [f"CHAIN OF CUSTODY: {case_id}", f"Kept on: {storage_label(root)}", "", "ACQUISITION (what, when, from where, "
           "with which tool, by whom, SHA-256)"]
    try:
        with open(os.path.join(master, "ACQUISITION.log"), encoding="utf-8") as f:
            lines = f.read().splitlines()
        cols = lines[0].split(" | ", 1)[-1].split("\t") if lines else []
        for line in lines[1:]:
            r = dict(zip(cols, line.split("\t")))
            when = f"{r['started_utc']} → {r.get('utc', '')}" if r.get("started_utc") else r.get("utc", "")
            out.append(f"  {r.get('exhibit', '')}  {when}  {r.get('file', '')}  SHA-256 {r.get('sha256', '')[:16]}…  "
                       f"by {r.get('collected_by', '')}")
            if r.get("source") or r.get("tool"):
                out.append(f"        from {r.get('source', '?')}; tool {r.get('tool', '?')}"
                           + (f" (SHA-256 {r['tool_sha256'][:16]}…)" if r.get("tool_sha256") else ""))
    except OSError as e:
        out.append(f"  ACQUISITION.log unreadable: {e}")
    ok, changed, missing = verify_master(master)
    out += ["", f"INTEGRITY NOW: {len(ok)} of {len(ok) + len(changed) + len(missing)} exhibit(s) match their acquisition "
                "digests" + (f"; CHANGED: {', '.join(changed)}" if changed else "") + (f"; MISSING: {', '.join(missing)}" if missing else "")]
    if os.path.isfile(os.path.join(master, "ACQUISITION.sha256.tsr")):
        out.append("  RFC 3161 token for the manifest: ACQUISITION.sha256.tsr")
    out += ["", "MOVEMENTS (CUSTODY.log)"]
    try:
        with open(os.path.join(root, CUSTODY_LOG), encoding="utf-8") as f:
            moves = [dict(zip(CUSTODY_COLUMNS, x.split("\t"))) for x in f.read().splitlines()[1:]]
    except OSError:
        moves = []
    for m in moves:
        out += [f"  {m.get('utc', '')}  {m.get('action', '')} by {m.get('by', '')}: {m.get('result', '')}",
                f"        from {m.get('from', '')}", f"        to   {m.get('to', '')}", f"        why  {m.get('purpose', '')}"]
    if not moves:
        out.append("  none since acquisition")
    try:
        with open(cfg["vault_log"], encoding="utf-8", errors="replace") as f:
            seals = [x.split("] [-] ", 1)[-1].split(" | PREV_HASH")[0] for x in f if case_id in x]
        out += ["", "IN THE VAULT"] + [f"  {x}" for x in seals[-10:]]
    except (OSError, KeyError):
        out += ["", "IN THE VAULT: not readable (run with sudo)"]
    out += ["", "What a custody record holds, and why: cybershield --academy M9."]
    return (0 if not changed and not missing else 2), "\n".join(out)


def offline_copy(cfg, dest, now=None, runner=None):
    """sudo cybershield --offline-copy DIR: the vault's chain, its seals and the black box copied to a disk that is plugged
    in only for the copy, then unplugged (an offline copy, the '1' of the 3-2-1 rule; CISA #StopRansomware Guide, 2023;
    NIST SP 800-92 §5). The vault's key is never copied: the copy can be checked against the vault but not forged with it.
    A manifest of SHA-256 sums is written with the files, and its own SHA-256 goes into the chained vault, so a copy
    changed later on that disk shows. Returns (ok, lines)."""
    now = now or time.time()
    if not os.path.isdir(dest):
        return False, [f"[ERROR] {dest} not found: is the disk plugged in and mounted?"]
    p = vault_paths(cfg)
    lines = []
    here, _ = _disk_of(p["dir"], runner)
    there, fstype = _disk_of(dest, runner)
    if here and here == there:
        lines.append(f"[WARN] {dest} is on the same physical disk as the vault ({here}): a failed or stolen disk loses both.")
    if fstype.lower() in ("vfat", "exfat", "ntfs", "ntfs3", "fuseblk"):
        lines.append(f"[WARN] {dest} is {fstype}: file permissions are not kept, so anyone who plugs the disk in reads the "
                     "logs (user names, IPs, commands). Keep the disk with you, or use ext4 or an encrypted volume.")
    host = sanitize_field(os.uname().nodename, 64)
    stamp = time.strftime("%Y-%m-%dT%H%M%SZ", time.gmtime(now))
    out = os.path.join(dest, f"cybershield-{host}", stamp)
    try:
        os.makedirs(out, mode=0o700)
    except OSError as e:
        hint = (" The disk is mounted read-only: an NTFS disk that Windows left hibernated or not cleanly closed (Fast "
                "Startup) is mounted that way; see 'sudo dmesg | grep -i ntfs'." if e.errno == errno.EROFS else "")
        return False, lines + [f"[ERROR] Cannot write to {dest}: {e.strerror}.{hint}"]
    picks = [p["log"], p["head"], os.path.join(p["dir"], SEAL_FILE)]
    bb = os.path.join(p["dir"], "blackbox")
    picks += [os.path.join(bb, n) for n in sorted(os.listdir(bb))] if os.path.isdir(bb) else []
    manifest, total = [], 0
    for src in picks:
        if not os.path.isfile(src) or os.path.abspath(src) == os.path.abspath(p["key"]):
            continue
        rel = os.path.relpath(src, p["dir"])
        dst = os.path.join(out, rel)
        os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
        h = hashlib.sha256()
        with open(src, "rb") as fi, open(dst, "wb") as fo:
            for chunk in iter(lambda: fi.read(1 << 20), b""):
                h.update(chunk)
                fo.write(chunk)
            fo.flush()
            os.fsync(fo.fileno())
        os.chmod(dst, 0o600)
        total += os.path.getsize(dst)
        manifest.append(f"{h.hexdigest()}  {rel}")
    text = "\n".join(manifest) + "\n"
    with open(os.path.join(out, "SHA256SUMS"), "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    msha = hashlib.sha256(text.encode()).hexdigest()
    append_tamper_evident_log(cfg, 0.0, "SEALED", "-", f"Offline copy {host}/{stamp}: {len(manifest)} files, {total} bytes, "
                              f"SHA256SUMS sha256 {msha}", alert=None, queue=False)
    lines += [f"[OK] {len(manifest)} files ({total / 2**20:.1f} MiB) copied to {out}",
              f"[OK] SHA256SUMS sha256 {msha}, recorded in the vault",
              f"Check later (disk plugged in and mounted): sudo sh -c 'cd {shlex.quote(out)} && sha256sum -c SHA256SUMS'",
              "Now unmount and unplug the disk: a copy that stays connected is reachable by whoever takes the computer."]
    return True, lines
