

# --------------------------------------------------------------------------- memory acquisition with AVML (v6.0)

def kernel_lockdown(path=LOCKDOWN_FILE):
    """'none', 'integrity' or 'confidentiality' (the bracketed word), or '' when the kernel has no lockdown support."""
    try:
        m = re.search(r"\[(\w+)\]", open(path).read())
    except OSError:
        return ""
    return m.group(1) if m else ""


def install_avml(fetch=None, path=AVML_PATH):
    """sudo cybershield --install-avml: downloads AVML from Microsoft's release and keeps it only if its SHA-256 is the
    pinned one. Returns (ok, message)."""
    if os.path.isfile(path) and sha256_file(path) == AVML_SHA256:
        return True, f"AVML {AVML_VERSION} already installed ({path})."
    try:
        data = (fetch or (lambda u: urllib.request.urlopen(u, timeout=120).read()))(AVML_URL)
    except Exception as e:  # noqa: BLE001 - offline, DNS, TLS, HTTP
        return False, f"AVML not downloaded from {AVML_URL}: {e}"
    got = hashlib.sha256(data).hexdigest()
    if got != AVML_SHA256:
        return False, (f"[MISMATCH] The file from {AVML_URL} has SHA-256 {got}, not the pinned {AVML_SHA256}: "
                       "not installed. Nothing was changed.")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".part"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o700)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chmod(tmp, 0o755)
    os.replace(tmp, path)
    return True, f"AVML {AVML_VERSION} installed in {path} (SHA-256 {AVML_SHA256} checked)."


def memory_check(path=AVML_PATH, lockdown=None):
    """The doctor's line on memory acquisition (optional; never a warning on its own)."""
    mode = kernel_lockdown() if lockdown is None else lockdown
    if not os.path.isfile(path):
        return ("OK", "Memory acquisition", "optional, not installed: sudo cybershield --install-avml")
    if os.geteuid() == 0 and sha256_file(path) != AVML_SHA256:
        return ("FAIL", "Memory acquisition", f"{path} does not match the pinned SHA-256 of AVML {AVML_VERSION}: reinstall it "
                "(sudo cybershield --install-avml) and find out who changed it")
    if mode == "confidentiality":
        return ("OK", "Memory acquisition", "AVML installed, but kernel lockdown is in confidentiality mode: RAM cannot be "
                "read on this boot (the volatile-state report still works)")
    return ("OK", "Memory acquisition", f"AVML {AVML_VERSION} ready (kernel lockdown: {mode or 'none'}); "
            "sudo cybershield --memory-image DIR")


def _run_with_progress(cmd, out_file, total, popen=None, interval=5.0, show=None):
    """Runs a long acquisition, showing how much is written every few seconds. Ctrl+C stops it cleanly.
    Returns (returncode, last error line, interrupted)."""
    show = show or (lambda text: print(text, end="", file=sys.stderr, flush=True))
    proc = (popen or subprocess.Popen)(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    start = time.monotonic()
    try:
        while proc.poll() is None:
            try:
                done = os.path.getsize(out_file)
            except OSError:
                done = 0
            secs = time.monotonic() - start
            show(f"\r  {done / 2**30:5.1f} GiB written (RAM read: up to {total / 2**30:.1f} GiB), {int(secs // 60)} min "
                 f"{int(secs % 60):02d} s   ")
            time.sleep(interval)
    except KeyboardInterrupt:
        proc.terminate()
        try:
            proc.wait(timeout=30)
        except Exception:  # noqa: BLE001
            proc.kill()
        show("\n")
        return proc.returncode, "stopped with Ctrl+C", True
    show("\n")
    err = (proc.stderr.read() if proc.stderr else "") or ""
    return proc.returncode, (err.strip().splitlines() or ["no output"])[-1], False


def read_only_problem(dest, statvfs=os.statvfs):
    """A clear message when DIR sits on a file system mounted read-only (a write-protected disk, or one the kernel
    remounted read-only after errors), instead of a traceback halfway through an acquisition. None when writable."""
    try:
        ro = bool(statvfs(dest).f_flag & os.ST_RDONLY)
    except OSError:
        return None
    if not ro:
        return None
    return (f"[ERROR] {dest} is on a file system mounted read-only: nothing was collected. If the disk has a "
            "write-protect switch, slide it off; otherwise see why with: findmnt -T " + shlex.quote(dest)
            + " ; sudo dmesg | grep -iE 'write.protect|remount|I/O error' | tail")


def volatile_cli(cfg, dest, pcap=0, runner=None, action=None, approved_by="", approval_ref=""):
    """sudo cybershield --volatile DIR [--pcap SECONDS --approved-by WHO --approval-ref REF]: the volatile-state report as
    a case in DIR. Returns (ok, lines)."""
    if not os.path.isdir(dest):
        return False, [f"[ERROR] {dest} not found: is the disk plugged in and mounted?"]
    if read_only_problem(dest):
        return False, [read_only_problem(dest)]
    if pcap and not 1 <= pcap <= PCAP_MAX_SECONDS:
        return False, [f"[ERROR] --pcap takes 1 to {PCAP_MAX_SECONDS} seconds."]
    if pcap and capture_approval_problem(approved_by, approval_ref):
        return False, ["[ERROR] " + capture_approval_problem(approved_by, approval_ref) + " Nothing was collected."]
    lines = []
    here, _ = _disk_of("/", runner=runner)
    there, _ = _disk_of(dest, runner=runner)
    if here and here == there:
        lines.append(f"[NOTE] {dest} is on the computer's own disk ({here}): the files are small, but an external disk "
                     "keeps the evidence off the system you examine (RFC 3227 §2.2).")
    cfg = dict(cfg, volatile_pcap_seconds=pcap,
               volatile_pcap_approval=(" ".join(approved_by.split()), " ".join(approval_ref.split())) if pcap else None)
    if pcap:
        lines.append(f"Recording traffic for {pcap} s (headers only) while the other steps run; approved by "
                     f"{' '.join(approved_by.split())} ({' '.join(approval_ref.split())}), recorded as an exhibit.")
    path = (action or execute_forensic_action)("volatile", {"id": "manual", "title": "Volatile state collection"}, cfg,
                                               base_dir=dest)
    lines += [f"Report: {path}", "Next, if the memory matters, image it now (same order of volatility): "
              f"sudo cybershield --memory-image {shlex.quote(dest)}"]
    return True, lines


def memory_image(cfg, dest, allow_same_disk=False, runner=None, avml=AVML_PATH, lockdown=None, meminfo="/proc/meminfo",
                 now=None, popen=None, show=None):
    """sudo cybershield --memory-image DIR: an image of the physical memory with AVML, onto a disk other than the
    computer's own (writing tens of GiB onto the examined disk overwrites the free space where deleted files lie; RFC
    3227 §2.1 and §2.2 and NIST SP 800-86 §3.1.2 put memory before disk and warn against changing the evidence). The image and
    the kernel's details become exhibits of a case, hashed, timestamped (RFC 3161) and sealed in the vault the moment
    the acquisition ends, then locked read-only. Returns (ok, lines)."""
    run = runner or subprocess.run
    if not os.path.isfile(avml):
        return False, ["[ERROR] AVML is not installed: sudo cybershield --install-avml"]
    if sha256_file(avml) != AVML_SHA256:
        return False, [f"[ERROR] {avml} does not match the pinned SHA-256 of AVML {AVML_VERSION}: not run. "
                       "Reinstall it: sudo cybershield --install-avml"]
    mode = kernel_lockdown() if lockdown is None else lockdown
    if mode == "confidentiality":
        return False, ["[ERROR] Kernel lockdown is in confidentiality mode: the kernel refuses to let any program read the "
                       "memory (/proc/kcore, /dev/mem). Use the volatile-state report instead."]
    if not os.path.isdir(dest):
        return False, [f"[ERROR] {dest} not found: is the disk plugged in and mounted?"]
    if read_only_problem(dest):
        return False, [read_only_problem(dest)]
    here, _ = _disk_of("/", runner=None if runner is None else (lambda c: runner(c, capture_output=True, text=True).stdout))
    there, _ = _disk_of(dest, runner=None if runner is None else (lambda c: runner(c, capture_output=True, text=True).stdout))
    if here and here == there and not allow_same_disk:
        return False, [f"[ERROR] {dest} is on the computer's own disk ({here}). An image of the memory is as large as the RAM "
                       "and would overwrite the free space where deleted files can still be found. Use an external disk, "
                       "or add --allow-same-disk if you accept that."]
    try:
        ram = int(re.search(r"MemTotal:\s+(\d+) kB", open(meminfo).read()).group(1)) * 1024
    except (OSError, AttributeError):
        ram = 0
    free = shutil.disk_usage(dest).free
    if ram and free < ram:
        return False, [f"[ERROR] {dest} has {free / 2**30:.1f} GiB free; the image can take up to the size of the RAM "
                       f"({ram / 2**30:.1f} GiB) when memory does not compress."]
    host = sanitize_field(os.uname().nodename, 64)
    case_id = f"CASE-memory-{utc_stamp('%Y%m%d-%H%M%S-%fZ')}"
    master = os.path.join(dest, case_id, "01_IMMUTABLE_MASTER")
    os.makedirs(master, mode=0o700)
    os.chmod(os.path.dirname(master), 0o700)
    acq = Acquisition(master, f"{_acting_user()}@{host}", extra_hashes(cfg))
    image = os.path.join(master, "memory.lime.compressed")
    cmd = [avml, "acquire", "--compress", image]
    (show or (lambda text: print(text, end="", file=sys.stderr, flush=True)))(
        f"Reading {ram / 2**30:.1f} GiB of RAM into {master}\nThis takes several minutes; Ctrl+C stops it.\n")
    t_start = iso_utc()
    rc, why, stopped = _run_with_progress(cmd, image, ram, popen=popen, show=show)
    t_end = iso_utc()
    if stopped or rc != 0 or not os.path.isfile(image):
        _write_private(os.path.join(os.path.dirname(master), "INCOMPLETE.txt"),
                       f"Acquisition started {t_start}, ended {t_end} without completing: {why}. The partial image is not "
                       "evidence of the whole memory and was not hashed or sealed. Delete this case folder when no longer "
                       "needed.\n")
        append_tamper_evident_log(cfg, 0.0, "SEALED", "-", f"Acquisition incomplete: {sanitize_field(case_id, 80)} "
                                  f"({sanitize_field(why, 80)})", queue=False)
        return False, [f"[ERROR] Memory image not completed: {why}.",
                       f"The partial case was left in {os.path.dirname(master)} with INCOMPLETE.txt and recorded in the "
                       "vault; delete it once no longer needed."]
    say = show or (lambda text: print(text, end="", file=sys.stderr, flush=True))
    say("Hashing the image (it is read once more from the disk)…\n")
    acq.add("memory.lime.compressed", [AVML_PATH if avml == AVML_PATH else avml, "acquire", "--compress",
                                       "memory.lime.compressed"], utc=t_start,
            digests=digests_with_progress(image, ("sha256",) + acq.extra, show=say))
    acq.take("memory_kernel.txt", ["uname", "-a"])
    acq.take("memory_cmdline.txt", ["cat", "/proc/cmdline"])
    _write_private(os.path.join(master, "memory_lockdown.txt"), (mode or "no lockdown support") + "\n")
    acq.add("memory_lockdown.txt", ["cat", LOCKDOWN_FILE])
    ntp = system_profile().get("ntp", "unknown") if runner is None else "unknown"
    notes = seal_acquisition(master, cfg, case_id, ntp)
    names = sorted(os.listdir(master))
    for n in names:
        os.chmod(os.path.join(master, n), 0o444)
    lock_run = None if runner is None else (lambda c, **k: run(c, **k))
    locked = all([_chattr("+i", os.path.join(master, n), lock_run) for n in names] + [_chattr("+i", master, lock_run)])
    size = os.path.getsize(image)
    readme = os.path.join(dest, case_id, "README.txt")
    _write_private(readme, "\n".join([
        f"{case_id}: memory image of {host}, {t_start} to {t_end} (UTC; the image is taken over that time, not in one instant).",
        "01_IMMUTABLE_MASTER holds the exhibits; ACQUISITION.log says what, when, how and by whom; ACQUISITION.sha256 their",
        "SHA-256; ACQUISITION.sha256.tsr the RFC 3161 token, if an authority answered. The vault holds the manifest's digest.",
        "Check: sha256sum -c ACQUISITION.sha256 (as root, in 01_IMMUTABLE_MASTER).",
        "Work on a copy, never on the master: cp 01_IMMUTABLE_MASTER/memory.lime.compressed /some/work/dir/",
        f"Decompress the copy: {AVML_PATH} convert memory.lime.compressed memory.lime",
        "Analysis tools (Volatility 3, MemProcFS) need a symbol table built for the exact kernel in memory_kernel.txt.", ""]))
    return True, [f"[OK] Memory image: {size / 2**30:.1f} GiB of {ram / 2**30:.1f} GiB RAM in {t_start} → {t_end}",
                  f"[OK] {len(acq.rows)} exhibits hashed in {master}" + (" and locked (chattr +i)" if locked else "")] + \
        [f"  {n}" for n in notes] + [f"Read {readme} before working on the image."]
