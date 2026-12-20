

# --------------------------------------------------------------------------- evidence on an encrypted volume (v4.31)

REMOVABLE_PREFIXES = ("/media/", "/mnt/", "/run/media/")
GENERIC_MOUNTS = ("/", "/media", "/mnt", "/run", "/run/media")


def evidence_dir_problem(path, ismount=os.path.ismount):
    """Why evidence must not be written to `path` now (None if it can): a folder on a removable or encrypted volume
    (VeraCrypt, a USB disk) is refused while that volume is not mounted, so evidence never lands unencrypted on the
    system disk in its place."""
    p = os.path.abspath(path)
    if not p.startswith(REMOVABLE_PREFIXES):
        return None
    a = p
    while a not in ("/", ""):
        if a not in GENERIC_MOUNTS and ismount(a):
            return None
        a = os.path.dirname(a)
    return (f"{p} is on a volume that is not mounted. Mount it first (VeraCrypt); CyberShield does not write evidence "
            "to the unencrypted system disk in its place.")


def set_evidence_dir(cfg, path, config_path=None):
    """Root: where reports and evidence are written (config.json, atomic), recorded in the vault."""
    if os.geteuid() != 0:
        return False, "Changing the evidence folder needs root: sudo cybershield --set-evidence-dir FOLDER"
    new = os.path.abspath(os.path.expanduser(path)) if path not in ("", "default") else ""
    if new:
        problem = evidence_dir_problem(new)
        if problem:
            return False, problem
        if not os.path.isdir(new):
            return False, f"{new} does not exist: create it first (mkdir -p) so its owner is the one you want."
    cfg_path = config_path or CONFIG_FILE
    try:
        with open(cfg_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        st = os.stat(cfg_path)
    except FileNotFoundError:
        data, st = {}, None
    except (OSError, ValueError) as e:
        return False, f"Cannot read {cfg_path}: {e}"
    old = data.get("evidence_dir", "") or "(default: ~/Desktop/evidence)"
    data["evidence_dir"] = new
    tmp = cfg_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    if st:
        os.chown(tmp, st.st_uid, st.st_gid)
        os.chmod(tmp, st.st_mode & 0o7777)
    else:
        os.chmod(tmp, 0o644)
    os.replace(tmp, cfg_path)
    who = sanitize_field(_acting_user(), 64)
    append_tamper_evident_log(cfg, 0.0, "CONFIG", "-", f"Evidence folder changed from {sanitize_field(old, 200)} to "
                              f"{sanitize_field(new or '(default)', 200)} by {who}", queue=False)
    note = (" Reports are refused while that volume is not mounted, rather than written unencrypted."
            if new.startswith(REMOVABLE_PREFIXES) else "")
    return True, f"[OK] Reports and evidence now go to {new or 'the default folder (~/Desktop/evidence)'}.{note} Recorded in the audit vault."


def archive_evidence(cfg, src, dest=None, runner=None, now=None):
    """Root: a tar archive of an evidence folder (owners, modes and times kept), compared with the original, with a
    SHA-256 sidecar and the digest sealed in the vault. The original is never touched."""
    runner = runner or (lambda cmd: subprocess.run(cmd, capture_output=True, text=True))
    if os.geteuid() != 0:
        return False, "Archiving evidence needs root (it reads every file and seals the digest): sudo cybershield --archive-evidence FOLDER"
    src = os.path.abspath(os.path.expanduser(src)).rstrip("/")
    if not os.path.isdir(src) or os.path.islink(src):
        return False, f"{src} is not a folder."
    dest = os.path.abspath(os.path.expanduser(dest)) if dest else os.path.join(evidence_base(cfg), "Archives")
    problem = evidence_dir_problem(dest)
    if problem:
        return False, problem
    if dest == src or dest.startswith(src + "/"):
        return False, "The archive cannot be written inside the folder being archived."
    os.makedirs(dest, mode=0o700, exist_ok=True)
    stamp = datetime.fromtimestamp(now or time.time(), timezone.utc).strftime("%Y%m%d-%H%M%SZ")
    name = f"{re.sub(r'[^A-Za-z0-9._-]', '_', os.path.basename(src))}-{stamp}.tar"
    out = os.path.join(dest, name)
    parent, base = os.path.dirname(src), os.path.basename(src)
    r = runner(["tar", "-cpf", out, "-C", parent, base])
    if r.returncode != 0:
        return False, f"tar failed: {(r.stderr or '').strip()[:300]}"
    r = runner(["tar", "-df", out, "-C", parent, base])
    if r.returncode != 0:
        return False, f"[MISMATCH] the archive differs from the folder (files changing while archiving?): {(r.stdout + r.stderr).strip()[:300]}"
    files = len([l for l in runner(["tar", "-tf", out]).stdout.splitlines() if l and not l.endswith("/")])
    digest = sha256_file(out)
    with open(out + ".sha256", "w", encoding="utf-8") as f:
        f.write(f"{digest}  {name}\n")
    append_tamper_evident_log(cfg, 0.0, "SEALED", "-", f"Evidence archived: {sanitize_field(name, 120)} from "
                              f"{sanitize_field(src, 160)} ({files} files, compared with the original) SHA256:{digest}", queue=False)
    custody = ""
    if os.path.isfile(os.path.join(src, "01_IMMUTABLE_MASTER", "ACQUISITION.sha256")):     # a case: record the movement
        _append_custody(src, {"utc": iso_utc(), "action": "archived (tar)", "by": f"{_acting_user()}@{os.uname().nodename}",
                              "from": storage_label(src), "to": storage_label(out), "purpose": "archive",
                              "files": files, "result": "OK identical (tar --compare)", "manifest_sha256": digest})
        custody = " The movement was added to the case's CUSTODY.log."
    return True, (f"[OK] {out}\n     {files} files, identical to {src} (tar --compare), SHA-256 {digest}\n"
                  f"     Digest sealed in the audit vault; sidecar {name}.sha256 beside it.\n"
                  f"     The evidence was not touched.{custody} Check the archive later with: cd '{dest}' && sha256sum -c '{name}.sha256'")


def set_auto_open(cfg, value, config_path=None):
    """Root: change the popup threshold in config.json (atomic, same owner and mode) and record it in the vault."""
    if os.geteuid() != 0:
        return False, "Changing the popup threshold needs root: sudo cybershield --set-auto-open VALUE"
    try:
        new = parse_auto_open(value)
    except ValueError as e:
        return False, f"Invalid value {value!r}: {e} (or 'off')."
    path = config_path or CONFIG_FILE
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        st = os.stat(path)
    except FileNotFoundError:
        data, st = {}, None
    except (OSError, ValueError) as e:
        return False, f"Cannot read {path}: {e}"
    old = auto_open_threshold(dict(cfg, **data))
    data["auto_open_min_cvss"] = new
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    if st:
        os.chown(tmp, st.st_uid, st.st_gid)
        os.chmod(tmp, st.st_mode & 0o7777)
    else:
        os.chmod(tmp, 0o644)
    os.replace(tmp, path)
    fmt = lambda v: "off" if v is None else f"{v:.1f}"  # noqa: E731
    who = sanitize_field(_acting_user(), 64)
    append_tamper_evident_log(cfg, 0.0, "CONFIG", "-", f"Popup threshold changed from {fmt(old)} to {fmt(new)} by {who}",
                              queue=False)
    msg = f"[OK] The console now opens by itself for alerts with score >= {fmt(new)} (was {fmt(old)}); applies within 30 s."
    if new is None:
        msg = f"[OK] The console no longer opens by itself (was {fmt(old)}); notifications continue. Applies within 30 s."
    try:
        queue = float(data.get("min_cvss", cfg.get("min_cvss", 0.0)) or 0.0)
    except (TypeError, ValueError):
        queue = 0.0
    if new is not None and new < queue:
        msg += (f"\n[NOTE] Only alerts with score >= {queue:.1f} are queued (installation profile), so no popup opens "
                f"below {queue:.1f}. Lower alerts are still recorded: cybershield --list --all")
    return True, msg


def request_auto_open(value):
    """From the (unprivileged) GUI: change the popup threshold as root through polkit."""
    arg = "off" if value is None else f"{value:.1f}"
    if os.geteuid() == 0:
        return set_auto_open(load_config(), arg)
    pkexec = shutil.which("pkexec")
    if not pkexec:
        return False, f"pkexec is not available. Run in a terminal: sudo cybershield --set-auto-open {arg}"
    try:
        r = subprocess.run([pkexec, sys.executable, os.path.abspath(__file__), "--set-auto-open", arg],
                           capture_output=True, text=True, timeout=180)
    except Exception as e:  # noqa: BLE001
        return False, str(e)
    return r.returncode == 0, (r.stdout or r.stderr).strip() or f"exit code {r.returncode}"
