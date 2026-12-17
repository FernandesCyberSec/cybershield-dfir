

# --------------------------------------------------------------------------- self-check (v4.12)

def last_heartbeat(cfg):
    """The newest heartbeat record in the SIEM export, or None. Raises PermissionError if unreadable."""
    try:
        with open(vault_paths(cfg)["siem"], "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - 512 * 1024))
            tail = f.read().decode("utf-8", "replace").splitlines()
    except FileNotFoundError:
        return None
    for line in reversed(tail):
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if rec.get("severity") == "HEARTBEAT":
            return rec
    return None


def command_output(cmd):
    """stdout of a command whatever its exit status (systemctl is-active exits 3 for 'inactive'); '' if it cannot run."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def _ago(seconds):
    seconds = max(0, int(seconds))
    if seconds < 120:
        return f"{seconds} s ago"
    if seconds < 7200:
        return f"{seconds // 60} min ago"
    if seconds < 172800:
        return f"{seconds // 3600} h ago"
    return f"{seconds // 86400} days ago"


def apt_trust_issues(sources=APT_SOURCES, conf="/etc/apt/apt.conf.d/*", keyrings="/etc/apt/keyrings/*"):
    """(unreadable, orphans): APT sources, keys and hooks that are not world-readable, and keys in /etc/apt/keyrings
    that no source names in signed-by / Signed-By (keys under /usr/share/keyrings belong to packages and are skipped)."""
    import glob as _glob
    files = [p for pat in sources + APT_KEYRINGS + (conf,) for p in sorted(_glob.glob(pat))]
    unreadable = []
    for p in files:
        try:
            st = os.stat(p)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode) and not st.st_mode & 0o004 and not p.endswith("~"):
            unreadable.append(p)
    text = ""
    for pat in sources:
        for p in sorted(_glob.glob(pat)):
            try:
                with open(p, "r", encoding="utf-8", errors="replace") as f:
                    text += f.read() + "\n"
            except OSError:
                return unreadable, []                  # a source we cannot read may name any key: do not guess orphans
    named = set(re.findall(r"(?i)signed-by\s*[=:]\s*([^\s\]]+)", text))
    orphans = [p for p in sorted(_glob.glob(keyrings)) if os.path.isfile(p) and p not in named]
    return unreadable, orphans
