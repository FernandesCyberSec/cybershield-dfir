

# --------------------------------------------------------------------------- file integrity monitoring (FIM)
#
# The daemon hashes a small set of persistence and anti-forensics locations every minute and writes one line per change
# to /var/log/cybershield/fim.log; Sigma rules (logsource linux/cybershield_fim) turn those lines into alerts, so FIM
# goes through the same rules, corpus, Wazuh and ATT&CK pipeline as every other source.

FIM_LOG = "/var/log/cybershield/fim.log"
FIM_INTERVAL_SEC = 60
APT_SOURCES = ("/etc/apt/sources.list", "/etc/apt/sources.list.d/*")
APT_KEYRINGS = ("/etc/apt/trusted.gpg", "/etc/apt/trusted.gpg.d/*", "/etc/apt/keyrings/*", "/usr/share/keyrings/*")
FIM_TARGETS = (  # (category, glob patterns)
    ("ssh_keys", ("/root/.ssh/authorized_keys", "/root/.ssh/authorized_keys2", "/home/*/.ssh/authorized_keys",
                  "/home/*/.ssh/authorized_keys2")),
    ("cron", ("/etc/crontab", "/etc/cron.d/*", "/etc/cron.hourly/*", "/etc/cron.daily/*", "/etc/cron.weekly/*",
              "/etc/cron.monthly/*", "/var/spool/cron/crontabs/*")),
    ("systemd", ("/etc/systemd/system/*.service", "/etc/systemd/system/*.timer", "/etc/systemd/system/*.socket",
                 "/etc/systemd/system/*.wants/*", "/etc/systemd/system/*.d/*.conf",
                 # per-user units (v4.25): start at the user's login without root (T1543.002 user services)
                 "/home/*/.config/systemd/user/*.service", "/home/*/.config/systemd/user/*.timer",
                 "/home/*/.config/systemd/user/*.wants/*")),
    ("preload", ("/etc/ld.so.preload",)),
    ("history", ("/root/.bash_history", "/root/.zsh_history", "/home/*/.bash_history", "/home/*/.zsh_history")),
    ("downloads", ("/home/*/Downloads/*", "/root/Downloads/*")),
    # Package trust (v4.16): repositories, signing keys and dpkg/apt hooks. A new source or key decides what root installs.
    ("apt", APT_SOURCES + APT_KEYRINGS + ("/etc/apt/apt.conf.d/*",)),
)
# Immutable (i) and append-only (a) attributes: removed from a protected folder, or set where malware hides (v4.14)
ATTR_TARGETS = ("/*", "/tmp/*", "/var/tmp/*", "/dev/shm/*", "/etc/cron.d/*", "/etc/ld.so.preload", "/etc/passwd",
                "/etc/shadow", "/etc/sudoers", "/etc/sudoers.d/*", "/root/.ssh/*", "/home/*/.ssh/*", "/home/*")
FS_IOC_GETFLAGS = 0x80086601
ATTR_FLAGS = {0x10: "i", 0x20: "a"}
DOWNLOAD_HASH_MAX = 200 * 2**20      # larger downloads are tracked by size and time only
AI_SCAN_MAX = 20 * 2**20             # files scanned for AI API keys and endpoints
AI_KEY_PATTERNS = (
    ("anthropic", re.compile(rb"sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{20,}")),
    ("openai", re.compile(rb"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}|\bsk-[A-Za-z0-9]{48}\b")),
    ("huggingface", re.compile(rb"\bhf_[A-Za-z0-9]{30,}\b")),
    ("google", re.compile(rb"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("groq", re.compile(rb"\bgsk_[A-Za-z0-9]{40,}\b")),
)
AI_ENDPOINTS = (
    ("openai", b"api.openai.com/v1"), ("anthropic", b"api.anthropic.com/v1"), ("google", b"generativelanguage.googleapis.com"),
    ("huggingface", b"api-inference.huggingface.co"), ("huggingface", b"router.huggingface.co"),
    ("ollama", b"localhost:11434/api/"), ("ollama", b"127.0.0.1:11434/api/"), ("openrouter", b"openrouter.ai/api/v1"),
    ("mistral", b"api.mistral.ai/v1"), ("deepseek", b"api.deepseek.com"),
)
PACKAGE_LOGS = ("/var/log/dpkg.log", "/var/log/apt/history.log", "/var/log/cybershield/installer.log")  # + our own installer
PACKAGE_WINDOW_SEC = 180
# Created or changed during a package run but shipped by no package: still alerts (context=package-script). Packages
# install their cron jobs, preload entries and keys as files they own; maintainer scripts rarely write these. systemd is
# left out: packages enable services by creating .wants links that no package owns.
UNOWNED_ALERT_CATEGORIES = ("apt", "cron", "preload", "ssh_keys", "systemd")
# CyberShield's own units, written by its installer (no package ships them): the installer's own window only. Outside it,
# any change to them still alerts: stopping or rewriting CyberShield's service is what an intruder would do.
CYBERSHIELD_UNITS = ("/etc/systemd/system/cybershield-dfir.service", "/etc/systemd/system/cybershield-doctor.service",
                     "/etc/systemd/system/cybershield-doctor.timer", "/etc/systemd/system/cybershield-blackbox.service",
                     "/etc/systemd/system/cybershield-blackbox.timer")
# systemd since v5.6.15: a timer drop-in created by hand minutes after an install was marked package-manager and raised
# nothing (seen on 2026-12-16, /etc/systemd/system/lynis.timer.d/2130.conf); a service or timer an intruder adds right
# after an update would have done the same.


def file_attributes(path):
    """'i', 'a', 'ia' or '' (ext2/3/4, btrfs, xfs flags via FS_IOC_GETFLAGS); None where the filesystem has none."""
    import fcntl
    import struct
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return None
    try:
        flags = struct.unpack("i", fcntl.ioctl(fd, FS_IOC_GETFLAGS, struct.pack("i", 0)))[0]
    except OSError:
        return None
    finally:
        os.close(fd)
    return "".join(ch for bit, ch in ATTR_FLAGS.items() if flags & bit)


def attr_snapshot(patterns=ATTR_TARGETS, decoys=None):
    """{"attr:" + path: entry} for regular files and folders that carry the i or a attribute. Decoy files are skipped:
    reading attributes opens the file, and opening a decoy is exactly what raises cs-lin-024 (until 5.2 this made the
    file integrity monitor read the SSH decoys every minute)."""
    import glob as _glob
    snap = {}
    skip = set(honeytokens() if decoys is None else decoys)
    for pattern in patterns:
        for path in sorted(_glob.glob(pattern)):
            if path in skip:
                continue
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode) or not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
                continue
            flags = file_attributes(path)
            if flags:
                snap["attr:" + path] = {"category": "attr", "sha256": flags, "size": 0, "owner": st.st_uid, "link": "", "flags": flags}
    return snap


def fim_snapshot(targets=FIM_TARGETS, previous=None, attrs=ATTR_TARGETS):
    """{path: {"category", "sha256", "size", "owner", "link", "mtime"}} for every file matching the targets (symlinks by
    target). A file whose size and modification time did not change keeps its previous hash, so a scan stays cheap."""
    import glob as _glob
    previous = previous or {}
    snap = {}
    for category, patterns in targets:
        for pattern in patterns:
            for path in sorted(_glob.glob(pattern)):
                try:
                    st = os.lstat(path)
                    if os.path.islink(path):
                        link = os.readlink(path)
                        snap[path] = {"category": category, "sha256": hashlib.sha256(link.encode()).hexdigest(), "size": 0,
                                      "owner": st.st_uid, "link": link}
                    elif os.path.isfile(path):
                        old = previous.get(path) or {}
                        same = old.get("size") == st.st_size and old.get("mtime") == st.st_mtime_ns and old.get("sha256")
                        if same:
                            digest = old["sha256"]
                        elif category == "downloads" and st.st_size > DOWNLOAD_HASH_MAX:
                            digest = f"large:{st.st_size}:{st.st_mtime_ns}"
                        else:
                            digest = sha256_file(path)
                        snap[path] = {"category": category, "sha256": digest, "size": st.st_size, "owner": st.st_uid,
                                      "link": "", "mtime": st.st_mtime_ns, "mode": stat.S_IMODE(st.st_mode)}
                        if category == "history":
                            snap[path]["lines"] = old["lines"] if same and "lines" in old else history_fingerprint(path)
                except OSError:
                    continue
    if attrs:
        snap.update(attr_snapshot(attrs))
    return snap


HISTORY_MAX = 4 * 2**20       # larger histories are not fingerprinted (every shrink then alerts, as before v4.16.2)


def history_fingerprint(path, max_bytes=HISTORY_MAX):
    """Short hashes of each line of a shell history (never the commands themselves), to tell the shell trimming its
    own history from someone removing lines. None if unreadable or too large."""
    try:
        if os.path.getsize(path) > max_bytes:
            return None
        with open(path, "rb") as f:
            return [hashlib.sha256(l).hexdigest()[:12] for l in f.read().splitlines()]
    except OSError:
        return None


def history_change(old_lines, new_lines):
    """(removed, added, where) between two history fingerprints: how many lines left, how many arrived and where the
    removed ones were (start, middle, end, several places). None when either side was not fingerprinted."""
    if old_lines is None or new_lines is None:
        return None
    import difflib
    sm = difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False)
    removed, added, zones = 0, 0, set()
    n = len(old_lines)
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag in ("delete", "replace"):
            removed += i2 - i1
            zones.add("start" if i1 == 0 else "end" if i2 == n else "middle")
        if tag in ("insert", "replace"):
            added += j2 - j1
    where = "none" if not zones else zones.pop() if len(zones) == 1 else "several places"
    return removed, added, where


def history_trimmed(old_lines, new_lines):
    """True if the new history is the old one with lines removed only from the start (bash/zsh keep the last
    HISTFILESIZE/SAVEHIST lines) and possibly new lines appended at the end. Removing lines from the middle or the end,
    or emptying the file, is not a trim."""
    if not old_lines or not new_lines:
        return False
    first = new_lines[0]
    for k in range(1, len(old_lines)):
        if old_lines[k] == first:
            kept = old_lines[k:]
            if new_lines[:len(kept)] == kept:
                return True
    return False


def ai_indicators(path, max_bytes=AI_SCAN_MAX):
    """(verdict, indicators, executable) for a file: AI API keys and endpoints embedded in it, never the key itself.
    verdict: 'key' (a key is present), 'exec-endpoint' (an executable or script that calls an AI API) or ''."""
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes or st.st_size == 0:
            return "", [], False
        with open(path, "rb") as f:
            data = f.read(max_bytes)
    except OSError:
        return "", [], False
    executable = bool(st.st_mode & 0o111) or data[:4] == b"\x7fELF" or data[:2] == b"#!" or data[:2] == b"MZ" or \
        path.lower().endswith((".sh", ".py", ".js", ".mjs", ".pl", ".rb", ".ps1", ".bat", ".exe", ".appimage", ".desktop"))
    found = []
    for name, rx in AI_KEY_PATTERNS:
        if rx.search(data):
            found.append(f"key:{name}")
    for name, needle in AI_ENDPOINTS:
        if needle in data and f"endpoint:{name}" not in found:
            found.append(f"endpoint:{name}")
    if any(f.startswith("key:") for f in found):
        verdict = "key"
    elif found and executable:
        verdict = "exec-endpoint"
    else:
        verdict = ""
    return verdict, found, executable


def package_manager_active(now=None, logs=PACKAGE_LOGS):
    """True if dpkg/apt wrote their log in the last few minutes: changes then come from a package, not from a person."""
    now = now or time.time()
    for p in logs:
        try:
            st = os.stat(p)
            if st.st_size and now - st.st_mtime <= PACKAGE_WINDOW_SEC:   # empty: just rotated, not package activity
                return True
        except OSError:
            continue
    return False


def package_window_left(now=None, logs=PACKAGE_LOGS):
    """Seconds until the package time window closes (0 if no package or CyberShield install ran recently)."""
    now = now or time.time()
    left = 0
    for p in logs:
        try:
            st = os.stat(p)
            if st.st_size:
                left = max(left, PACKAGE_WINDOW_SEC - (now - st.st_mtime))
        except OSError:
            continue
    return int(left + 1) if left > 0 else 0
