

# --------------------------------------------------------------------------- behaviour detections (v4.27)

BEHAVIOUR_LOG = "/var/log/cybershield/behaviour.log"
SHELLS = {"bash", "sh", "dash", "zsh", "fish", "ksh"}
# Desktop programs that open untrusted content: a shell started by one of them is how a malicious page, document
# or e-mail gets code running (T1203 / T1204). Matched on the parent's program file name.
CONTENT_APPS = {"firefox", "firefox-bin", "firefox-esr", "chrome", "chromium", "chromium-browser", "brave", "opera", "vivaldi-bin",
                "evince", "xreader", "atril", "okular", "soffice.bin", "thunderbird", "thunderbird-bin", "eog", "xviewer"}
BENIGN_APP_SHELL = re.compile(r"/usr/bin/xdg-|/usr/share/|/usr/lib/|/usr/libexec/")
DOWNLOAD_DIRS = re.compile(r"^(/home/[^/]+/Downloads/|/root/Downloads/|/tmp/|/var/tmp/|/dev/shm/)")
RECENT_DOWNLOAD_SEC = 3600
INTERPRETERS = re.compile(r"^(bash|sh|dash|zsh|fish|ksh|python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|node|nodejs|php[0-9.]*|lua[0-9.]*|"
                          r"tclsh[0-9.]*|wish[0-9.]*|pwsh|java)$")


def _parent_info(lineage, ppid, proc="/proc"):
    """(name, exe) of a parent process: from /proc while it runs, else from the audit records."""
    try:
        exe = os.readlink(f"{proc}/{ppid}/exe")
        return os.path.basename(exe.replace(" (deleted)", "")), exe
    except OSError:
        p = lineage.procs.get(ppid) or {}
        return os.path.basename(p.get("exe") or p.get("comm") or ""), p.get("exe", "")


def behaviour_events(lineage, pid, proc="/proc", now=None, host=None):
    """Behaviour lines (for behaviour.log) about a program that has just been started in a login session."""
    p = lineage.procs.get(pid)
    if not p:
        return []
    host = host or sanitize_field(os.uname().nodename, 64)
    stamp = iso_utc()
    out = []
    exe, title = p.get("exe", ""), p.get("title", "")
    pname, pexe = _parent_info(lineage, p.get("ppid"), proc)
    common = f'pid={pid} ppid={p.get("ppid")} parent="{sanitize_field(pexe or pname, 200)}" exe="{sanitize_field(exe, 200)}" ' \
             f'cmd="{sanitize_field(title, 300)}"'
    if os.path.basename(exe) in SHELLS and pname in CONTENT_APPS and not BENIGN_APP_SHELL.search(title):
        out.append(f"{stamp} {host} cybershield-behaviour: SHELL_FROM_CONTENT_APP app={pname} {common}")
    args = title.split()
    target = exe if DOWNLOAD_DIRS.match(exe) else ""
    if not target and INTERPRETERS.match(os.path.basename(exe)):
        # an interpreter running a script from there (bash ~/Downloads/x.sh, python3 /tmp/x.py); a file that is only an
        # argument of another program (rm, sha256sum, mktemp, tar) is not being run
        script = next((a for a in args[1:4] if not a.startswith("-")), "")
        if "-c" not in args[1:3] and DOWNLOAD_DIRS.match(script):
            target = script
    if target:
        try:
            age = int((now or time.time()) - os.stat(target).st_mtime)
        except OSError:
            age = -1
        temporary = not target.startswith(("/home/", "/root/"))
        if temporary or 0 <= age <= RECENT_DOWNLOAD_SEC:
            out.append(f"{stamp} {host} cybershield-behaviour: EXEC_FROM_DOWNLOAD path=\"{sanitize_field(target, 200)}\" "
                       f"where={'temporary' if temporary else 'downloads'} age={age if age >= 0 else '?'}s {common}")
    return out


def write_behaviour(lines, path=BEHAVIOUR_LOG):
    if not lines:
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        for line in lines:
            f.write(line + "\n")
