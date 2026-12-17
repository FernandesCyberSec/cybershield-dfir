

# --------------------------------------------------------------------------- honeytokens and canary documents

HONEYTOKEN_LIST = "/etc/cybershield/honeytokens.list"
CANARY_LIST = "/etc/cybershield/canaries.list"       # ransomware canary documents (cs-lin-042), same format


def canaries(path=None):
    """Canary documents the installer planted (root-only list): any write, rename, deletion or attribute change in
    their folders raises cs-lin-042."""
    return honeytokens(path or CANARY_LIST)


def canary_dirs(path=None):
    return sorted({os.path.dirname(p) for p in canaries(path)})


def honeytokens(path=None):
    """Paths of the decoy credential files the installer planted (root-only list)."""
    try:
        with open(path or HONEYTOKEN_LIST, "r", encoding="utf-8") as f:
            return [line.split("  ", 1)[1].strip() for line in f if "  " in line]
    except OSError:
        return []


def honeytoken_entries(path=None):
    """[(sha256 at planting, path)] from the root-only list the installer keeps."""
    try:
        with open(path or HONEYTOKEN_LIST, "r", encoding="utf-8") as f:
            return [tuple(line.rstrip("\n").split("  ", 1)) for line in f if "  " in line]
    except OSError:
        return []


def decoys_status(cfg, list_path=None, runner=None, deep=False, selfcheck_path=None, canary_path=None):
    """[{path, kind, state, watched, reads, last}] for every decoy: is it still the file we planted, is auditd
    watching it, and how many alerts name it. Without deep, nothing is opened (opening a decoy is what raises the
    alert): unchanged = same size and not modified since it was planted. With deep, the content is hashed, inside a
    short self-check window so those reads are recorded as explained (EXP-DECOY-SELF), not queued."""
    list_path = list_path or HONEYTOKEN_LIST
    rules = (runner or command_output)(["auditctl", "-l"])
    alerts = [a for a in all_alerts(cfg) if a.get("id") == "cs-lin-024"]
    try:
        planted = os.stat(list_path).st_mtime
    except OSError:
        planted = time.time()
    chk = selfcheck_path or SELFCHECK_FILE
    if deep:
        try:
            os.makedirs(os.path.dirname(chk), exist_ok=True)
            _write_private(chk, json.dumps({"pid": os.getpid(), "until": time.time() + 120, "by": _acting_user()}))
        except OSError:
            pass
    out = []
    try:
        for digest, path in honeytoken_entries(list_path):
            try:
                st = os.stat(path)
                if deep:
                    state = "intact" if sha256_file(path) == digest else "changed"
                else:
                    state = "unchanged since planted (not opened)" if st.st_size > 0 and st.st_mtime <= planted + 60 else "changed"
            except FileNotFoundError:
                state = "missing"
            except OSError:
                state = "unreadable"
            hits = [a for a in alerts if path in json.dumps(a)]
            out.append({"path": path, "kind": "SSH private key" if "/.ssh/" in path else "cloud credentials",
                        "state": state, "watched": f"-w {path} " in rules or f"path={path} " in rules,
                        "reads": len(hits), "last": hits[-1].get("timestamp") if hits else None})
    finally:
        if deep:
            try:
                os.remove(chk)
            except OSError:
                pass
    # Canaries are watched for writes, not reads: hashing them is safe and raises nothing.
    calerts = [a for a in all_alerts(cfg) if a.get("id") == "cs-lin-042"]
    for digest, path in honeytoken_entries(canary_path or CANARY_LIST):
        try:
            state = "intact" if sha256_file(path) == digest else "changed"
        except FileNotFoundError:
            state = "missing"
        except OSError:
            state = "unreadable"
        d = os.path.dirname(path)
        hits = [a for a in calerts if d in json.dumps(a)]
        out.append({"path": path, "kind": "ransomware canary", "state": state,
                    "watched": f"-w {d} " in rules or f"dir={d} " in rules, "reads": len(hits),
                    "last": hits[-1].get("timestamp") if hits else None})
    return out


def decoy_scanner_config(paths):
    """Lines that keep AIDE and the Wazuh agent from reading the decoys (their reads are explained, but a scanner has no
    reason to open a decoy at all)."""
    aide = "\n".join("!" + re.escape(p) + "$" for p in paths)
    wazuh = "\n".join(f"  <ignore>{p}</ignore>" for p in paths)
    return aide, wazuh


def decoys_text(rows):
    out = ["DECOYS (deception) — files no legitimate program needs, watched by auditd: reading a credential decoy raises "
           "cs-lin-024; changing, renaming or deleting a ransomware canary raises cs-lin-042", ""]
    if not rows:
        out += ["No decoys planted. Reinstall without --no-honeytokens to plant them (a fake cloud credentials file and",
                "an unused SSH key in your home folder and in root's)."]
    for r in rows:
        flags = [r["state"], "watched" if r["watched"] else "NOT WATCHED (sudo augenrules --load)"]
        out.append(f"  {r['path']:<45} {r['kind']:<18} {', '.join(flags)}")
        canary = r["kind"] == "ransomware canary"
        rid, verb = ("cs-lin-042", "changed") if canary else ("cs-lin-024", "read")
        out.append("    " + (f"{verb} {r['reads']} time(s), last {r['last']}: cybershield --list 50 | grep {rid}"
                             if r["reads"] else f"never {verb} since it was planted"))
    out += ["", "Why it works: a decoy has no legitimate user, so a read is almost never a false positive. That turns the",
            "hardest problem of a SOC (noise) around: one decoy alert is worth more than a hundred ordinary ones. Infostealers",
            "and intruders look for exactly these files (ATT&CK T1552.001 credentials in files, T1552.004 private keys).",
            "Professional deception (honeytokens, canary files, fake accounts) works the same way at company scale.",
            "Keep them believable: do not open them yourself.",
            "Reads by AIDE, the Wazuh agent, backup tools (EXP-DECOY-SCANNER) and CyberShield's own --deep check (EXP-DECOY-SELF)",
            "are still recorded and sealed, but marked as explained and kept out of the queue: cybershield --explained shows them.",
            "A changed decoy is no longer treated as one: the installer leaves it alone and stops watching it.",
            "Ransomware canaries (folders 00-Archive in your home and in Documents) sort first, so ransomware walking your",
            "files in order usually changes them before your real documents (ATT&CK T1486): cs-lin-042 is the earliest",
            "warning. Reading them is harmless; do not edit, move or delete them."]
    paths = [r["path"] for r in rows if r["kind"] != "ransomware canary"]
    if paths:
        aide, wazuh = decoy_scanner_config(paths)
        out += ["", "Better still, keep scanners away from the decoys (they have no reason to open them):",
                "  AIDE:  sudo tee /etc/aide/aide.conf.d/99_cybershield_decoys <<'EOF'", *[f"  {l}" for l in aide.splitlines()], "  EOF",
                "  Wazuh agent: inside <syscheck> in /var/ossec/etc/ossec.conf, then sudo systemctl restart wazuh-agent:",
                *[f"  {l}" for l in wazuh.splitlines()]]
    return "\n".join(out)


def shutil_which(name):
    import shutil
    return shutil.which(name)
