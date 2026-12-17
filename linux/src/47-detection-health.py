

# --------------------------------------------------------------------------- detection health (v5.6.5)
# "What can I see, and what can't I?": each log the rules read, whether it is there and still written, which ATT&CK
# tactics have no rule, and which kinds of evidence (ATT&CK data components) no sensor here collects.
TACTIC_NAMES = {"TA0043": "Reconnaissance", "TA0042": "Resource Development", "TA0001": "Initial Access",
                "TA0002": "Execution", "TA0003": "Persistence", "TA0004": "Privilege Escalation", "TA0005": "Stealth",
                "TA0112": "Defense Impairment", "TA0006": "Credential Access", "TA0007": "Discovery",
                "TA0008": "Lateral Movement", "TA0009": "Collection", "TA0011": "Command and Control",
                "TA0010": "Exfiltration", "TA0040": "Impact"}
OUTSIDE_HOST = {"TA0042": "happens on the attacker's side, before any contact: no host sensor sees it",
                "TA0008": "moving to other machines: one home computer with no other managed machines shows little of it"}
SOURCE_COMPONENTS = {
    "/var/log/auth.log": ("Logon Session Creation", "User Account Authentication", "User Account Modification"),
    "/var/log/audit/audit.log": ("Process Creation", "Command Execution", "File Access", "File Modification",
                                 "User Account Modification"),
    "/var/log/cybershield/fim.log": ("File Modification", "File Creation", "Scheduled Job Creation", "Service Creation"),
    "/var/log/cybershield/behaviour.log": ("Process Creation",),
    "/var/log/suricata/fast.log": ("Network Traffic Content",),
    "/var/log/syslog": ("Network Connection Creation",),
    "/var/log/cybershield/health.log": (),
    "/var/log/cybershield/intel.log": (),             # matches in the logs above: no evidence kind of its own
}
# Kinds of evidence worth having on a home Linux computer, with what would add the ones missing (named, not promised).
WANTED_COMPONENTS = {
    "Process Creation": "auditd (installed with CyberShield)",
    "Command Execution": "auditd",
    "File Modification": "the file integrity monitor",
    "File Creation": "the file integrity monitor",
    "File Access": "auditd watches (decoys, canaries)",
    "Logon Session Creation": "rsyslog's auth.log",
    "User Account Authentication": "rsyslog's auth.log",
    "User Account Modification": "auth.log and auditd",
    "Scheduled Job Creation": "the file integrity monitor (cron)",
    "Service Creation": "the file integrity monitor (systemd units)",
    "Network Traffic Content": "Suricata (sudo apt install suricata)",
    "Network Connection Creation": "OpenSnitch with logging on (sudo cybershield --opensnitch-logging)",
    "Kernel Module Load": "no rule yet: an auditd rule on init_module/finit_module would add it",
    "Drive Creation": "no rule yet: USB devices show only in kern.log (cybershield logs review lists rare lines)",
    "Firewall Rule Modification": "no rule yet: changes to ufw/nftables are not watched",
    "Script Execution": "partly: auditd records the interpreter, not the script's content",
}
SOURCE_QUIET_SEC = 7 * 86400


def detection_health(rules=None, now=None, stat=os.stat):
    """{sources: [...], tactics: {...}, components: {...}}: what the rules can see on this computer now."""
    rules = load_sigma_rules("linux") if rules is None else rules
    now = now or time.time()
    by_src, tactics = {}, {t: [] for t in TACTIC_NAMES}
    for r in rules:
        src = r.get("logsource") or "(any log)"
        by_src.setdefault(src, []).append(r["id"])
        t = str(r.get("tactic") or "").split(" ")[0]
        if t in tactics:
            tactics[t].append(r["id"])
    sources = []
    for src, ids in sorted(by_src.items()):
        if not src.startswith("/"):
            sources.append({"path": src, "rules": ids, "state": "n/a", "detail": "rules that apply to any log"})
            continue
        try:
            age = now - stat(src).st_mtime
            state = "active" if age < 86400 else "quiet" if age < SOURCE_QUIET_SEC else "stale"
            detail = f"last written {_ago(age)}"
        except FileNotFoundError:
            state, detail = "missing", "not on this computer: these rules see nothing"
        except PermissionError:
            state, detail = "unknown", "only root can look: sudo cybershield detection health"
        except OSError as e:
            state, detail = "unknown", str(e)
        sources.append({"path": src, "rules": ids, "state": state, "detail": detail})
    seen = {}
    for s_ in sources:
        for c in SOURCE_COMPONENTS.get(s_["path"], ()):
            if s_["state"] in ("active", "quiet", "stale", "unknown"):
                seen.setdefault(c, []).append(s_["path"])
    components = {c: {"seen": bool(seen.get(c)), "by": seen.get(c, []), "how": how} for c, how in WANTED_COMPONENTS.items()}
    return {"sources": sources, "tactics": tactics, "components": components, "journald": bool(shutil.which("journalctl"))}


def detection_health_text(h):
    mark = {"active": "OK  ", "quiet": "OK  ", "n/a": "    ", "unknown": "?   ", "stale": "WARN", "missing": "GAP "}
    out = ["DETECTION HEALTH — what CyberShield can see on this computer, and what it cannot", "",
           "LOGS THE RULES READ"]
    for s_ in h["sources"]:
        out.append(f"  {mark.get(s_['state'], '    ')} {s_['path']:<38} {len(s_['rules']):>2} rule(s)  {s_['detail']}")
        kind = next((k for k in BLIND_SPOTS if s_["path"].endswith(k)), None)
        if kind and s_["state"] != "missing":
            out.append(f"       blind spot: {BLIND_SPOTS[kind]}")
    out += ["", "ATT&CK TACTICS (Enterprise v20) WITH NO RULE HERE"]
    empty = [t for t, ids in h["tactics"].items() if not ids]
    for t in empty:
        out.append(f"  {t} {TACTIC_NAMES[t]}" + (f": {OUTSIDE_HOST[t]}" if t in OUTSIDE_HOST else ""))
    if not empty:
        out.append("  none")
    covered = sum(1 for ids in h["tactics"].values() if ids)
    out += [f"  ({covered} of {len(TACTIC_NAMES)} tactics have at least one rule; a rule is not proof of detection: "
            "cybershield --prove-it tests them)", "", "KINDS OF EVIDENCE (ATT&CK data components)"]
    for c, v in h["components"].items():
        out.append(f"  {'seen    ' if v['seen'] else 'NOT SEEN'} {c:<28} " + (", ".join(v["by"]) if v["seen"] else v["how"]))
    out += ["", "LOG ORIGIN", "  " + ("journald is checked for who really wrote each line that claims a system program "
                                       "(cs-lin-043); text logs alone cannot tell" if h.get("journald") else
                                       "journalctl not found: a forged line (logger -t sshd …) looks genuine")]
    gaps = sum(1 for v in h["components"].values() if not v["seen"])
    out += ["", f"{gaps} kind(s) of evidence not collected here. Knowing the gaps is the point: an alert's absence means "
                "'not seen', never 'did not happen'.",
            "MITRE ATT&CK(R) names used by reference; see NOTICE. MIT License | no warranty."]
    return "\n".join(out)


def doctor_report(results):
    width = max(len(n) for _, n, _ in results)
    lines = [f"CyberShield DFIR {__version__} — self-check ({iso_utc()})", ""]
    lines += [f"  [{st:<4}] {n:<{width}}  {d}" for st, n, d in results]
    fails = sum(1 for st, _, _ in results if st == "FAIL")
    warns = sum(1 for st, _, _ in results if st == "WARN")
    lines += ["", f"{fails} failure(s), {warns} warning(s)." + ("" if os.geteuid() == 0 else " Run with sudo for the root-only checks.")]
    return "\n".join(lines), (2 if fails else 1 if warns else 0)


AUDIT_LOG = "/var/log/audit/audit.log"
SCAN_MODES = ("quick", "full")
RECENT_FIM_SEC = 300


def recent_fim_lines(path=FIM_LOG, seconds=RECENT_FIM_SEC, now=None):
    """Change lines (not baselines) the FIM log received in the last `seconds`."""
    now = now or time.time()
    out = []
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - 256 * 1024))
            data = f.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return out
    for line in data:
        if "cybershield-fim: " not in line or "cybershield-fim: BASELINE" in line:
            continue
        try:
            ts = datetime.strptime(line[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            continue
        if 0 <= now - ts <= seconds:
            out.append(line)
    return out
