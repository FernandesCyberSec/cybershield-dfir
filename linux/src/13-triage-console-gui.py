

# --------------------------------------------------------------------------- triage console (GUI)

def inspection_commands(alert_data):
    """Read-only commands to inspect what a FIM or auditd rule saw (v4.11), or None for the other rules."""
    rid = alert_data.get("id", "")
    text = " ".join(str(alert_data.get(k, "")) for k in ("details", "line"))
    m = re.search(r" path=(\S+)", text)
    path = shlex.quote(m.group(1)) if m else None
    shown = (f"sudo ls -la {path}; sudo sha256sum {path}; sudo cat {path}" if path else None)
    table = {
        "cs-lin-013": (shown or "sudo ls -la /root/.ssh /home/*/.ssh") + "\nsudo grep -n '' /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys",
        "cs-lin-014": (shown or "sudo ls -la /etc/cron.d /var/spool/cron/crontabs") + "\nsudo crontab -l; ls -la /etc/cron.d",
        "cs-lin-015": (shown or "ls -la /etc/systemd/system") + "\nsystemctl list-unit-files --state=enabled --no-pager | head -40",
        "cs-lin-016": "sudo cat /etc/ld.so.preload; sudo ls -la /etc/ld.so.preload\nsudo sha256sum $(sudo cat /etc/ld.so.preload)   # libraries it loads into every program",
        "cs-lin-017": "sudo ausearch -k cs_identity -i --start recent | tail -40\nsudo pwck -r; sudo grpck -r",
        "cs-lin-018": "systemctl status rsyslog systemd-journald auditd cybershield-dfir --no-pager | grep -E '●|Active'\nsudo ausearch -m SERVICE_STOP,DAEMON_END -i --start recent | tail -20",
        "cs-lin-019": "sudo ausearch -k cs_logwipe -i --start recent | tail -40\nsudo ls -la --time-style=full-iso /var/log | head -40",
        "cs-lin-020": (shown or "ls -la ~/.bash_history") + "\nsudo ausearch -f .bash_history -i --start today 2>/dev/null | tail -20",
        "cs-lin-021": "sudo auditctl -s; sudo auditctl -l\nsudo ausearch -m CONFIG_CHANGE -i --start recent | tail -20",
    }
    return table.get(rid)


UI = {
    "EN": {
        "title": f"CyberShield DFIR v{__version__} — SOC & Forensics Triage Console",
        "header": "SECURITY OPERATIONS CENTER  |  INCIDENT TRIAGE & DFIR CONSOLE",
        "tabs": ["1. Summary & Containment", "2. Volatile State", "3. Chain of Custody", "4. Learn", "5. Reports", "6. Response",
                 "7. Risk", "8. Assistant"],
        "l_what": "WHAT IT IS", "l_why": "WHY IT MATTERS", "l_attacker": "THE ATTACKER'S SIDE",
        "l_step": "STEP {n} ({title}):", "l_lab": "SAFE LAB EXERCISE (try it in a lab, see the alert, then undo):",
        "l_undo": "UNDO:", "l_expect": "expected alert: {rid}", "l_refs": "TO LEARN MORE", "l_none": "No learning card for this rule yet.",
        "l_note": "Teaching notes: not part of the evidence.",
        "l_provisions": "RELATED PROVISIONS (what this detection supports; not a statement of compliance):",
        "buttons": ["Export Incident Report", "Capture Volatile State & Export", "Seal Evidence & Export"],
        "close": "Exit", "block": "Block {ip} (UFW)", "caution": "Review before running.",
        "s1": "STEP 1 (Who is logged in):", "s2": "STEP 2 (Recent logins):",
        "s3_ip": "STEP 3 (Block the source IP — prepended so it beats existing allow rules):",
        "s3_local": "STEP 3 (If this was not you, change the password and review sudoers):",
        "s3_inspect": "STEP 3 (Inspect the change before removing anything — read-only):",
        "v1": "STEP 1 (Volatile state, most volatile first):",
        "v2": "STEP 2 (Manual — copy a suspicious process binary):",
        "v3": "STEP 3 (Manual — dump one process's memory without stopping it):",
        "v4": "STEP 4 (Verify the working copy, then look for indicators in it):",
        "c1": "STEP 1 (Create the case folders):", "c2": "STEP 2 (Hash the master evidence):",
        "c3": "STEP 3 (Copy to the working folder and verify):", "c4": "STEP 4 (Lock the master evidence; chattr +i needs root):",
        "c5": "STEP 5 (Hash the report, seal it in the vault and verify it before handing it over):",
        "c6": "STEP 6 (Move the evidence only with a record — who, when, from where, to where, why — and check the chain):",
        "vol_obj": "OBJECTIVE: collect the most volatile state first (1 network sessions, 2 ARP and routes, 3 packet capture "
                   "when approved, 4 sessions and processes, 5 logs held in memory, 6 NetFlow from the router, 7 logs on "
                   "disk) before isolating or rebooting. The export button runs the steps a user may run; "
                   "sudo cybershield --volatile DIR runs all of them. Process memory dumps stay manual. "
                   "Hash every file right after acquiring it: memory changes constantly, so a new dump never has the same hash.",
        "cus_obj": "OBJECTIVE: a chain of custody that says, for every exhibit, what it is, from where, when, with which tool, "
                   "by whom, its SHA-256 and where it is kept, and records every later movement with its purpose "
                   "(NIST SP 800-86 3.1.2). Master/working folder split, read-only master, work only on the copy.",
        "confirm": "Add a UFW rule denying all traffic from {ip}?\nYou will be asked for an administrator password.",
        "done": "Saved to:", "edu": "EDUCATIONAL & LAB USE ONLY | MIT LICENSE | AS IS, NO WARRANTY, NO LIABILITY",
        "ack": "Acknowledge", "close_case": "Close case…", "note": "Analyst note (optional):",
        "popup_btn": "Popup: {v}", "popup_off": "off", "popup_title": "Open this console automatically for:",
        "popup_choices": {9.0: "Critical only (score ≥ 9.0)", 7.0: "High and critical (score ≥ 7.0)",
                          4.0: "Medium and above (score ≥ 4.0)", 0.1: "Every alert (score ≥ 0.1)", None: "Never (off)"},
        "popup_custom": "Custom score (0.0 to 10.0):", "popup_from": "{band} band", "popup_apply": "Apply",
        "popup_invalid": "Type a score between 0.0 and 10.0.",
        "popup_note": "Needs the administrator password. Applies within 30 s; desktop notifications are not affected.",
        "verdicts": {"tp": "True positive", "fp": "False positive", "benign": "Benign (authorised activity)"},
    },
}
