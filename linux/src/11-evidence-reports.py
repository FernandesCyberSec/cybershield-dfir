

# --------------------------------------------------------------------------- evidence & reports

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def evidence_base(cfg=None):
    cfg = cfg or {}
    base = os.environ.get("CYBERSHIELD_EVIDENCE_DIR") or cfg.get("evidence_dir")
    if base:
        return os.path.expanduser(base)
    desktop = os.path.expanduser("~/Desktop")
    return os.path.join(desktop if os.path.isdir(desktop) else os.path.expanduser("~"), "evidence")


def vault_status_text(cfg):
    code, msg = check_vault(cfg)
    return {0: "Verified at export time", 2: "TAMPERING DETECTED", 3: "Not verified (requires root)"}.get(code, "Unknown") + f" — {msg}"


def iso_utc(dt=None):
    """ISO 8601 UTC with milliseconds, the one time format used in evidence and reports: 2026-12-07T21:41:04.123Z."""
    dt = dt or datetime.now(timezone.utc)
    return f"{dt:%Y-%m-%dT%H:%M:%S}.{dt.microsecond // 1000:03d}Z"


def _read_first_line(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.readline().strip()
    except OSError:
        return ""


def report_lang(cfg):
    """Reports are written in international English only (v4.17); a 'lang' key in old configurations is ignored."""
    return "EN"


# Every visible string of the forensic reports (international English).
METHOD_REFS = (  # step of the method -> reference ids (rules/references.json)
    ("Order of collection: most volatile first", ("ISO27037-6.8", "RFC3227-2.1", "SP80086-5.2.1")),
    ("Programs checked before use; collection kept off the examined disk", ("RFC3227-2.2", "RFC3227-5")),
    ("Network traffic: recorded only when approved, headers only", ("SP80086-6.3.1", "GDPR-5-1-c")),
    ("Flow records kept by network devices (NetFlow), outside the host", ("SP80086-6.2",)),
    ("Collection and acquisition: each file hashed when taken", ("ISO27037-5.4.3", "ISO27037-5.4.4", "RFC3227-3.2")),
    ("Live analysis on the running system", ("ISO27042-7.2",)),
    ("Preservation: originals locked, working copies re-hashed", ("ISO27037-5.4.5", "ISO27037-6.9")),
    ("Chain of custody: what, from where, when, which tool, by whom, SHA-256, where kept; every movement after",
     ("ISO27037-6.1", "SP80086-3.1.2", "RFC3227-4.1")),
    ("Documentation and audit trail: ACQUISITION.log, audit vault", ("ISO27037-6.6", "ACPO-P3", "CSF-RS.AN-06")),
    ("Integrity and provenance: SHA-256, HMAC-chained vault", ("CSF-RS.AN-07", "ISO27001-A.5.28")),
    ("Repeatability, reproducibility and continuity", ("ISO27037-5.3.3", "ISO27037-5.3.4", "ISO27042-5.2", "ISO27042-5.3")),
    ("Interpretation: facts kept apart from assessment, alternatives listed", ("ISO27042-8.3", "CSF-RS.AN-03")),
    ("Report content", ("SWGDE-18-Q-002", "ISO27042-9.2")),
    ("Tool validation status", ("ISO27041", "SWGDE-18-Q-001")),
    ("Incident response framework", ("SP80061",)),
)
PRIVACY_REFS = ("GDPR-5-1-f", "GDPR-32-1-b", "RFC3227-2.3")

REPORT_TEXT = {
    "EN": {
        "title_incident": "SECURITY INCIDENT REPORT", "title_volatile": "VOLATILE STATE ACQUISITION REPORT",
        "title_custody": "DIGITAL EVIDENCE & CHAIN OF CUSTODY RECORD",
        "standards": "ISO/IEC 27037:2012 | ISO/IEC 27042:2015 | RFC 3227 | NIST SP 800-86 | NIST SP 800-61r3 | SWGDE 18-Q-002-1.0",
        "generated": "GENERATED (UTC)", "page": "Page {p} of {n}",
        "s_summary": "Executive summary", "s_request": "A. Request, scope and legal basis", "s_system": "B. System examined",
        "s_tool": "C. Tool and method", "s_acq": "D. Exhibits and acquisition log", "s_facts": "E. Observed facts",
        "s_interp": "F. Interpretation, alternatives and limitations", "s_timeline": "G. Timeline (UTC)",
        "s_custody": "H. Chain of custody and disposition of evidence", "s_integrity": "I. Report integrity",
        "s_gloss": "J. Glossary and data protection", "s_sign": "K. Declaration and signatures",
        "k_case": "Case ID", "k_report": "Report ID / version", "k_org": "Examining organisation", "k_requester": "Requested by",
        "k_request_date": "Request date (UTC)", "k_purpose": "Purpose", "k_scope": "Scope", "k_legal": "Legal basis / authority",
        "k_examiner": "Examiner", "k_role": "Examiner role / competence", "k_system": "System", "k_rule": "Detection rule",
        "k_score": "Score and band", "k_mitre": "MITRE ATT&CK®", "k_cwe": "Weakness (CWE)", "k_window": "Collection window (UTC)",
        "no_technique": "No ATT&CK technique (context rule)",
        "sys_clock_events": "Clock events (last 24 h)", "clock_events_none": "None recorded by the health monitor",
        "k_clock": "Clock", "k_vault": "Audit vault at export", "k_detected": "Alert time (as logged)",
        "k_logsource": "Log source", "k_lineage": "Process tree (parent > child)", "k_origin": "Origin of the log line (journald)", "k_sla": "Response SLA (rule)", "k_finding": "Key fact", "k_conclusion": "Conclusion",
        "score_note": "{score}/10, {band} (CVSS v3.1 band; risk score assigned by the rule, not a CVSS assessment)",
        "sys_hostname": "Host name", "sys_fqdn": "Fully qualified name", "sys_os": "Operating system", "sys_kernel": "Kernel",
        "sys_arch": "Architecture", "sys_machine_id": "Machine ID (/etc/machine-id)", "sys_hw": "Hardware (vendor / model)",
        "sys_serial": "Serial number", "sys_ip": "IP addresses", "sys_mac": "MAC addresses", "sys_tz": "Time zone",
        "sys_ntp": "Clock synchronised (NTP)", "sys_boot": "Last boot (UTC)", "sys_now": "Local time at acquisition",
        "serial_root": "not readable without root", "unknown": "unknown", "yes": "yes", "no": "NO: times may be inaccurate",
        "tool_name": "Tool", "tool_engine": "Engine file and SHA-256", "tool_rules": "Rules file and SHA-256",
        "tool_python": "Python / ReportLab", "tool_validated": "Validation status",
        "tool_validated_text": "Educational tool with automated tests and published detection corpus; not independently "
                               "validated (ISO/IEC 27041:2015; SWGDE 18-Q-001-2.1). Results must be confirmed by a validated method before use in proceedings.",
        "m_commands": "Commands executed on the live system, most volatile first (ISO/IEC 27037:2012 6.8; RFC 3227 "
                      "Section 2.1 applied to the network; NIST SP 800-86 5.2.1)",
        "f_order": "Order of collection: most volatile first",
        "f_order_none": "nothing collected in this step (see Deviations from procedure)",
        "f_netflow": "NetFlow and session metadata (step 6)",
        "f_pcap_approval": "Approval to record traffic (NIST SP 800-86 6.3.1)",
        "f_pcap_approval_text": "Approved by {by}; reference: {ref}. Stated by the operator at collection time, written and "
                                "hashed as an exhibit before the capture started, and sealed in the vault. CyberShield "
                                "records the approval; it does not verify it.",
        "m_method": "Method and the provisions it follows",
        "m_method_cols": ["Step", "Provisions (see section L)"],
        "i_provisions": "Legal, control and framework provisions related to this detection",
        "i_provisions_note": "These provisions describe what the detection supports. Whether a notification duty applies depends on "
                             "an assessment this report does not make: a significant incident ({sig}) and, for personal data, "
                             "a risk to the people concerned ({gdpr}). Each deadline runs from the moment its provision states.",
        "i_provisions_gdpr_doc": "When personal data are involved, this report can support the breach record required by {ref}.",
        "privacy_refs": "Provisions: {refs}.",
        "s_refs": "L. References",
        "refs_cols": ["Provision", "Document, edition and source"],
        "refs_note": "Each provision was checked against the official text or the standard's published table of contents on {date}. "
                     "Standards are cited by clause; their text is not reproduced.",
        "m_impact": "Impact of live acquisition",
        "m_impact_text": "The commands above ran on the running system: they briefly appear in its process list and may leave "
                         "entries in its logs. Nothing was written outside the case folder. Live state changes constantly, so "
                         "it cannot be acquired again identically; integrity from the moment of acquisition is proven by the "
                         "SHA-256 recorded for each file (section D). No disk image or full memory image was taken.",
        "m_deviations": "Deviations from procedure", "m_deviations_none": "None recorded.",
        "acq_cols": ["Exhibit", "Collected (UTC)", "File and description", "Bytes", "Digest", "Command"],
        "acq_hash_note": "SHA-256 is the reference digest. {extra} listed only to compare with tools that still use "
                         "{them}; {they} broken for collision resistance and must not be relied on alone.",
        "acq_note": "Recorded in ACQUISITION.log and ACQUISITION.sha256 (sha256sum -c) in: {master}. Kept on: {stored}. "
                    "Each exhibit was made read-only the moment its digest was taken (and immutable, chattr +i, as root).",
        "f_logline": "Log line that raised the alert (verbatim)", "f_iocs": "Indicators extracted from the log line",
        "ioc_cols": ["Type", "Observable", "Note"], "ioc_ip": "IP address", "ioc_actor": "Acting user (origin)",
        "ioc_target": "Target account", "ioc_cmd": "Command / vector", "ioc_none": "Not present in the log line",
        "ioc_public": "Public address", "ioc_internal": "Internal or none",
        "f_excerpt": "{file}, first {n} of {total} lines (full file in the evidence folder)",
        "f_manifest": "Custody manifest (CHAIN-OF-CUSTODY.sha256)", "f_working": "Working-copy verification",
        "f_lock": "Protection of the originals",
        "i_consistent": "The observed facts are consistent with \"{title}\" ({mitre}). This is an assessment by a detection rule, "
                        "not proof of intent or of who acted: confirm with other sources before attributing the activity.",
        "i_alternatives": "Alternative explanations to rule out (known false positives of the rule)",
        "i_alternatives_none": "None listed by the rule; consider administrative or automated activity.",
        "i_note": "Analyst note from the rule", "i_recommended": "Recommended actions (NOT performed by this tool)",
        "i_limits": "Limitations",
        "limits": ["Detection is rule-based: activity that matches no rule is not reported.",
                   "Logs may already have been incomplete or altered before collection; the tool cannot detect that.",
                   "Times depend on the system clock; see the NTP status in section B.",
                   "Live acquisition only; no disk or memory image (see section C)."],
        "rec_block": "Contain the source address: sudo cybershield --block {ip}",
        "rec_account": "Review the account; if the activity was not authorised, change the password (passwd) and review sudoers.",
        "t_alert": "Alert raised by {rule} (time as written in the log)", "t_start": "Acquisition started",
        "t_file": "Acquired {exhibit} {file}", "t_end": "Acquisition finished", "t_seal": "Originals locked; custody manifest written",
        "t_report": "Report generated", "t_vault": "Report SHA-256 sealed in the audit vault after export (see section I)",
        "c_cols": ["Date / time (UTC)", "Action", "From", "To", "Purpose", "Integrity check"],
        "c_collect": "Collected and hashed ({exhibits})", "c_seal": "Locked, copied, re-hashed", "c_live": "Live acquisition",
        "c_preserve": "Preservation", "c_hash_ok": "SHA-256 recorded", "c_copies": "{ok}/{n} copies match",
        "c_disposition": "Disposition of evidence",
        "c_disposition_text": "Originals: {master}\nWorking copies: {working}\nReport: {report}\nRetention: {retention}\n"
                              "Final disposition (retained / returned / destroyed), date and by whom: ______________________________",
        "integrity_text": "This report's SHA-256 is in the .sha256 file next to it and sealed in the audit vault "
                          "(a report cannot hold its own hash). Next to it may also be: .tsr, an RFC 3161 timestamp from an "
                          "independent authority; .p7s, the examiner's digital signature; .json and .case.jsonld, the same "
                          "data for tools (CASE/UCO). In the report's folder:",
        "integrity_mismatch": "Any MISMATCH: the report changed after export; rely on the sealed original.",
        "gloss": [("Exhibit", "An item of evidence with its own identifier (EX-01, EX-02...), used in every section."),
                  ("RFC 3161 timestamp", "A token signed by an independent time-stamping authority proving that a file with "
                   "this SHA-256 existed at that time; only the digest is sent to the authority."),
                  ("CMS signature (.p7s)", "Detached digital signature (RFC 5652) binding the report's exact bytes to the "
                   "examiner's certificate."),
                  ("Peer review", "A second examiner checks the report; the review is recorded in the vault, and any "
                   "change is issued as a supplementary report, never by editing the original."),
                  ("CASE/UCO", "Open JSON-LD format to exchange digital-forensic data between tools (.case.jsonld)."),
                  ("CVSS", "Common Vulnerability Scoring System; v3.1 bands: Low 0.1-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-10."),
                  ("HMAC-SHA256", "Keyed hash that chains the audit vault entries; changing or deleting one breaks the chain."),
                  ("IoC", "Indicator of compromise: an observable such as an IP address or account name."),
                  ("MITRE ATT&CK®", "Public knowledge base of adversary tactics and techniques (version 20); registered trademark of The MITRE Corporation."),
                  ("NTP", "Network Time Protocol: keeps the system clock accurate."),
                  ("NIST SP 800-86", "Guide to integrating forensic techniques into incident response: network connections and sessions before memory and processes."),
                  ("RFC 3227", "Guidelines for evidence collection: most volatile data first."),
                  ("SHA-256", "Cryptographic hash; any change to a file changes it."),
                  ("TLP", "Traffic Light Protocol: who may receive this document (AMBER: need-to-know within the organisation)."),
                  ("UTC", "Coordinated Universal Time: all times in this report.")],
        "privacy": "Data protection: this report and its evidence contain personal data (account names, IP addresses, process "
                   "and session lists). Process them only for incident response, share them only with people who need them, "
                   "and keep them no longer than the retention stated in section H. The lawful basis must be confirmed by the "
                   "data controller.",
        "declaration": "I declare that the actions described in this report were carried out by me, or under my supervision, at the "
                       "times stated; that the SHA-256 values were computed at acquisition; and that this report is complete and "
                       "accurate to the best of my knowledge.",
        "sig_examiner": "Examiner", "sig_reviewer": "Peer reviewer", "sig_authoriser": "Authorised by",
        "sig_name": "Name", "sig_role": "Role", "sig_signature": "Signature", "sig_date": "Date (UTC)",
        "version_original": "1 (original)",
        "version_supplement": "{n} (supplementary to {original})",
        "s_supplement": "Supplementary report",
        "k_supplements": "Supplements", "k_reason": "Reason", "k_reviews": "Peer reviews recorded in the vault",
        "reviews_none": "None recorded.", "k_original_status": "Original report",
        "original_unchanged": "Unchanged: its file, digest, seal and timestamp remain valid. Read both together.",
        "t_supplement": "Supplementary report issued (adds to {original})",
        "disclaimer_short": "Educational tool · MIT License · provided as is, without warranty · the author accepts no liability",
        "k_nature": "Nature of the tool",
        "disclaimer": "Produced by CyberShield DFIR, free and open-source software for educational and lab use, released under "
                      "the MIT License and provided \"as is\", without warranty of any kind. The author accepts no responsibility "
                      "or liability for any use or misuse of this tool, of this report or of the evidence it describes, for any "
                      "failure or missed detection, or for any damage, data loss or decision based on them. This report documents "
                      "a process; it is not certified legal evidence on its own, and its legal references are not legal advice. Use "
                      "in real proceedings requires a validated method, a qualified examiner and confirmation of the legal basis by "
                      "a lawyer.",
        "s_disclaimer": "Legal notice",
        "mitre_notice": ATTACK_DESIGNATION + " MITRE ATT&CK® and ATT&CK® are registered trademarks of The MITRE Corporation; ATT&CK content is used under "
                        "the ATT&CK Terms of Use. This tool is not affiliated with or endorsed by MITRE.",
        "s_integrity_short": "Report integrity", "s_doc": "Document control", "k_version": "Version", "k_status": "Status",
        "k_date": "Date (UTC)", "k_class": "Classification", "k_dist": "Distribution", "status_final": "Final",
        "class_text": "{tlp}: limited disclosure, need-to-know within the organisation",
        "dist_text": "Requester and persons authorised in section A; copies are numbered by the requester.",
        "empty": "(empty)", "evt": "Event", "public_suffix": " (public address)",
        "c_final": "Final disposition (retained / returned / destroyed), date and by whom",
        "c_originals": "Originals", "c_working": "Working copies", "c_report": "Report", "c_retention": "Retention",
        "sig_rows": ["Name", "Role", "Signature", "Date (UTC)"],
        "vault_codes": {0: "Verified at export", 2: "TAMPERING DETECTED", 3: "Not verified (requires root)"},
        "def_org": "CyberShield DFIR lab (personal)", "def_legal": "Owner's consent: examination of the examiner's own system",
        "def_role": "Incident responder / DFIR lab (training)",
        "def_retention": "as defined by the organisation's retention policy",
        "purpose_incident": "Triage of the alert \"{title}\" and recommendation of containment.",
        "purpose_volatile": "Preservation of the volatile state of the system related to the alert \"{title}\".",
        "purpose_custody": "Preservation, sealing and custody of the evidence related to the alert \"{title}\".",
        "scope": "Host {host}: the alert's log line and the live state listed in section D, at the time of acquisition. "
                 "No disk image, no memory image, no other systems.",
        "sum_incident": "On {host}, the rule {rule} raised the alert \"{title}\" ({band}, score {score}). The log line, active sessions "
                        "and recent logins were collected and hashed at {start}. Containment options are listed as recommendations; "
                        "none was executed by this report.",
        "sum_volatile": "On {host}, the volatile state was collected most volatile first (network sessions, ARP and routes, "
                        "processes and sessions, logs held in memory, then the digests of the logs on disk) between {start} "
                        "and {end}, and each file was hashed at acquisition. Process memory was not dumped.",
        "sum_custody": "On {host}, the volatile state was collected between {start} and {end}, hashed, copied to a separate working "
                       "folder whose copies were re-hashed ({ok}/{n} match), and the originals were locked ({lock}).",
        "lock_ro": "read-only, chmod 0444: the owner can revert it", "lock_immutable": "immutable, chattr +i: only root can revert it",
        "conclusion_incident": "The facts in section E are consistent with the alert. See section F for alternative explanations and limits.",
        "conclusion_volatile": "Volatile state preserved with integrity from acquisition; no analysis of its content is made in this report.",
        "conclusion_custody": "Evidence preserved and sealed; working copies verified against the originals.",
    },
}
def report_vault_status(cfg, lang="EN"):
    code, msg = check_vault(cfg)
    return f"{REPORT_TEXT['EN']['vault_codes'].get(code, '?')} — {msg}"


def fmt_score(value, lang="EN"):
    try:
        return f"{float(value):.1f}"
    except (TypeError, ValueError):
        return str(value)


def report_integrity_steps(report_path, lang="EN"):
    """How to check a report. Its own SHA-256 cannot be printed inside it (that would change the file)."""
    t = REPORT_TEXT["EN"]
    name = os.path.basename(report_path)
    return (f"{t['integrity_text']}\n"
            f"R='{name}'\n"
            'sha256sum -c "$R.sha256" && sudo cybershield --verify-report "$R" && sudo cybershield --verify\n'
            '# if "$R.tsr" exists (TSA CA certificate from the authority, e.g. freetsa.org/files/cacert.pem):\n'
            'openssl ts -verify -data "$R" -in "$R.tsr" -CAfile <TSA-CA-certificate>\n'
            '# if "$R.p7s" exists:\n'
            'openssl cms -verify -binary -inform DER -in "$R.p7s" -content "$R" -CAfile <signer-CA-certificate> -out /dev/null\n'
            f"{t['integrity_mismatch']}")


def clock_profile():
    """Time zone, NTP synchronisation and boot time: an evidence time is only as good as the clock that wrote it."""
    tz = run_safe(["timedatectl", "show", "-p", "Timezone", "--value"]).strip()
    if not tz or tz.startswith("[Unavailable"):
        tz = _read_first_line("/etc/timezone") or (time.tzname[0] if time.tzname else "")
    ntp = run_safe(["timedatectl", "show", "-p", "NTPSynchronized", "--value"]).strip().lower()
    ntp = ntp if ntp in ("yes", "no") else "unknown"
    boot = ""
    try:
        with open("/proc/stat", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("btime "):
                    boot = iso_utc(datetime.fromtimestamp(int(line.split()[1]), timezone.utc))
                    break
    except (OSError, ValueError):
        pass
    now = datetime.now().astimezone()
    return {"timezone": tz or "unknown", "ntp": ntp, "boot": boot or "unknown",
            "local_now": f"{now:%Y-%m-%d %H:%M:%S} UTC{now:%z}"}


def clock_events(path=None, now=None, hours=24):
    """CLOCK_* lines of the health log in the last `hours` (newest last): a report must say if its clock moved."""
    now = now or time.time()
    out = []
    try:
        with open(path or HEALTH_LOG, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?Z \S+ cybershield-health: (CLOCK_\w+.*)", line.strip())
                if not m:
                    continue
                ts = datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
                if -300 <= now - ts <= hours * 3600:          # a few minutes of clock skew tolerated
                    out.append(f"{m.group(1)}Z {m.group(2)}")
    except OSError:
        pass
    return out[-5:]


def system_profile():
    """Identification of the examined system (SWGDE: unique identifiers of each item)."""
    u = os.uname()
    osr = {}
    try:
        with open("/etc/os-release", "r", encoding="utf-8") as f:
            for line in f:
                if "=" in line:
                    k, v = line.rstrip("\n").split("=", 1)
                    osr[k] = v.strip('"')
    except OSError:
        pass
    ips = []
    for line in run_safe(["ip", "-o", "addr", "show"]).splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[2] in ("inet", "inet6") and parts[1] != "lo":
            ips.append(f"{parts[1]} {parts[3]}")
    macs = []
    try:
        for iface in sorted(os.listdir("/sys/class/net")):
            mac = _read_first_line(f"/sys/class/net/{iface}/address")
            if iface != "lo" and mac and mac != "00:00:00:00:00:00":
                macs.append(f"{iface} {mac}")
    except OSError:
        pass
    serial = _read_first_line("/sys/class/dmi/id/product_serial")
    hw = " / ".join(x for x in (_read_first_line("/sys/class/dmi/id/sys_vendor"), _read_first_line("/sys/class/dmi/id/product_name")) if x)
    return {"hostname": u.nodename, "fqdn": socket.getfqdn(), "os": osr.get("PRETTY_NAME", u.sysname),
            "kernel": f"{u.release} {u.version}", "arch": u.machine, "machine_id": _read_first_line("/etc/machine-id"),
            "hw": hw, "serial": serial, "ips": ips, "macs": macs, **clock_profile()}


def tool_profile():
    """What produced the evidence, so a third party can repeat it with the same tool (ACPO principle 3)."""
    engine = os.path.realpath(__file__)
    rules = next((p for p in RULE_PATHS if os.path.isfile(p)), "")
    try:
        import reportlab
        rl = reportlab.Version
    except ImportError:
        rl = "not installed (text report)"
    return {"name": f"CyberShield DFIR {__version__}", "engine": engine, "engine_sha256": sha256_file(engine),
            "rules": rules, "rules_sha256": sha256_file(rules) if rules else "",
            "python": f"Python {sys.version.split()[0]} / ReportLab {rl}"}


EXTRA_HASHES = ("md5", "sha1")      # optional, only to compare with other tools; SHA-256 is the reference digest
EXHIBIT_DESCRIPTIONS = {
    "incident_sessions_who.txt": "Users logged in at acquisition time (who)",
    "incident_recent_logins_last.txt": "Last five logins from wtmp (last -n 5)",
    "volatile_network_sockets.txt": "Network sockets with owning processes (ss -tunap)",
    "volatile_processes.txt": "Running processes with full command lines (ps auxww)",
    "volatile_sessions.txt": "Login sessions, boot time and run level (who -a)",
    "volatile_conntrack.txt": "Connections tracked by the kernel firewall, including NAT and recently closed ones (conntrack -L)",
    "volatile_arp_cache.txt": "ARP and IPv6 neighbour cache: which IP was at which MAC address (ip -s neigh)",
    "volatile_routes_ipv4.txt": "IPv4 routing tables, all tables (ip -4 route show table all)",
    "volatile_routes_ipv6.txt": "IPv6 routing tables, all tables (ip -6 route show table all)",
    "volatile_interfaces.txt": "Network interfaces, addresses, counters and flags such as PROMISC (ip -s address)",
    "volatile_open_files.txt": "Open files and sockets of every process (lsof -nP)",
    "volatile_kernel_modules.txt": "Loaded kernel modules, read directly from /proc/modules",
    "volatile_kernel_ring.txt": "Kernel ring buffer, including firewall log lines, before it is overwritten (dmesg)",
    "volatile_firewall_ruleset.txt": "Firewall rules with their packet counters, as held in memory (nft list ruleset)",
    "volatile_network_counters.txt": "Kernel network statistics, read directly from /proc/net/snmp and /proc/net/netstat",
    "volatile_ids_counters.txt": "Suricata counters held in memory, including dropped packets (suricatasc dump-counters)",
    "volatile_capture.pcap": "Live packet capture on every interface, headers only (96 bytes per packet)",
    "volatile_disk_logs.sha256": "SHA-256, size and last change of the logs on disk at collection time",
    "volatile_capture_approval.txt": "Who approved recording the traffic, the reference and the scope, before it started",
    "volatile_tool_check.txt": "Programs used by the collection, checked against their Debian package; preload check",
    "memory.lime.compressed": "Physical memory (RAM) image, AVML compressed LiME format (avml acquire --compress)",
    "memory_kernel.txt": "Running kernel: version and build (uname -a); memory analysis needs symbols for this exact kernel",
    "memory_cmdline.txt": "Kernel boot parameters (/proc/cmdline)",
    "memory_lockdown.txt": "Kernel lockdown state at acquisition (/sys/kernel/security/lockdown)",
}

# Memory acquisition (v6.0) with AVML, Microsoft's portable acquisition tool (MIT licence): a static binary that reads
# /proc/kcore, /dev/crash or /dev/mem with no kernel module, so nothing is loaded into the kernel being examined.
# Microsoft publishes no checksums or signatures for the binaries, so the SHA-256 measured from the release is pinned
# here and checked before every download and every run.
AVML_VERSION = "0.21.0"
AVML_URL = f"https://github.com/microsoft/avml/releases/download/v{AVML_VERSION}/avml"
AVML_SHA256 = "e75597dcdcaaa8475fdc61643effb050f72aaa9cff677c7271386a9781bf4460"
AVML_PATH = "/usr/local/lib/cybershield/avml"
LOCKDOWN_FILE = "/sys/kernel/security/lockdown"


def file_digest(path, algo):
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def digests_with_progress(path, algos=("sha256",), show=None, interval=5.0):
    """{algo: hex} for every algorithm in one read of the file, showing progress every few seconds (a memory image of
    tens of GiB on a USB disk takes minutes to hash)."""
    hs = {a: hashlib.new(a) for a in algos}
    total, done, last = os.path.getsize(path), 0, time.monotonic()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8 << 20), b""):
            for h in hs.values():
                h.update(chunk)
            done += len(chunk)
            if show and time.monotonic() - last >= interval:
                last = time.monotonic()
                show(f"\r  hashing: {done / 2**30:5.1f} of {total / 2**30:.1f} GiB   ")
    if show and total >= 1 << 30:
        show("\n")
    return {a: h.hexdigest() for a, h in hs.items()}


def extra_hashes(cfg):
    """MD5/SHA-1 asked in the configuration ('extra_hashes'), in a fixed order; unknown names are ignored."""
    want = {str(x).lower().replace("-", "") for x in (cfg or {}).get("extra_hashes") or []}
    return tuple(a for a in EXTRA_HASHES if a in want)


# Where each kind of exhibit is read from ("from where" in the chain of custody; NIST SP 800-86 §3.1.2).
EXHIBIT_SOURCES = {
    "incident_sessions_who.txt": "login records in /var/run/utmp", "incident_recent_logins_last.txt": "/var/log/wtmp",
    "volatile_network_sockets.txt": "kernel socket tables (netlink)", "volatile_conntrack.txt": "kernel connection tracking table",
    "volatile_arp_cache.txt": "kernel neighbour (ARP/NDP) table", "volatile_routes_ipv4.txt": "kernel IPv4 routing tables",
    "volatile_routes_ipv6.txt": "kernel IPv6 routing tables", "volatile_interfaces.txt": "kernel network interfaces",
    "volatile_sessions.txt": "login records in /var/run/utmp", "volatile_processes.txt": "process table in /proc",
    "volatile_kernel_modules.txt": "/proc/modules", "volatile_kernel_ring.txt": "kernel ring buffer (/dev/kmsg)",
    "volatile_firewall_ruleset.txt": "nftables ruleset and counters in kernel memory",
    "volatile_network_counters.txt": "/proc/net/snmp and /proc/net/netstat",
    "volatile_ids_counters.txt": "Suricata's counters in memory, through its unix socket",
    "volatile_open_files.txt": "open file descriptors of every process in /proc",
    "volatile_disk_logs.sha256": "the log files listed in it, on this computer's disk",
    "volatile_capture.pcap": "every network interface (tcpdump -i any)",
    "volatile_capture_approval.txt": "the operator's statement at collection time (--approved-by, --approval-ref)",
    "volatile_tool_check.txt": "the programs used, and the package database in /var/lib/dpkg/info",
    "memory.lime.compressed": "physical memory (/proc/kcore or /dev/crash)", "memory_kernel.txt": "the running kernel (uname)",
    "memory_cmdline.txt": "/proc/cmdline", "memory_lockdown.txt": "/sys/kernel/security/lockdown",
}
ACQ_COLUMNS = ("exhibit", "utc", "file", "bytes", "sha256", "command", "collector")
ACQ_CUSTODY_COLUMNS = ("source", "tool", "tool_sha256", "stored_on", "started_utc")


def storage_label(path, runner=None):
    """Where a file is kept, in words a custody record can be checked against later: the folder, the file system's
    UUID and type, and the disk's model and serial number. Unknown parts are left out."""
    run = runner or command_output
    parts = [os.path.abspath(path)]
    uuid, fstype = ((run(["findmnt", "-no", "UUID,FSTYPE", "-T", path]) or "").split() + ["", ""])[:2]
    if uuid:
        parts.append(f"file system UUID {uuid} ({fstype})" if fstype else f"file system UUID {uuid}")
    disk, _ = _disk_of(path, runner=runner)
    if disk:
        model_serial = " ".join((run(["lsblk", "-dno", "MODEL,SERIAL", f"/dev/{disk}"]) or "").split())
        parts.append(f"disk {disk}" + (f": {model_serial}" if model_serial else ""))
    return "; ".join(parts)


def _tool_of(cmd):
    """The program a command runs: the one after a 'timeout N' wrapper; CyberShield itself for 'read' and 'sha256'."""
    if not cmd:
        return ""
    if cmd[0] == "timeout" and len(cmd) > 2:
        return cmd[2]
    return cmd[0]


class Acquisition:
    """Takes each live artefact, hashes it at once and records what, from where, when, with which tool, by whom, its
    SHA-256 and where it is kept (ACQUISITION.log + .sha256; NIST SP 800-86 §3.1.2, ISO/IEC 27037:2012 6.1).

    Each artefact is an exhibit with a stable identifier (EX-01, EX-02, ...) used in every section of the report, and
    is made read-only (0444) the moment its digest is taken."""

    def __init__(self, master, collector, extra=(), tools=None, stored=None):
        self.master, self.collector, self.rows, self.extra = master, collector, [], tuple(extra)
        self.tools, self.stored = dict(tools or {}), stored

    def take(self, filename, cmd, description=None):
        content = run_safe(cmd)
        _write_private(os.path.join(self.master, filename), content)
        self.add(filename, cmd, description)
        return content

    def _tool(self, cmd):
        name = _tool_of(cmd)
        if name in ("read", "sha256", ""):
            return f"CyberShield DFIR {__version__} (built in)", ""
        if name not in self.tools:
            path = shutil.which(name) or (name if os.path.isabs(name) else "")
            try:
                self.tools[name] = sha256_file(os.path.realpath(path)) if path else ""
            except OSError:
                self.tools[name] = ""
        return os.path.basename(name), self.tools[name]

    def add(self, filename, cmd, description=None, utc=None, digests=None, started=None):
        """Records an exhibit already written to the master folder (by take, or by a tool such as AVML). `digests`, when
        given, are the file's hashes already computed in one pass ({algo: hex}); `started`, for an exhibit taken over a
        period (a packet capture), is when it began."""
        path = os.path.join(self.master, filename)
        digests = digests or {}
        if self.stored is None:
            self.stored = storage_label(self.master)
        tool, tool_sha = self._tool(cmd)
        row = {"exhibit": f"EX-{len(self.rows) + 1:02d}", "utc": utc or iso_utc(), "file": filename,
               "description": description or EXHIBIT_DESCRIPTIONS.get(filename, filename),
               "bytes": os.path.getsize(path), "sha256": digests.get("sha256") or sha256_file(path),
               "command": shlex.join(cmd), "collector": self.collector,
               "source": f"{os.uname().nodename}: {EXHIBIT_SOURCES.get(filename, 'see the command')}",
               "tool": tool, "tool_sha256": tool_sha, "stored_on": self.stored, "started_utc": started or ""}
        for algo in self.extra:
            row[algo] = digests.get(algo) or file_digest(path, algo)
        try:
            os.chmod(path, 0o444)                          # read-only from the moment its digest exists
        except OSError:
            pass
        self.rows.append(row)
        cols = ACQ_COLUMNS + self.extra + ACQ_CUSTODY_COLUMNS
        log = os.path.join(self.master, "ACQUISITION.log")
        new = not os.path.exists(log)
        fd = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            if new:
                f.write("# CyberShield DFIR acquisition log | " + "\t".join(
                    "collected_by" if c == "collector" else c for c in cols) + "\n")
            f.write("\t".join(str(row[k]).replace("\t", " ") for k in cols) + "\n")
        for algo in ("sha256",) + self.extra:
            fd = os.open(os.path.join(self.master, f"ACQUISITION.{algo}"), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write(f"{row[algo]}  {filename}\n")
        return row


def _write_private(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)


# Order of collection (v6.5.1). ISO/IEC 27037:2012 6.8 asks to prioritise by volatility; RFC 3227 §2.1 gives the general
# order (registers and cache; routing table, ARP cache, process table, kernel statistics, memory; temporary files; disk;
# remote logs; topology; archives); NIST SP 800-86 §5.2.1 puts network connections and login sessions before memory and
# processes. Applied to a network, that principle gives the steps below. Each step's commands run in this order and
# each output is hashed the moment it is written.
VOLATILE_STEPS = (
    (1, "Active TCP/UDP sessions: they disappear when the connection closes", (
        ("volatile_network_sockets.txt", ["ss", "-tunap"], False, True),
        ("volatile_conntrack.txt", ["conntrack", "-L", "-o", "extended"], True, False),
    )),
    (2, "ARP cache, routing tables and interfaces: they change constantly", (
        ("volatile_arp_cache.txt", ["ip", "-s", "neigh", "show"], False, True),
        ("volatile_routes_ipv4.txt", ["ip", "-4", "route", "show", "table", "all"], False, True),
        ("volatile_routes_ipv6.txt", ["ip", "-6", "route", "show", "table", "all"], False, True),
        ("volatile_interfaces.txt", ["ip", "-s", "address", "show"], False, True),
    )),
    (3, "Live packet capture: traffic in progress (only when asked, with --pcap SECONDS)", ()),
    (4, "Login sessions, processes and kernel modules: the memory tier of RFC 3227", (
        ("volatile_sessions.txt", ["who", "-a"], False, True),
        ("volatile_processes.txt", ["ps", "auxww"], False, True),
        ("volatile_kernel_modules.txt", ["read", "/proc/modules"], False, True),
    )),
    # Open files close the step: lsof takes seconds on a busy desktop, and buffers that can be overwritten should not wait
    # for it (NIST SP 800-86 §3.1.2 weighs likely value, volatility and effort).
    (5, "Logs and counters held in memory (kernel, firewall, IDS), overwritten when the buffer fills; then open files, "
        "which take seconds to list", (
        ("volatile_kernel_ring.txt", ["dmesg", "--time-format", "iso"], True, False),
        ("volatile_firewall_ruleset.txt", ["nft", "list", "ruleset"], True, False),
        ("volatile_network_counters.txt", ["read", "/proc/net/snmp", "/proc/net/netstat"], False, True),
        ("volatile_ids_counters.txt", ["suricatasc", "-c", "dump-counters"], True, False),
        ("volatile_open_files.txt", ["lsof", "-nP", "-w"], True, False),
    )),
    (6, "NetFlow and session metadata: kept by the router, switch or flow collector, not by this host", ()),
    (7, "Logs on disk (system, authentication, firewall, IDS, audit): the most stable, collected last", ()),
)
# Kept for older callers: the three files every volatile report has had since v4.
VOLATILE_COMMANDS = tuple((fn, cmd) for _, _, items in VOLATILE_STEPS for fn, cmd, _, core in items
                          if fn in ("volatile_network_sockets.txt", "volatile_processes.txt", "volatile_sessions.txt"))
DISK_LOGS = ("/var/log/syslog", "/var/log/auth.log", "/var/log/kern.log", "/var/log/ufw.log", "/var/log/wtmp",
             "/var/log/btmp", "/var/log/audit/audit.log", "/var/log/suricata/eve.json", "/var/log/suricata/fast.log",
             "/var/log/suricata/stats.log")
DISK_LOG_HASH_LIMIT = 2 << 30
PCAP_MAX_SECONDS = 600
PCAP_SNAPLEN = 96          # headers only: enough for addresses, ports and flags, not the content (GDPR Art. 5(1)(c))
NETFLOW_NOTE = ("Step 6 (NetFlow and session metadata) is not on this host: flow records are kept by the router, switch, "
                "firewall or flow collector, for as long as that device is set to keep them (check its retention; do not "
                "assume). Ask its owner for an export of the incident window now, before it rotates. Suricata's flow "
                "records on this host are in its eve.json, listed in step 7.")


def run_safe(cmd_list, timeout=10):
    """Output of a command, or "[Unavailable: ...]". ["read", path, ...] reads the files directly, with no program:
    nothing on the examined system stands between the kernel's /proc and the evidence (RFC 3227 §2.2: do not trust the programs on the system)."""
    if cmd_list and cmd_list[0] == "read":
        try:
            return "".join(f"==> {p} <==\n" * (len(cmd_list) > 2) + open(p, encoding="utf-8", errors="replace").read()
                           for p in cmd_list[1:])
        except OSError as e:
            return f"[Unavailable: {e}]"
    try:
        return subprocess.check_output(cmd_list, stderr=subprocess.DEVNULL, text=True, timeout=timeout)
    except Exception as e:  # noqa: BLE001
        return f"[Unavailable: {e}]"


def tool_fingerprints(names, which=shutil.which):
    """{name: {"path", "real", "md5", "sha256"}} of the programs about to be run, read before the collection starts
    (a few small files: milliseconds). Checked against the package database afterwards, so the check never delays
    the most volatile evidence."""
    out = {}
    for n in names:
        p = which(n)
        if not p:
            continue
        real = os.path.realpath(p)
        try:
            out[n] = {"path": p, "real": real, "md5": file_digest(real, "md5"), "sha256": sha256_file(real)}
        except OSError:
            continue
    return out


def _path_variants(*paths):
    seen = []
    for p in paths:
        for v in (p, p.replace("/usr/bin/", "/bin/", 1), p.replace("/bin/", "/usr/bin/", 1),
                  p.replace("/usr/sbin/", "/sbin/", 1), p.replace("/sbin/", "/usr/sbin/", 1)):
            if v.startswith("/") and v not in seen:
                seen.append(v)
    return seen


def dpkg_md5(paths, runner=None, info_dir="/var/lib/dpkg/info"):
    """(package, md5 the package declares) for the program behind `paths`, or (package, None) / (None, None).

    The resolved file is tried first, then the other spellings of the path: with merged /usr one file has several
    (/usr/bin/ip, /bin/ip), and a package may own a link to it as well (/sbin/ip -> /bin/ip). Links have no MD5 in
    the package's list, so a path that dpkg owns but lists without an MD5 does not end the search."""
    run = runner or (lambda c: subprocess.run(c, capture_output=True, text=True, timeout=10).stdout)
    names = os.listdir(info_dir) if os.path.isdir(info_dir) else []
    owner_pkg = None
    for p in _path_variants(*reversed(paths)):
        try:
            owner = run(["dpkg-query", "-S", p])
        except Exception:  # noqa: BLE001
            return owner_pkg, None
        pkg = owner.split(":", 1)[0].strip() if owner and ": " in owner else ""
        if not pkg or "," in pkg:
            continue
        owner_pkg = owner_pkg or pkg
        wanted = {v.lstrip("/") for v in _path_variants(p)}
        for name in (f"{pkg}.md5sums", *sorted(f for f in names if f.startswith(pkg + ":") and f.endswith(".md5sums"))):
            try:
                with open(os.path.join(info_dir, name), encoding="utf-8", errors="replace") as f:
                    for line in f:
                        digest, _, path = line.strip().partition("  ")
                        if path in wanted:
                            return pkg, digest
            except OSError:
                continue
    return owner_pkg, None


def _pkg_version(pkg, runner=None):
    """' <version>' of an installed package, for the record of which tool was used (repeatability), or ''."""
    run = runner or (lambda c: subprocess.run(c, capture_output=True, text=True, timeout=10).stdout)
    try:
        v = (run(["dpkg-query", "-W", "-f=${Version}", pkg]) or "").strip()
    except Exception:  # noqa: BLE001
        return ""
    return f" {v}" if re.fullmatch(r"[A-Za-z0-9.+:~-]{1,60}", v) else ""


def preload_warnings(preload="/etc/ld.so.preload", environ=None):
    """A library forced into every program (/etc/ld.so.preload, LD_PRELOAD) is how userland rootkits hide sockets and
    processes from ss and ps; a clean dpkg check of the programs does not cover it."""
    env = os.environ if environ is None else environ
    out = []
    try:
        with open(preload, encoding="utf-8", errors="replace") as f:
            libs = [x for line in f for x in line.split("#", 1)[0].split()]
        if libs:
            out.append(f"WARNING: {preload} forces {', '.join(libs[:5])} into every program: ss, ps and the others may "
                       "be hiding things. Treat this collection as untrusted and image the memory.")
    except OSError:
        pass
    if env.get("LD_PRELOAD"):
        out.append(f"WARNING: LD_PRELOAD={env['LD_PRELOAD']} is set for this collection.")
    return out


def tool_check_text(fps, runner=None, info_dir="/var/lib/dpkg/info", preload="/etc/ld.so.preload", environ=None):
    """The report of the tool check: one row per program, then the preload check and what the check cannot prove.
    Returns (text, warnings)."""
    rows, warns = [], []
    for n, fp in fps.items():
        pkg, want = dpkg_md5([fp["path"], fp["real"]], runner=runner, info_dir=info_dir)
        if not pkg:
            status = "NOT FROM A PACKAGE: no reference to compare with"
            warns.append(f"{n} ({fp['real']}) is not from an installed package: its output cannot be checked against one.")
        elif not want:
            status = f"package {pkg}: no MD5 listed for this file"
        elif want == fp["md5"]:
            status = f"OK: matches package {pkg}{_pkg_version(pkg, runner)}"
        else:
            status = f"MODIFIED: differs from package {pkg}{_pkg_version(pkg, runner)}"
            warns.append(f"{n} ({fp['real']}) differs from what package {pkg} installed: its output may be false.")
        rows.append(f"{n}\t{fp['real']}\tSHA-256 {fp['sha256']}\t{status}")
    pre = preload_warnings(preload, environ)
    warns += pre
    text = ("# Programs used by this collection, read before it started, compared with the MD5 their Debian package "
            "declares (/var/lib/dpkg/info/*.md5sums)\n" + "\n".join(rows) + "\n\n"
            + ("\n".join(pre) if pre else "No library is forced into every program (/etc/ld.so.preload empty, no LD_PRELOAD).")
            + "\n\nLimits: the package database is on the examined system, so root on that system can change it too; shared "
              "libraries and the kernel are not checked. A match lowers the risk of a replaced program; it does not prove "
              "the system is clean. RFC 3227 §2.2 and §5 ask for trusted programs on read-only media.\n")
    return text, warns


def capture_approval_problem(approved_by, approval_ref):
    """None when a capture's approval is complete, else why not. Recording traffic records other people's communications:
    NIST SP 800-86 §6.3.1 asks for a formal request and approval before it starts, so who approved and a reference
    (ticket, e-mail, written note; "own lab, owner" for one's own machine) are required and recorded."""
    by, ref = " ".join(str(approved_by or "").split()), " ".join(str(approval_ref or "").split())
    if len(by) < 3:
        return ("Recording traffic needs approval first (NIST SP 800-86 §6.3.1): add --approved-by \"who approved\" and "
                "--approval-ref \"ticket, e-mail or note\" (on your own machine: --approved-by \"owner\" --approval-ref "
                "\"own lab\").")
    if not ref:
        return "Add --approval-ref: where the approval can be checked (ticket, e-mail, written note, \"own lab\")."
    if len(by) > 120 or len(ref) > 120:
        return "--approved-by and --approval-ref take at most 120 characters each."
    return None


def capture_approval_text(approved_by, approval_ref, recorded_by, seconds, utc=None):
    """The approval as an exhibit of its own, written and hashed before the capture starts."""
    return ("# Approval to record network traffic (NIST SP 800-86 §6.3.1), stated at collection time\n"
            f"approved_by\t{' '.join(str(approved_by).split())}\n"
            f"approval_ref\t{' '.join(str(approval_ref).split())}\n"
            f"recorded_by\t{recorded_by}\n"
            f"recorded_utc\t{utc or iso_utc()}\n"
            f"scope\tevery interface, headers only ({PCAP_SNAPLEN} bytes per packet), {int(seconds)} s at most\n"
            "note\tCyberShield records what the operator stated; it does not verify the approval itself.\n")


def _start_capture(master, seconds, which=shutil.which, popen=None):
    """Starts tcpdump on every interface for `seconds`, headers only, into the master folder. Returns (proc, cmd) or
    (None, reason)."""
    if not which("tcpdump"):
        return None, "Packet capture asked but tcpdump is not installed (sudo apt install tcpdump): not started."
    path = os.path.join(master, "volatile_capture.pcap")
    cmd = ["timeout", str(int(seconds)), "tcpdump", "-i", "any", "-nn", "-s", str(PCAP_SNAPLEN), "-Z", "root", "-U",
           "-w", path]
    try:
        proc = (popen or subprocess.Popen)(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    except OSError as e:
        return None, f"Packet capture could not start: {e}"
    return proc, cmd


def capture_volatile(master, acq=None, pcap_seconds=0, root=None, runner=None, which=shutil.which, popen=None,
                     disk_logs=DISK_LOGS, info_dir="/var/lib/dpkg/info", preload="/etc/ld.so.preload", clock=None,
                     pcap_approval=None):
    """Collects the volatile state in the order of VOLATILE_STEPS, hashing each file as it is written.

    Deviations (a step skipped, a program missing, a root-only item run as a user, a tool that failed its check) go to
    acq.notes, and become the report's "Deviations from procedure". Returns {file: content} of the text exhibits."""
    acq = acq or Acquisition(master, f"{getpass.getuser()}@{os.uname().nodename}")
    acq.notes = getattr(acq, "notes", [])
    acq.steps = []
    root = os.geteuid() == 0 if root is None else root
    run = runner or run_safe
    clock = clock or time.monotonic
    names = sorted({cmd[0] for _, _, items in VOLATILE_STEPS for _, cmd, _, _ in items if cmd[0] != "read"}
                   | ({"tcpdump", "timeout"} if pcap_seconds else set()))
    fps = tool_fingerprints(names, which=which)
    acq.tools.update({n: fp["sha256"] for n, fp in fps.items()})
    captured, proc, pcap_cmd, pcap_started = {}, None, None, ""
    for step, title, items in VOLATILE_STEPS:
        done = []
        for fn, cmd, needs_root, core in items:
            if needs_root and not root:
                acq.notes.append(f"Step {step}: {fn} skipped, it needs root (sudo cybershield --volatile DIR).")
                continue
            if cmd[0] != "read" and cmd[0] not in fps and not core:
                acq.notes.append(f"Step {step}: {fn} skipped, {cmd[0]} is not installed.")
                continue
            content = run(cmd, timeout=60) if cmd[0] == "lsof" else run(cmd)
            if content.startswith("[Unavailable"):
                acq.notes.append(f"Step {step}: {fn} " + ("not collected" if not core else "recorded as unavailable")
                                 + f" ({content.strip()[:160]}).")
                if not core:
                    continue
            _write_private(os.path.join(master, fn), content)
            acq.add(fn, cmd)
            captured[fn] = content
            done.append(fn)
        if step == 3:
            if not pcap_seconds:
                acq.notes.append("Step 3: no packet capture (not asked). Recording traffic needs approval first "
                                 "(NIST SP 800-86 §6.3.1): add --pcap SECONDS --approved-by WHO --approval-ref REF "
                                 "when you have it.")
            elif not root:
                acq.notes.append("Step 3: packet capture needs root (sudo cybershield --volatile DIR --pcap SECONDS).")
            elif capture_approval_problem(*(pcap_approval or ("", ""))):
                acq.notes.append("Step 3: no packet capture: " + capture_approval_problem(*(pcap_approval or ("", ""))))
            else:
                secs = min(int(pcap_seconds), PCAP_MAX_SECONDS)
                captured["volatile_capture_approval.txt"] = capture_approval_text(pcap_approval[0], pcap_approval[1],
                                                                                   acq.collector, secs)
                _write_private(os.path.join(master, "volatile_capture_approval.txt"),
                               captured["volatile_capture_approval.txt"])
                acq.add("volatile_capture_approval.txt", ["read", "--approved-by", "--approval-ref"])
                done.append("volatile_capture_approval.txt")
                pcap_started = iso_utc()
                proc, pcap_cmd = _start_capture(master, min(int(pcap_seconds), PCAP_MAX_SECONDS), which=which, popen=popen)
                if proc is None:
                    acq.notes.append(f"Step 3: {pcap_cmd}")
                else:
                    done.append(f"volatile_capture.pcap (running {min(int(pcap_seconds), PCAP_MAX_SECONDS)} s)")
        if step == 6:
            done.append("not on this host (see the note on NetFlow)")
        if step == 7:
            fn = "volatile_disk_logs.sha256"
            lines, skipped = [], []
            for p in disk_logs:
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                stamp = datetime.fromtimestamp(st.st_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                if st.st_size > DISK_LOG_HASH_LIMIT:
                    lines.append(f"# {p}: {st.st_size} bytes, modified {stamp}: larger than 2 GiB, not hashed")
                    continue
                try:
                    lines.append(f"{sha256_file(p)}  {p}\t# {st.st_size} bytes, modified {stamp}")
                except OSError:
                    skipped.append(p)
            if skipped:
                acq.notes.append(f"Step 7: {', '.join(skipped)} not readable"
                                 + ("." if root else ", it needs root (sudo cybershield --volatile DIR)."))
            text = ("# Logs on disk at collection time: SHA-256, size and last change. The files stay where they are; the "
                    "digest fixes their content at this moment. The black box keeps copies (cybershield --blackbox-verify).\n"
                    + "\n".join(lines) + "\n")
            _write_private(os.path.join(master, fn), text)
            acq.add(fn, ["sha256", *[p for p in disk_logs if os.path.exists(p)]])
            captured[fn] = text
            done.append(fn)
        acq.steps.append((step, title, done))
    if proc is not None:
        try:
            _, err = proc.communicate(timeout=PCAP_MAX_SECONDS + 30)
        except subprocess.TimeoutExpired:
            proc.kill()
            _, err = proc.communicate()
        path = os.path.join(master, "volatile_capture.pcap")
        if os.path.isfile(path):
            acq.add("volatile_capture.pcap", pcap_cmd, started=pcap_started)
            stats = " ".join(x.strip() for x in (err or "").splitlines() if "packets" in x)
            if stats:
                acq.notes.append(f"Step 3: tcpdump: {stats}.")
        else:
            acq.notes.append(f"Step 3: tcpdump wrote no file ({(err or '').strip()[:200]}).")
    text, warns = tool_check_text(fps, runner=None if runner is None else (lambda c: run(c)), info_dir=info_dir,
                                  preload=preload)
    _write_private(os.path.join(master, "volatile_tool_check.txt"), text)
    acq.add("volatile_tool_check.txt", ["sha256", *sorted(fp["real"] for fp in fps.values())])
    captured["volatile_tool_check.txt"] = text
    acq.notes += warns
    return captured


EXCERPT_LINE_CHARS = 240    # a report page holds about 12 lines of this; a longer line (one JSON object) is cut


def _excerpt(t, filename, content, n=12, exhibit=""):
    """The first lines of an exhibit for the report. Each line is cut to EXCERPT_LINE_CHARS: a single huge line (a
    JSON dump of counters) would not fit on a page. The exhibit itself is never cut; its digest covers all of it."""
    lines = content.strip("\n").splitlines()
    head = t["f_excerpt"].format(file=filename, n=min(n, len(lines)), total=len(lines))
    shown = [x if len(x) <= EXCERPT_LINE_CHARS else x[:EXCERPT_LINE_CHARS] + f" … [{len(x) - EXCERPT_LINE_CHARS:,} more "
             "characters in the file]" for x in lines[:n]]
    return (f"{exhibit} {head}" if exhibit else head), "\n".join(shown) or t["empty"]


def exhibit_span(rows):
    ids = [r["exhibit"] for r in rows]
    return "—" if not ids else ids[0] if len(ids) == 1 else f"{ids[0]} to {ids[-1]}"


def hash_note(t, extra):
    if not extra:
        return ""
    names = [{"md5": "MD5", "sha1": "SHA-1"}[a] for a in extra]
    plural = len(names) > 1
    return t["acq_hash_note"].format(extra=" and ".join(names) + (" are" if plural else " is"),
                                     them="them" if plural else "it", they="both are" if plural else "it is")


def _exhibit_of(acq, filename):
    return next((r["exhibit"] for r in acq.rows if r["file"] == filename), "")


def build_report_model(action, alert_data, cfg, ev):
    """Everything a forensic report states, as data: section A to K plus the summary page. Rendering is separate."""
    lang = report_lang(cfg)
    t = REPORT_TEXT[lang]
    examiner, host = _acting_user(), os.uname().nodename
    kind = {"ram": "volatile"}.get(action, action)
    rid = str(alert_data.get("id", "manual"))
    title = str(alert_data.get("title", "Security event"))
    band = severity_band(alert_data.get("cvss", "n/a"))[0]
    score = fmt_score(alert_data.get("cvss", "n/a"), lang)
    band_txt = band
    mitre = (t["no_technique"] if str(alert_data.get("mitre", "")).strip() in ("-", "")
             else f"{alert_data.get('tactic', 'n/a')} | {alert_data.get('mitre', 'n/a')}")
    details = str(alert_data.get("details", ""))
    iocs = extract_iocs(details)
    block_ip = next((ip for ip in iocs["ips"] if blockable_ip(ip)), None)
    system = system_profile()
    acq = Acquisition(ev["master"], f"{examiner}@{host}", extra_hashes(cfg))

    t_start = iso_utc()
    facts, extra_custody, lock_note, ok_n = [], [], "", (0, 0)
    if kind == "incident":
        who = acq.take("incident_sessions_who.txt", ["who"])
        last = acq.take("incident_recent_logins_last.txt", ["last", "-n", "5"])
        facts += [_excerpt(t, "incident_sessions_who.txt", who, exhibit=_exhibit_of(acq, "incident_sessions_who.txt")),
                  _excerpt(t, "incident_recent_logins_last.txt", last, exhibit=_exhibit_of(acq, "incident_recent_logins_last.txt"))]
    else:
        approval = cfg.get("volatile_pcap_approval")
        captured = capture_volatile(ev["master"], acq, pcap_seconds=int(cfg.get("volatile_pcap_seconds") or 0),
                                    pcap_approval=approval)
        if "volatile_capture_approval.txt" in captured:
            facts.append((t["f_pcap_approval"], t["f_pcap_approval_text"].format(by=approval[0], ref=approval[1])))
            append_tamper_evident_log(cfg, 0.0, "SEALED", "-", f"Capture approved: {sanitize_field(ev.get('case_id', 'manual'), 80)} "
                                      f"BY:{sanitize_field(approval[0], 120).replace(' ', '_')} "
                                      f"REF:{sanitize_field(approval[1], 120).replace(' ', '_')} RECORDED_BY:{acq.collector} "
                                      f"SECONDS:{min(int(cfg.get('volatile_pcap_seconds') or 0), PCAP_MAX_SECONDS)}", queue=False)
        facts.append((t["f_order"], "\n".join(f"{n}. {title}: " + (", ".join(done) or t["f_order_none"])
                                               for n, title, done in acq.steps)))
        facts.append((t["f_netflow"], NETFLOW_NOTE))
        facts += [_excerpt(t, fn, text, exhibit=_exhibit_of(acq, fn)) for fn, text in captured.items()]
    t_end = iso_utc()
    acq_notes = seal_acquisition(ev["master"], cfg, ev.get("case_id", "manual"), system.get("ntp", "unknown"))
    if kind != "custody" and os.geteuid() == 0:   # custody locks the whole master set itself, below
        if not all([_chattr("+i", os.path.join(ev["master"], r["file"])) for r in acq.rows]):
            getattr(acq, "notes", []).append("The exhibits are read-only (0444) but could not be made immutable "
                                              "(chattr +i): the file system does not support it.")
    if acq_notes:
        facts.insert(0, ("Acquisition manifest: timestamp and seal", "\n".join(acq_notes)))

    if kind == "custody":
        manifest, verif, ok = [], [], 0
        names = sorted(f for f in os.listdir(ev["master"]) if os.path.isfile(os.path.join(ev["master"], f)))
        for fn in names:
            fp, dst = os.path.join(ev["master"], fn), os.path.join(ev["working"], fn)
            digest = sha256_file(fp)
            shutil.copy2(fp, dst)
            match = sha256_file(dst) == digest
            ok += match
            verif.append(f"{fn}: {'OK' if match else 'MISMATCH'}")
            os.chmod(fp, 0o444)
            manifest.append(f"{digest}  {fn}")
        manifest_path = os.path.join(ev["master"], "CHAIN-OF-CUSTODY.sha256")
        _write_private(manifest_path, "\n".join(manifest) + "\n")
        os.chmod(manifest_path, 0o444)
        lock_note = t["lock_ro"]
        if os.geteuid() == 0 and shutil.which("chattr"):
            res = subprocess.run(["chattr", "+i"] + [os.path.join(ev["master"], f) for f in os.listdir(ev["master"])], capture_output=True)
            if res.returncode == 0:
                lock_note = t["lock_immutable"]
        t_seal = iso_utc()
        ok_n = (ok, len(names))
        facts = [(t["f_manifest"] + f" (SHA-256 {sha256_file(manifest_path)})", "\n".join(manifest)),
                 (t["f_working"], "\n".join(verif)), (t["f_lock"], f"{lock_note}\n{ev['master']}")] + facts
        extra_custody.append((t_seal, t["c_seal"], examiner, "—", t["c_preserve"], t["c_copies"].format(ok=ok, n=len(names))))

    report_path = ev["report_path"]
    report_id = os.path.splitext(os.path.basename(report_path))[0]
    t_report = iso_utc()
    fmt = dict(host=host, rule=rid, title=title, band=band_txt, score=score, start=t_start, end=t_end,
               ok=ok_n[0], n=ok_n[1], lock=lock_note)

    ioc_rows = [
        (t["ioc_ip"], ", ".join(iocs["ips"]) + (t["public_suffix"] if block_ip else "") if iocs["ips"] else t["ioc_none"]),
        (t["ioc_actor"], ", ".join(iocs["actors"]) or t["ioc_none"]),
        (t["ioc_target"], ", ".join(iocs["users"]) or t["ioc_none"]),
        (t["ioc_cmd"], ", ".join(iocs["commands"]) or t["ioc_none"]),
    ]
    recommended = []
    if kind == "incident":
        recommended = [t["rec_block"].format(ip=block_ip)] if block_ip else []
        recommended.append(t["rec_account"])

    timeline = []
    if alert_data.get("timestamp"):
        timeline.append((str(alert_data["timestamp"]), t["t_alert"].format(rule=rid)))
    timeline.append((t_start, t["t_start"]))
    timeline += [(r["utc"], t["t_file"].format(exhibit=r["exhibit"], file=r["file"])) for r in acq.rows]
    timeline.append((t_end, t["t_end"]))
    if kind == "custody":
        timeline.append((extra_custody[0][0], t["t_seal"]))
    timeline += [(t_report, t["t_report"]), ("—", t["t_vault"])]

    yes_no = {"yes": t["yes"], "no": t["no"]}.get(system["ntp"], t["unknown"])
    clk_events = clock_events()
    tool = tool_profile()
    return {
        "lang": lang, "kind": kind, "tlp": cfg.get("tlp", "TLP:AMBER"),
        "title": t[f"title_{kind}"], "report_id": report_id, "version": t["version_original"], "generated": t_report,
        "t_start": t_start, "t_end": t_end, "supplement": [],
        "case_id": ev["case_id"], "org": cfg.get("report_org") or t["def_org"],
        "summary": t[f"sum_{kind}"].format(**fmt), "conclusion": t[f"conclusion_{kind}"],
        "key_fact": details or "—",
        "request": [(t["k_requester"], cfg.get("report_requester") or examiner), (t["k_request_date"], t_start),
                    (t["k_purpose"], t[f"purpose_{kind}"].format(title=title)), (t["k_scope"], t["scope"].format(host=host)),
                    (t["k_legal"], cfg.get("report_legal_basis") or t["def_legal"]),
                    (t["k_examiner"], f"{examiner} @ {host}"), (t["k_role"], cfg.get("report_examiner_role") or t["def_role"])],
        "alert": [(t["k_rule"], f"{rid} — {title}"), (t["k_score"], t["score_note"].format(score=score, band=band_txt)),
                  (t["k_mitre"], mitre), (t["k_cwe"], alert_data.get("cwe") or alert_data.get("cve", "n/a")),
                  (t["k_detected"], str(alert_data.get("timestamp", "—"))),
                  (t["k_logsource"], str(alert_data.get("source", alert_data.get("logsource", "n/a")))),
                  (t["k_sla"], str(alert_data.get("sla", "n/a")))]
                 + ([(t["k_lineage"], str(alert_data["lineage"]))] if alert_data.get("lineage") else [])
                 + ([(t["k_origin"], str(alert_data["origin"]))] if alert_data.get("origin") else []),
        "system": [(t["sys_hostname"], system["hostname"]), (t["sys_fqdn"], system["fqdn"]), (t["sys_os"], system["os"]),
                   (t["sys_kernel"], system["kernel"]), (t["sys_arch"], system["arch"]),
                   (t["sys_machine_id"], system["machine_id"] or t["unknown"]), (t["sys_hw"], system["hw"] or t["unknown"]),
                   (t["sys_serial"], system["serial"] or t["serial_root"]), (t["sys_ip"], "\n".join(system["ips"]) or t["unknown"]),
                   (t["sys_mac"], "\n".join(system["macs"]) or t["unknown"]), (t["sys_tz"], system["timezone"]),
                   (t["sys_ntp"], yes_no), (t["sys_boot"], system["boot"]), (t["sys_now"], system["local_now"]),
                   (t["sys_clock_events"], "\n".join(clk_events) or t["clock_events_none"])],
        "clock": f"{system['timezone']}; NTP: {yes_no}" + (f"; {len(clk_events)} × CLOCK_*" if clk_events else ""),
        "window": f"{t_start} — {t_end}",
        "tool": [(t["tool_name"], tool["name"]), (t["tool_engine"], f"{tool['engine']}\n{tool['engine_sha256']}"),
                 (t["tool_rules"], f"{tool['rules']}\n{tool['rules_sha256']}"), (t["tool_python"], tool["python"]),
                 (t["tool_validated"], t["tool_validated_text"])],
        "commands": "\n".join(r["command"] for r in acq.rows),
        "deviations": list(getattr(acq, "notes", [])),
        "acquisition": acq.rows, "acq_note": t["acq_note"].format(master=ev["master"], stored=acq.stored or ev["master"]),
        "logline": details or "—", "iocs": ioc_rows, "facts": facts,
        "interpretation": t["i_consistent"].format(title=title, mitre=alert_data.get("mitre", "n/a")
                                                   if alert_data.get("mitre") not in ("-", "", None) else t["no_technique"]),
        "alternatives": [str(f) for f in (alert_data.get("falsepositives") or [])],
        "note": str(alert_data.get("note", "")), "recommended": recommended, "limits": t["limits"],
        "timeline": timeline,
        "custody": [(t_end, t["c_collect"].format(exhibits=exhibit_span(acq.rows)), examiner, "—", t["c_live"], t["c_hash_ok"])]
                   + extra_custody,
        "hash_note": hash_note(t, acq.extra),
        "disposition": t["c_disposition_text"].format(master=ev["master"], working=ev["working"], report=report_path,
                                                      retention=cfg.get("report_retention") or t["def_retention"]),
        "disposition_rows": [(t["c_originals"], ev["master"]), (t["c_working"], ev["working"]), (t["c_report"], report_path),
                             (t["c_retention"], cfg.get("report_retention") or t["def_retention"])],
        "doc_control": [(t["k_report"], f"{report_id}"), (t["k_version"], t["version_original"]), (t["k_status"], t["status_final"]),
                        (t["k_date"], t_report), (t["k_org"], cfg.get("report_org") or t["def_org"]),
                        (t["k_class"], t["class_text"].format(tlp=cfg.get("tlp", "TLP:AMBER"))), (t["k_dist"], t["dist_text"]),
                        (t["k_nature"], t["disclaimer_short"])],
        "integrity": report_integrity_steps(report_path, lang),
        "vault": report_vault_status(cfg, lang),
        **report_references(alert_data, cfg, t),
        "examiner": examiner, "role": cfg.get("report_examiner_role") or t["def_role"],
        "t": t,
    }


def report_references(alert_data, cfg, t):
    """Method -> provisions, the provisions related to the detection (with national ones for the configured
    jurisdiction), and the annex rows of every provision the report cites."""
    juris = jurisdiction(cfg)
    table = load_references()
    ids = alert_data.get("refs")
    if not ids:
        rule = next((r for r in load_sigma_rules("linux") + load_sigma_rules("windows") if r.get("id") == alert_data.get("id")), {})
        ids = rule.get("refs") or []
    provisions = related_provisions(ids, juris, table)
    method = [(step, ", ".join(ref_label(r, table) for r in refs)) for step, refs in METHOD_REFS]
    used = [p[3] for p in provisions]
    notes = []
    if any(r.startswith("NIS2-23") for r in ids) or any(r.startswith("GDPR-33") for r in ids):
        used.append("NIS2-23-3")
        notes.append(t["i_provisions_note"].format(sig=ref_label("NIS2-23-3", table), gdpr=ref_label("GDPR-33-1", table)))
    if "GDPR-33-1" in ids:
        used.append("GDPR-33-5")
        notes.append(t["i_provisions_gdpr_doc"].format(ref=ref_label("GDPR-33-5", table)))
    used += [r for _, refs in METHOD_REFS for r in refs] + list(PRIVACY_REFS)
    seen, ordered = set(), []
    for r in used:
        if r not in seen and r in table["refs"]:
            seen.add(r)
            ordered.append(r)
    order = list(table["refs"])
    ordered.sort(key=lambda r: (list(table["docs"]).index(table["refs"][r]["doc"]), order.index(r)))
    return {"jurisdiction": juris,
            "method": method,
            "provisions": [(label, title + (f" — {note}" if note else "")) for label, title, note, _ in provisions],
            "provision_notes": notes,
            "privacy_refs": t["privacy_refs"].format(refs="; ".join(ref_label(r, table) for r in PRIVACY_REFS)),
            "references": reference_rows(ordered, table),
            "references_note": t["refs_note"].format(date=table.get("verified", "?"))}


def render_report_text(model, path):
    t = model["t"]
    out = [model["title"], f"{model['tlp']} | {model['report_id']} | {model['version']}", "", t["s_summary"], model["summary"],
           f"{t['k_conclusion']}: {model['conclusion']}", ""]
    if model.get("supplement"):
        out += [t["s_supplement"]] + [f"  {k}: {v}" for k, v in model["supplement"]] + [""]
    def rows(title, items):
        out.extend([title] + [f"  {k}: {v}" for k, v in items] + [""])
    rows(t["s_request"], model["request"])
    rows(t["k_rule"], model["alert"])
    rows(t["s_system"], model["system"])
    rows(t["s_tool"], model["tool"])
    rows(t["m_method"], model["method"])
    out += [t["m_commands"], model["commands"], t["m_impact_text"], ""]
    out += [t["m_deviations"]] + [f"  {x}" for x in (model.get("deviations") or [t["m_deviations_none"]])] + [""]
    out += [t["s_acq"]] + ["\t".join(str(r.get(k, "")) for k in ("exhibit", "started_utc", "utc", "file", "description", "source", "bytes",
                                                                "sha256", "md5", "sha1", "command", "tool", "tool_sha256")
                                     if k in r) for r in model["acquisition"]]
    out += ([model["hash_note"]] if model["hash_note"] else []) + [""]
    out += [t["s_facts"], t["f_logline"], model["logline"]] + [f"{a}\n{b}" for a, b in model["facts"]] + [""]
    out += [t["s_interp"], model["interpretation"]] + [f"- {a}" for a in model["alternatives"]] + [f"- {x}" for x in model["limits"]] + [""]
    if model["provisions"]:
        rows(t["i_provisions"], model["provisions"])
        out += model["provision_notes"] + [""]
    out += [t["s_timeline"]] + [f"  {a}  {b}" for a, b in model["timeline"]] + [""]
    out += [t["s_custody"]] + ["  " + " | ".join(r) for r in model["custody"]] + [model["disposition"], ""]
    out += [t["s_integrity"], model["integrity"], "", t["s_sign"], t["declaration"], "",
            t["s_disclaimer"], t["disclaimer"], t["mitre_notice"], "", t["privacy"], model["privacy_refs"], "",
            t["s_refs"], model["references_note"]] + [f"  {a}" + (f"\n    {b.replace(chr(10), chr(10) + '    ')}" if b else "") for a, b in model["references"]] + [
            "", "(Install python3-reportlab for the PDF version.)"]
    _write_private(path, "\n".join(out) + "\n")
    return path


def render_report_pdf(model, pdf_path):
    """Summary page for the SOC, then annexes A-K for the case file.

    Layout conventions of forensic and expert reports: running header and footer on every page with the case, report id,
    classification and 'Page X of Y'; a document-control table; one label column width (150 pt) for every two-column
    table; justified body text; monospace for hashes, times, paths and commands; numbers right-aligned; ruled fields for
    handwritten entries and signatures."""
    try:
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_JUSTIFY, TA_RIGHT
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle
        from reportlab.pdfgen import canvas as rl_canvas
        from reportlab.platypus import (HRFlowable, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table,
                                        TableStyle)
    except ImportError:
        return render_report_text(model, pdf_path[:-4] + ".txt" if pdf_path.endswith(".pdf") else pdf_path + ".txt")

    t = model["t"]
    W = A4[0] - 2 * 36                      # content width: 523.3 pt
    LBL = 150                               # label column of every two-column table
    ink, body_c, mute = colors.HexColor("#0f172a"), colors.HexColor("#1e293b"), colors.HexColor("#475569")
    rule_c, zebra, code_bg, lbl_bg = colors.HexColor("#cbd5e1"), colors.HexColor("#f8fafc"), colors.HexColor("#f1f5f9"), colors.HexColor("#eef2f7")
    head_left = f"{model['title']}"
    head_right = f"{t['k_case']}: {model['case_id']}"
    foot_left = f"{model['tlp']}  ·  {model['report_id']}  ·  v{str(model['version']).split(' ')[0]}"   # full version: document control

    class NumberedCanvas(rl_canvas.Canvas):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            self._pages = []

        def showPage(self):
            self._pages.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            total = len(self._pages)
            for state in self._pages:
                self.__dict__.update(state)
                self.saveState()
                self.setStrokeColor(rule_c)
                self.setLineWidth(0.5)
                if self._pageNumber > 1:          # running header from page 2
                    self.setFont("Helvetica-Bold", 7.5)
                    self.setFillColor(ink)
                    self.drawString(36, A4[1] - 30, head_left)
                    self.setFont("Helvetica", 7.5)
                    self.setFillColor(mute)
                    self.drawRightString(A4[0] - 36, A4[1] - 30, head_right)
                    self.line(36, A4[1] - 35, A4[0] - 36, A4[1] - 35)
                self.line(36, 44, A4[0] - 36, 44)
                self.setFont("Helvetica", 7.5)
                self.setFillColor(mute)
                self.drawString(36, 33, foot_left)
                self.drawRightString(A4[0] - 36, 33, t["page"].format(p=self._pageNumber, n=total))
                self.setFont("Helvetica-Oblique", 6.5)
                self.drawCentredString(A4[0] / 2, 22, t["disclaimer_short"])
                self.restoreState()
                super().showPage()
            super().save()

    def style(name, **kw):
        base = dict(fontName="Helvetica", fontSize=8.8, leading=12, textColor=body_c)
        base.update(kw)
        return ParagraphStyle(name, **base)

    st_title = style("T", fontName="Helvetica-Bold", fontSize=13, leading=16, textColor=colors.white)
    st_tlp = style("TLP", fontName="Helvetica-Bold", fontSize=8.5, textColor=colors.HexColor("#fbbf24"), alignment=TA_RIGHT)
    st_bsub = style("BS", fontSize=7.5, leading=10, textColor=colors.HexColor("#cbd5e1"))
    st_bsub_r = style("BSR", fontSize=7.5, leading=10, textColor=colors.HexColor("#cbd5e1"), alignment=TA_RIGHT)
    st_h1 = style("H1", fontName="Helvetica-Bold", fontSize=11, leading=14, textColor=ink, spaceBefore=12, spaceAfter=2)
    st_h2 = style("H2", fontName="Helvetica-Bold", fontSize=8.8, leading=11, textColor=ink, spaceBefore=8, spaceAfter=3)
    st_body = style("B", alignment=TA_JUSTIFY, spaceAfter=4)
    st_note = style("N", fontSize=8.2, leading=10.6, textColor=mute, spaceAfter=4)     # left-aligned: holds long paths
    st_td_i = style("TDI", fontName="Helvetica-Oblique", fontSize=8.2, leading=10.4, textColor=mute)
    st_bullet = style("BL", alignment=TA_JUSTIFY, leftIndent=12, bulletIndent=2, spaceAfter=1.5)
    st_td = style("TD", fontSize=8.2, leading=10.4)
    st_tdb = style("TDB", fontName="Helvetica-Bold", fontSize=8.2, leading=10.4, textColor=ink)
    st_th = style("TH", fontName="Helvetica-Bold", fontSize=7.8, leading=10, textColor=colors.white)
    st_th_r = style("THR", fontName="Helvetica-Bold", fontSize=7.8, leading=10, textColor=colors.white, alignment=TA_RIGHT)
    st_mono = style("M", fontName="Courier", fontSize=6.8, leading=8.8, textColor=ink)
    st_mono_r = style("MR", fontName="Courier", fontSize=6.8, leading=8.8, textColor=ink, alignment=TA_RIGHT)
    st_code = style("C", fontName="Courier", fontSize=7.2, leading=9.2, textColor=ink)
    pad = [("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
           ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3), ("VALIGN", (0, 0), (-1, -1), "TOP")]
    grid = [("GRID", (0, 0), (-1, -1), 0.5, rule_c)] + pad

    def para(text, st=st_td):
        return Paragraph(_x(text).replace("\n", "<br/>"), st)

    def h1(text):
        return [Paragraph(_x(text), st_h1), HRFlowable(width="100%", thickness=0.8, color=ink, spaceBefore=1, spaceAfter=5)]

    def h2(text):
        return Paragraph(_x(text), st_h2)

    def kv(rows, mono_values=False):
        tbl = Table([[para(k, st_tdb), para(v, st_mono if mono_values else st_td)] for k, v in rows], colWidths=[LBL, W - LBL])
        tbl.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, -1), lbl_bg)] + grid))
        return tbl

    absent = {t["ioc_none"], "—"}

    def cell_style(i, v, mono, right):
        if i in mono and str(v) not in absent:
            return st_mono_r if i in right else st_mono
        return st_td_i if str(v) in absent else st_td

    def table(cols, rows, widths, mono=(), right=(), blank_rows=0):
        data = [[para(c, st_th_r if i in right else st_th) for i, c in enumerate(cols)]]
        for r in rows:
            data.append([para(v, cell_style(i, v, mono, right)) for i, v in enumerate(r)])
        data += [[""] * len(cols) for _ in range(blank_rows)]
        tbl = Table(data, colWidths=widths, repeatRows=1, rowHeights=[None] * (1 + len(rows)) + [24] * blank_rows)
        stripes = [("BACKGROUND", (0, i), (-1, i), zebra) for i in range(2, len(rows) + 1, 2)]
        tbl.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), ink)] + stripes + grid))
        return tbl

    def code(text):
        lines = str(text).splitlines() or [" "]
        box = Table([[Paragraph("<br/>".join(_x(l).replace("  ", "&nbsp; ") for l in lines), st_code)]], colWidths=[W])
        box.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), code_bg), ("BOX", (0, 0), (-1, -1), 0.5, rule_c)] + pad))
        return box

    def bullets(items):
        return [Paragraph(_x(i), st_bullet, bulletText="•") for i in items]

    def section(title, *flow):
        """Heading kept with the first block; blocks are never nested KeepTogethers (they break page filling)."""
        first = flow[0]._content if isinstance(flow[0], KeepTogether) else [flow[0]]
        return [KeepTogether(h1(title) + list(first))] + list(flow[1:])

    def labelled(label, flowable):
        return KeepTogether([h2(label), flowable])

    # ---------------------------------------------------------------- page 1: summary
    banner = Table([[para(model["title"], st_title), para(model["tlp"], st_tlp)],
                    [para(t["standards"], st_bsub), para(f"{t['generated']}: {model['generated']}", st_bsub_r)]],
                   colWidths=[W - 190, 190])
    banner.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), ink), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                                ("LEFTPADDING", (0, 0), (-1, -1), 10), ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                                ("TOPPADDING", (0, 0), (-1, 0), 10), ("BOTTOMPADDING", (0, 0), (-1, 0), 2),
                                ("TOPPADDING", (0, 1), (-1, 1), 2), ("BOTTOMPADDING", (0, 1), (-1, 1), 10)]))
    req, al, sysd = dict(model["request"]), dict(model["alert"]), dict(model["system"])
    story = [banner]
    story += section(t["s_summary"], para(model["summary"], st_body),
                     kv([(t["k_case"], model["case_id"]), (t["k_org"], model["org"]), (t["k_requester"], req[t["k_requester"]]),
                         (t["k_legal"], req[t["k_legal"]]),
                         (t["k_system"], f"{sysd[t['sys_hostname']]}  ·  {sysd[t['sys_os']]}"),
                         (t["k_rule"], al[t["k_rule"]]), (t["k_score"], al[t["k_score"]]), (t["k_mitre"], al[t["k_mitre"]]),
                         (t["k_window"], model["window"]), (t["k_clock"], model["clock"]),
                         (t["k_examiner"], f"{req[t['k_examiner']]}  ·  {model['role']}"), (t["k_vault"], model["vault"])]))
    if model.get("supplement"):
        story += [KeepTogether([h2(t["s_supplement"]), kv(model["supplement"])])]
    if al.get(t["k_lineage"]):
        story += [labelled(t["k_lineage"], code(al[t["k_lineage"]]))]
    story += [labelled(t["k_finding"], code(model["key_fact"])),
              KeepTogether([h2(t["k_conclusion"]), para(model["conclusion"], st_body)]),
              labelled(t["s_integrity_short"], code(model["integrity"])),
              labelled(t["s_doc"], kv(model["doc_control"])),
              PageBreak()]

    # ---------------------------------------------------------------- annexes
    story += section(t["s_request"], kv(model["request"]))
    story += section(t["s_system"], kv(model["system"]))
    story += section(t["s_tool"], kv(model["tool"]),
                     labelled(t["m_method"], table(t["m_method_cols"], model["method"], [210, W - 210])),
                     labelled(t["m_commands"], code(model["commands"])),
                     KeepTogether([h2(t["m_impact"]), para(t["m_impact_text"], st_body)]),
                     KeepTogether([h2(t["m_deviations"])] + ([para(x, st_body) for x in model.get("deviations") or []]
                                                             or [para(t["m_deviations_none"], st_body)])))
    def digests(r):
        return "\n".join([("SHA-256: " if ("md5" in r or "sha1" in r) else "") + r["sha256"]] + [f"{n}: {r[a]}" for a, n in (("md5", "MD5"), ("sha1", "SHA-1")) if a in r])
    def when(r):
        return (f"{r['started_utc']}\nto {r['utc']}" if r.get("started_utc") else r["utc"]).replace("T", "\n", 1)

    def what(r):
        return f"{r['file']}\n{r.get('description', '')}" + (f"\nFrom: {r['source']}" if r.get("source") else "")

    def how(r):
        return r["command"] + (f"\nTool: {r['tool']}" + (f" SHA-256 {r['tool_sha256']}" if r.get("tool_sha256") else "")
                               if r.get("tool") else "")
    acq_rows = [(r.get("exhibit", ""), when(r), what(r), f"{r['bytes']:,}", digests(r), how(r))
                for r in model["acquisition"]]
    acq_extra = [para(model["hash_note"], st_note)] if model.get("hash_note") else []
    story += section(t["s_acq"], table(t["acq_cols"], acq_rows, [38, 70, 138, 40, 151, W - 437], mono=(1, 4, 5), right=(3,)),
                     *acq_extra,
                     Spacer(1, 4), para(model["acq_note"], st_note))
    facts = [labelled(t["f_logline"], code(model["logline"])),
             labelled(t["f_iocs"], table(t["ioc_cols"][:2], model["iocs"], [LBL, W - LBL], mono=(1,)))]
    facts += [labelled(lbl, code(body)) for lbl, body in model["facts"]]
    story += section(t["s_facts"], *facts)
    interp = [para(model["interpretation"], st_body), h2(t["i_alternatives"])]
    interp += bullets(model["alternatives"]) if model["alternatives"] else [para(t["i_alternatives_none"], st_body)]
    if model["note"]:
        interp += [h2(t["i_note"]), para(model["note"], st_body)]
    if model["recommended"]:
        interp += [h2(t["i_recommended"])] + bullets(model["recommended"])
    interp += [h2(t["i_limits"])] + bullets(model["limits"])
    if model["provisions"]:
        interp += [h2(t["i_provisions"]), kv(model["provisions"])] + [para(n, st_note) for n in model["provision_notes"]]
    story += section(t["s_interp"], *interp)
    story += section(t["s_timeline"], table(["UTC", t["evt"]], model["timeline"], [120, W - 120], mono=(0,)))
    disp = Table([[para(k, st_tdb), para(v, st_mono)] for k, v in model["disposition_rows"]] + [[para(t["c_final"], st_tdb), Spacer(1, 30)]],
                 colWidths=[LBL, W - LBL])
    disp.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, -1), lbl_bg)] + grid))
    story += section(t["s_custody"], table(t["c_cols"], model["custody"], [112, 90, 60, 60, 82, W - 404], mono=(0,), blank_rows=4),
                     labelled(t["c_disposition"], disp))
    story += section(t["s_integrity"], code(model["integrity"]))
    story += section(t["s_gloss"], kv(t["gloss"]), Spacer(1, 6), para(t["privacy"], st_body), para(model["privacy_refs"], st_note),
                     KeepTogether([h2(t["s_disclaimer"]), para(t["disclaimer"], st_body), para(t["mitre_notice"], st_note)]))
    who = [t["sig_examiner"], t["sig_reviewer"], t["sig_authoriser"]]
    col = (W - 80) / 3
    sig_data = [[""] + [para(w, st_th) for w in who]]
    filled = {0: model["examiner"], 1: model["role"]}
    for i, lbl in enumerate(t["sig_rows"]):
        sig_data.append([para(lbl, st_tdb), para(filled.get(i, ""), st_td), "", ""])
    sig = Table(sig_data, colWidths=[80, col, col, col], rowHeights=[None, 22, None, 40, 22])
    sig.setStyle(TableStyle([("BACKGROUND", (1, 0), (-1, 0), ink), ("BACKGROUND", (0, 1), (0, -1), lbl_bg)] + grid))
    story += section(t["s_sign"], KeepTogether([para(t["declaration"], st_body), Spacer(1, 4), sig]))
    story += section(t["s_refs"], para(model["references_note"], st_note), Spacer(1, 4),
                     table(t["refs_cols"], model["references"], [W * 0.52, W * 0.48]))

    os.makedirs(os.path.dirname(pdf_path), mode=0o700, exist_ok=True)
    doc = SimpleDocTemplate(pdf_path, pagesize=A4, leftMargin=36, rightMargin=36, topMargin=46, bottomMargin=58,
                            title=f"{model['title']} — {model['report_id']}", author=model["examiner"],
                            subject=model["case_id"], creator=f"CyberShield DFIR {__version__}",
                            keywords=f"{model['tlp']}, {model['case_id']}")
    doc.build(story, canvasmaker=NumberedCanvas)
    return pdf_path


def execute_forensic_action(action, alert_data, cfg=None, base_dir=None):
    """action: 'incident' | 'volatile' (alias 'ram') | 'custody'. Returns the report path.

    Every report gets a SHA-256 sidecar (<report>.sha256, sha256sum format); as root it is also sealed in the vault."""
    cfg = cfg or load_config()
    problem = None if base_dir else evidence_dir_problem(evidence_base(cfg))
    if problem:
        raise RuntimeError(problem)
    old_umask = os.umask(0o077)
    try:
        path = _execute_forensic_action(action, alert_data, cfg, base_dir or evidence_base(cfg))
        LAST_REPORT_NOTES[:] = finish_report(_LAST_MODEL.pop(path), path, cfg)
        for note in LAST_REPORT_NOTES:
            print(note, file=sys.stderr)
        return path
    finally:
        os.umask(old_umask)


REPORT_SEAL_RE = re.compile(r"Report sealed: (\S+) SHA256:([0-9a-f]{64})")


def write_report_digest(path):
    """Writes <path>.sha256 ("<digest>  <name>", checkable with sha256sum -c) and returns the digest.

    The sidecar alone only detects accidental changes: whoever edits the report can rewrite it too. Sealing the
    digest in the HMAC-chained vault (seal_report) is what makes a later edit detectable."""
    digest = sha256_file(path)
    _write_private(path + ".sha256", f"{digest}  {os.path.basename(path)}\n")
    return digest


def seal_report(path, cfg):
    """Root: records the report's SHA-256 in the audit vault. Refuses if the file no longer matches its sidecar."""
    if os.geteuid() != 0:
        return False, f"Sealing needs root. Run: sudo cybershield --seal-report '{path}'"
    if not os.path.isfile(path):
        return False, f"Report not found: {path}"
    digest, name = sha256_file(path), os.path.basename(path)
    side = path + ".sha256"
    if os.path.isfile(side):
        with open(side, "r", encoding="utf-8") as f:
            recorded = f.read().split()[:1]
        if recorded and recorded[0] != digest:
            return False, f"[MISMATCH] {name} changed after it was exported (sidecar {recorded[0][:16]}…, file {digest[:16]}…); not sealed."
    else:
        write_report_digest(path)
    append_tamper_evident_log(cfg, 0.0, "SEALED", "-", f"Report sealed: {sanitize_field(name, 90).replace(' ', '_')} SHA256:{digest}",
                              queue=False)
    return True, f"{name} sealed in the audit vault (SHA-256 {digest})."


def verify_report(path, cfg):
    """Compares a report with its sidecar and with the digests sealed in the vault. Returns (exit_code, message)."""
    if not os.path.isfile(path):
        return 2, f"Report not found: {path}"
    digest, name = sha256_file(path), os.path.basename(path)
    lines = [f"File SHA-256: {digest}"]
    side, code = path + ".sha256", 0
    if os.path.isfile(side):
        with open(side, "r", encoding="utf-8") as f:
            recorded = (f.read().split() or [""])[0]
        ok = recorded == digest
        lines.append(f"Sidecar {os.path.basename(side)}: {'OK' if ok else 'MISMATCH'}")
        code = code if ok else 1
    else:
        lines.append("Sidecar: absent")
    try:
        with open(vault_paths(cfg)["log"], "r", encoding="utf-8") as f:
            seals = [m.groups() for m in REPORT_SEAL_RE.finditer(f.read())]
    except OSError as e:
        lines.append(f"Vault: not readable ({e.strerror}); run with sudo to compare with the sealed digest.")
        return _verify_extras(path, cfg, code, lines)
    mine = [d for n, d in seals if n == name.replace(" ", "_")]
    if not mine:
        lines.append("Vault: this report was never sealed (sudo cybershield --seal-report <file>).")
    elif digest in mine:
        lines.append("Vault: OK, matches the sealed digest. Run 'sudo cybershield --verify' to confirm the vault chain itself.")
    else:
        lines.append(f"Vault: MISMATCH, the report was modified after sealing (sealed {mine[-1][:16]}…).")
        code = 1
    return _verify_extras(path, cfg, code, lines)


def _verify_extras(path, cfg, code, lines):
    """Timestamp, signature and recorded reviews, appended to verify_report's answer."""
    for check in (verify_timestamp, verify_signature):
        ok, extra = check(path, cfg)
        lines += extra
        if ok is False:
            code = max(code, 1)
    records = report_records(cfg, os.path.basename(path))
    if records:
        digest = sha256_file(path)
        for d, by, outcome, note in records.get("reviewed", []):
            same = "this file" if d == digest else "ANOTHER version of this file"
            lines.append(f"Review: {outcome} by {by} ({same})" + (f": {note}" if note else ""))
    return code, "\n".join(lines)
