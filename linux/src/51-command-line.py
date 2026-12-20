

# --------------------------------------------------------------------------- command line

def main(argv=None):
    ap = argparse.ArgumentParser(prog="cybershield", description="CyberShield DFIR (educational) — Linux engine")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--daemon", action="store_true", help="run the detection daemon (root)")
    g.add_argument("--verify", action="store_true", help="verify the audit vault (root)")
    g.add_argument("--list", nargs="?", const=10, type=int, metavar="N", help="list the N most recent alerts (with --all: every detection)")
    g.add_argument("--ack", metavar="REF", help="acknowledge an alert (number from --list or digest prefix; root)")
    g.add_argument("--close", metavar="REF", help="close an alert with --verdict tp|fp|benign|undetermined (root)")
    g.add_argument("--blackbox-verify", action="store_true", help="check the black box (a copy of every log line the "
                   "service read, kept outside /var/log) against the hourly checkpoints in the vault (sudo)")
    g.add_argument("--blackbox-seal", action="store_true", help=argparse.SUPPRESS)
    g.add_argument("--timeline", action="store_true", help="one timeline on a UTC clock: alerts, seals, programs run, logins, "
                   "sudo and self-check failures (--hours, default 24; sudo for the vault and auditd)")
    g.add_argument("--intel", nargs="?", const="status", choices=("status", "on", "off"), help="threat indicators from local "
                   "feeds in /etc/cybershield/intel (.txt lists, STIX 2.1 bundles); nothing is looked up online")
    g.add_argument("--intel-hunt", action="store_true", help="look for the feeds' indicators in the timeline of the last "
                   "--hours (sudo)")
    g.add_argument("--stix-export", metavar="FILE", help="the indicators this computer saw in its alerts as a STIX 2.1 "
                   "bundle with sightings, marked with the configured TLP (--hours, default 30 days; sudo)")
    g.add_argument("--import-logs", metavar="DIR", help="analyse logs copied from another computer (auth.log, syslog, "
                   "kern.log, audit.log, fast.log, also .1 and .gz) with the same rules; the copies are hashed before and "
                   "after and never changed; nothing is queued here")
    g.add_argument("--timeline-csv", metavar="FILE", help="the same timeline as CSV in Timesketch's import format")
    g.add_argument("--install-avml", action="store_true", help=f"download AVML {AVML_VERSION} (Microsoft, MIT) for memory "
                   "images, kept only if its SHA-256 matches the pinned one (sudo)")
    g.add_argument("--volatile", metavar="DIR", help="volatile-state report, most volatile first (network sessions, ARP and "
                   "routes, processes, logs held in memory, logs on disk), into DIR, ideally an external disk (sudo)")
    g.add_argument("--memory-image", metavar="DIR", help="image of the RAM with AVML onto an external disk, as a case: hashed, "
                   "timestamped and sealed at once (sudo)")
    g.add_argument("--custody", metavar="CASE", help="the chain of custody of one case: each exhibit (what, when, from "
                   "where, tool, by whom, SHA-256), its integrity now, every movement and the vault entries (sudo)")
    g.add_argument("--custody-transfer", metavar="CASE", help="copy a case to --to DIR, check every file on arrival and "
                   "record who, when, from where, to where and --purpose in CUSTODY.log and the vault (sudo)")
    g.add_argument("--offline-copy", metavar="DIR", help="copy the vault's chain, its seals and the black box to a disk you "
                   "plug in only for the copy (never the vault's key); the copy's SHA-256 goes into the vault (sudo)")
    g.add_argument("--evidence", metavar="REF", help="the raw records an alert rests on, checked against the SHA-256 sealed in "
                   "its vault entry (alert number from --list or digest; sudo checks the seal)")
    g.add_argument("--close-rule", metavar="RULE", help="close every open alert of one rule with --verdict and --note (root; "
                   "--before TIME limits it to alerts up to then); each is recorded in the vault")
    g.add_argument("--prove-it", nargs="*", metavar="RULE", help="run the harmless lab exercise of every rule (or of these) "
                   "one after the other and record each result in the vault (as your normal user)")
    g.add_argument("--proofs", action="store_true", help="which rules were proven on this computer, and when")
    g.add_argument("--attack-map", nargs="?", const="", metavar="FILE", help="this computer's ATT&CK map: proven here, sensor "
                   "in place, blind; also writes an ATT&CK Navigator layer (sudo, to read the audit rules)")
    g.add_argument("--reopen", metavar="REF", help="reopen a closed alert (root)")
    g.add_argument("--cases", action="store_true", help="alerts grouped into incidents, with their state")
    g.add_argument("--quarantine", metavar="PATH", help="move a suspicious file into the quarantine (root), with --reason")
    g.add_argument("--restore", metavar="QID", help="put a quarantined file back (root), with --reason [--to PATH]")
    g.add_argument("--quarantine-list", action="store_true", help="list the quarantine (root)")
    g.add_argument("--metrics", action="store_true", help="per-rule triage metrics: FP rate, MTTA, MTTR, SLA breaches")
    g.add_argument("--triage", nargs="?", const=1, type=int, metavar="N", help="open the console for the N-th most recent alert")
    g.add_argument("--demo", action="store_true", help="open the console with a sample alert")
    g.add_argument("--block", metavar="IP", help="block a public IP with UFW and record it (root)")
    g.add_argument("--seal-report", metavar="FILE", help="record a report's SHA-256 in the audit vault (root)")
    g.add_argument("--record-acceptance", metavar="WHO", help=argparse.SUPPRESS)  # used by the installer
    g.add_argument("--opensnitch-logging", action="store_true", help="make OpenSnitch log its connection events to syslog (root)")
    g.add_argument("--set-auto-open", metavar="SCORE", help="open the console by itself for alerts >= SCORE (0-10) or 'off' (root)")
    g.add_argument("--verify-report", metavar="FILE", help="check a report: .sha256, vault seal, RFC 3161 token, signature, reviews")
    g.add_argument("--timestamp-report", metavar="FILE", help="get an RFC 3161 timestamp for a report from the configured TSA")
    g.add_argument("--sign-report", metavar="FILE", help="sign a report (detached CMS, .p7s) with --cert and --key")
    g.add_argument("--review-report", metavar="FILE", help="record a peer review of a report in the vault (root), with --outcome")
    g.add_argument("--supplement", metavar="FILE", help="issue a supplementary report for FILE (the original is never changed), with --reason")
    g.add_argument("--reports", action="store_true", help="list the reports and what protects each one (seal, timestamp, signature, reviews)")
    g.add_argument("--report-guide", action="store_true", help="explain each section of a forensic report and how to check it")
    g.add_argument("--coverage", action="store_true", help="MITRE ATT&CK coverage of the installed rules")
    g.add_argument("--top", type=int, metavar="N", help="the N most severe detections (see --hours)")
    g.add_argument("--actors", action="store_true", help="ATT&CK groups/campaigns with similar behaviour (hypotheses, see --hours)")
    g.add_argument("--explain", metavar="RULE", help="teaching card for a rule: what, why, investigation steps, safe lab exercise")
    g.add_argument("--scan", choices=SCAN_MODES, help="scan now: quick (integrity + self-check) or full (+ vault chain, downloads; root)")
    g.add_argument("--dashboard", action="store_true", help="open the dashboard: status, scans, top detections, activities and ATT&CK")
    g.add_argument("--doctor", action="store_true", help="self-check: service, rules, logs, auditd, vault, FIM, heartbeat, clock, disk")
    g.add_argument("--notify", action="store_true", help="show desktop notifications for new alerts")
    g.add_argument("--triage-digest", metavar="DIGEST", help=argparse.SUPPRESS)
    ap.add_argument("--triage-tab", type=int, default=None, help=argparse.SUPPRESS)
    g.add_argument("--version", action="version", version=f"CyberShield DFIR {__version__}")
    g.add_argument("--update-content", nargs="?", const="", metavar="PACK",
                   help="check and apply a signed content pack (rules, playbooks, Academy...): latest release, or a local PACK")
    g.add_argument("--check-content", nargs="?", const="", metavar="PACK", help="like --update-content but only shows what would change")
    g.add_argument("--rollback-content", action="store_true", help="restore the content saved before the last update (root)")
    g.add_argument("--trust-content-key", metavar="FILE.pub", help="trust the Ed25519 key content packs are signed with (root)")
    g.add_argument("--case-studies", action="store_true", help="Academy case studies: recorded incidents to investigate")
    g.add_argument("--replay", metavar="CASE", help="replay a case through the detection engine (nothing written), with the "
                   "investigation explained step by step from its evidence")
    g.add_argument("--academy", nargs="?", const="", metavar="MODULE", help="CyberShield Academy: modules and progress (or one module)")
    g.add_argument("--lesson", metavar="RULE|ALERT", help="full lesson for a rule, or for an alert (--list number or digest): "
                   "applied to its own log line")
    g.add_argument("--glossary", nargs="?", const="", metavar="TERM", help="teaching glossary (all terms, or those matching TERM)")
    g.add_argument("--lab", nargs="?", const="", metavar="RULE", help="guided lab exercise for a rule (no RULE: list them); run as your user")
    g.add_argument("--lab-record", metavar="SPEC", help=argparse.SUPPRESS)  # used by --lab through sudo
    g.add_argument("--except", dest="except_rule", metavar="RULE", help="add a time-limited exception (root): with --match, --reason, --days")
    g.add_argument("--unexcept", metavar="EXC-ID", help="end an exception now (root), with --reason")
    g.add_argument("--exceptions", action="store_true", help="list detection exceptions (active, expired, removed)")
    g.add_argument("--playbook", metavar="ALERT|RULE", help="response playbook for an alert (--list number or digest) or a rule; "
                   "with --step N --result: record a step (root)")
    g.add_argument("--controls", nargs="?", const="", metavar="CTL-ID", help="control self-assessment of this computer (risk): "
                   "evidence, why each control matters, how to fix; run without sudo for the desktop settings")
    g.add_argument("--set-evidence-dir", metavar="FOLDER", help="root: where reports and evidence are written (for example "
                   "inside a VeraCrypt volume; refused while it is not mounted); 'default' restores ~/Desktop/evidence")
    g.add_argument("--archive-evidence", metavar="FOLDER", help="root: tar archive of an evidence folder, compared with the "
                   "original, SHA-256 sidecar and digest sealed in the vault (the original is not touched); --to sets where")
    g.add_argument("--risks", nargs="?", const="", metavar="RSK-ID", help="risk register: six scenarios for a home computer, "
                   "likelihood and impact before and after the controls, raised by queued alerts; with RSK-ID: the scenario with "
                   "the questions a risk professional asks, answered from this computer")
    g.add_argument("--risk-centre", nargs="?", const="", metavar="RSK-ID", help="risk centre: heat map, key risk indicators, "
                   "treatment plan (text; the dashboard shows it as tabs)")
    g.add_argument("--risk-centre-gui", nargs="?", const="", metavar="RSK-ID", help="open the dashboard with the risk centre "
                   "(at that scenario)")
    g.add_argument("--doctor-daily", action="store_true", help=argparse.SUPPRESS)
    g.add_argument("--bia", action="store_true", help="business impact analysis: MTPD, RTO, RPO and MBCO of what you depend on, "
                   "what you can achieve today and the continuity gaps (ISO 22301:2019 8.2.2)")
    g.add_argument("--bia-set", metavar="AST-ID", help="record your BIA values for an asset: --rto --rpo --mtpd --achieved-rto "
                   "--achieved-rpo (hours) --mbco TEXT")
    g.add_argument("--gap-analysis", nargs="?", const="ALL", choices=("ALL",) + tuple(GAP_FRAMEWORKS), help="the controls in place "
                   "against CIS Controls, ISO/IEC 27001 Annex A and NIST CSF 2.0 items, plus continuity and process gaps")
    g.add_argument("--fair", nargs="?", const="", metavar="RSK-ID", help="risk in euros (FAIR, Monte Carlo): expected yearly loss "
                   "and a bad year per scenario, and what each control is worth")
    g.add_argument("--fair-set", metavar="RSK-ID", help="your own estimate for a scenario: --lef MIN,ML,MAX (events a year) "
                   "--loss MIN,ML,MAX (euros per event), or --reset")
    g.add_argument("--host-analyse", nargs="?", const="quick", choices=("quick", "deep"), help="analyse this computer: "
                   "pending security updates, services reachable from the network, SSH, Secure Boot, firmware, software "
                   "outside APT, controls not passing; each finding with a step-by-step fix, check and undo (--about ID); "
                   "deep arrives in v5.7")
    g.add_argument("--host-review", nargs="+", metavar="FILE", help="review scripts or configuration files: fixed patterns "
                   "and, with the assistant, the model's proposals that quote a real line (the AI proposes, a tool confirms)")
    g.add_argument("--detection-health", action="store_true", help="what CyberShield can and cannot see here: the logs "
                   "the rules read, ATT&CK tactics with no rule, kinds of evidence no sensor collects")
    g.add_argument("--log-origin", nargs="?", const=24, type=int, metavar="HOURS",
                   help="who really wrote the log lines that claim a system program, over the last HOURS (default 24)")
    g.add_argument("--log-review", action="store_true", help="the rare recent log lines that no rule caught (auth.log, "
                   "syslog, kern.log); with the assistant, the model's proposals that quote a real line become AI leads")
    g.add_argument("--host-accept", nargs="+", metavar="FILE", help="programs you trust that no package manager knows: "
                   "their SHA-256 is kept and the analysis warns again if one changes (--forget to undo)")
    g.add_argument("--alerts-ask", metavar="QUESTION", help="a question about the alerts in your words (what happened last "
                   "night?): the local model only writes the filter, the program checks it and searches")
    g.add_argument("--summary", nargs="?", const="yesterday", metavar="DAY",
                   help="daily summary of the detections: yesterday (default), today or YYYY-MM-DD (local time)")
    g.add_argument("--summary-notify", action="store_true", help=argparse.SUPPRESS)
    g.add_argument("--leads", action="store_true", help="the review leads, their status and how often the model was right")
    g.add_argument("--lead-confirm", metavar="L-ID", help="you checked the lead and it is a real problem (--note why)")
    g.add_argument("--lead-reject", metavar="L-ID", help="you checked the lead and it is not a problem (--note why)")
    g.add_argument("--desktop-icon", nargs="?", const="add", choices=("add", "remove"), help="put the CyberShield icon on "
                   "your desktop (opens the dashboard); 'remove' takes it away")
    g.add_argument("--host-gui", action="store_true", help="open the dashboard with the Host & Exposure window")
    g.add_argument("--cite", metavar="ID", help="the standards and laws behind a rule, control, scenario, explanation or "
                   "playbook: provision, what it means for you (--framing), why it is cited and how CyberShield applies it")
    g.add_argument("--framing", choices=sorted(FRAMINGS), help="who you are, for citations: home (default), business or nis2")
    g.add_argument("--findings", action="store_true", help="controls not passing and open alerts as findings with their "
                   "citations (--json for one JSON object per line)")
    g.add_argument("--commands", action="store_true", help="list the subcommands (cybershield risk fair = cybershield --fair)")
    g.add_argument("--assistant-setup", action="store_true", help="set up the local assistant: --server PATH-TO-llama-server "
                   "--model FILE.gguf [--threads N]; records the model's SHA-256 and starts a user service on 127.0.0.1")
    g.add_argument("--assistant-status", action="store_true", help="is the local assistant ready, and with which model")
    g.add_argument("--assistant-harden", action="store_true", help="root: run the local model as a sandboxed system service "
                   "(network to localhost only) that checks the SHA-256 of the model and of llama-server before it starts")
    g.add_argument("--assistant-verify", action="store_true", help="the model and llama-server match the SHA-256 "
                   "recorded when hardened (the service runs this before every start)")
    g.add_argument("--session-story", metavar="SES", help="what one login session did: its commands, phases and speed by fixed "
                   "rules, then a short account by the local model whose every sentence cites the commands (sudo)")
    ap.add_argument("--session-start", default="today", help="with --session-story: from when (ausearch -ts: today, "
                    "recent = 10 minutes, boot, yesterday, this-week)")
    g.add_argument("--report-coverage", metavar="FILE", help="read a threat report (text) and show which of its ATT&CK "
                   "techniques this computer's rules would see; the model proposes, each with a quote the program checks")
    g.add_argument("--assistant-redteam", action="store_true", help="attack your own assistant with prompt injections hidden "
                   "in log lines and files, and report what they changed (takes a few minutes on the CPU)")
    g.add_argument("--ask", metavar="QUESTION", help="ask the local assistant; answers only from CyberShield's own data "
                   "(--about RSK-ID|CTL-ID|TP-ID|alert digest, --tutor to give your hypothesis first)")
    g.add_argument("--assistant-eval", nargs="?", const=20, type=int, metavar="N", help="how often the assistant agrees with "
                   "your verdicts on N alerts you already closed (nothing is changed)")
    g.add_argument("--insurance", action="store_true", help="insurance readiness: what cyber and home contents insurers ask, "
                   "answered from this computer")
    g.add_argument("--third-parties", action="store_true", help="the services you depend on (e-mail, cloud, bank, code hosting, "
                   "ISP, password manager): if they are down or compromised, and your gaps")
    g.add_argument("--third-party-set", metavar="TP-ID", help="answer for a third party: --used --mfa --recovery --copy --fallback "
                   "(yes|partly|no|n/a)")
    g.add_argument("--risk-standards", action="store_true", help="each step of the risk process with the clause and item of "
                   "ISO 31000, ISO/IEC 27001, ISO/IEC 27005, NIST SP 800-30 and NIST CSF 2.0 behind it, and where CyberShield does it")
    g.add_argument("--risk-report", nargs="?", const="", metavar="FILE", help="risk report in PDF for whoever decides: summary, "
                   "heat map, register, treatment plan, indicators, controls with evidence (default: the evidence folder)")
    g.add_argument("--treat", metavar="RSK-ID", help="record a treatment decision: --option mitigate|transfer|accept|avoid "
                   "--owner NAME --reason TEXT [--due YYYY-MM-DD] [--days N: review of an accepted risk]")
    g.add_argument("--appetite", choices=RISK_APPETITES, help="the highest residual risk level you accept (default Medium)")
    g.add_argument("--privacy-scan", action="store_true", help="personal data outside encryption and where it leaks (Trash, "
                   "thumbnails, swap, program history); read-only")
    g.add_argument("--risk-profile", action="store_true", help="answer the questions only you can (offline backup, restore "
                   "tested, two-factor sign-in, incident contacts); stored in your home folder")
    g.add_argument("--learn-level", choices=LEARN_LEVELS + ("auto",), help="your Learn level: which questions you see and how much "
                   "of each step is shown (auto: from the cases you close with a note)")
    g.add_argument("--think-first", choices=("on", "off"), help="hide each answer in the triage console's Learn tab until you "
                   "ask for it (retrieval practice; nothing is scored)")
    g.add_argument("--maintenance", metavar="MINUTES", type=int, help="root: declare a maintenance window (1-240 min, 0 closes it) "
                   "with --reason; detections it explains are recorded and marked, not queued")
    g.add_argument("--seal", action="store_true", help="root: seal the audit vault now (count and last digest), copied to the "
                   "evidence and mirror folders; cybershield --verify then proves nothing before it was removed or rewritten")
    g.add_argument("--decoys", action="store_true", help="root: the decoy files (honeytokens), whether each is intact and "
                   "watched, and whether anything read it")
    g.add_argument("--changes", action="store_true", help="root: what changed since the last snapshot (accounts, privileged "
                   "groups, sudo rules, SUID programs, autostart, exposed ports, packages, persistence files), each with what explains it")
    g.add_argument("--explained", action="store_true", help="detections marked as explained (package, installer or maintenance "
                   "window), with why and how to check it yourself (see --hours; default 30 days)")
    g.add_argument("--disclaimer", action="store_true", help="show the disclaimer (English and Portuguese)")
    ap.add_argument("--verdict", choices=sorted(VERDICTS), help="verdict for --close")
    ap.add_argument("--import-out", metavar="DIR", help="with --import-logs: where to write the results folder")
    ap.add_argument("--purpose", metavar="TEXT", help="with --custody-transfer: why the evidence moves (recorded)")
    ap.add_argument("--approved-by", metavar="WHO", help="with --pcap: who approved recording the traffic (recorded as an "
                    "exhibit, in the report and in the vault)")
    ap.add_argument("--approval-ref", metavar="REF", help="with --pcap: where the approval can be checked (ticket, e-mail, "
                    "note; 'own lab' on your own machine)")
    ap.add_argument("--pcap", metavar="SECONDS", type=int, default=0, help="with --volatile: also record the traffic for "
                    f"SECONDS (1 to {PCAP_MAX_SECONDS}), headers only; needs --approved-by and --approval-ref (NIST SP 800-86 §6.3.1)")
    ap.add_argument("--allow-same-disk", action="store_true", help="with --memory-image: accept writing the image onto the computer's own disk")
    ap.add_argument("--note", default="", help="analyst note for --ack/--close/--reopen, or the comment of --review-report")
    ap.add_argument("--all", action="store_true", help="with --list: every detection in the SIEM export, also below the threshold; with --timeline: also the "
                    "commands each program started")
    ap.add_argument("--hours", type=float, default=24, help="with --top / --actors: how many hours back (default 24)")
    ap.add_argument("--cert", metavar="PEM", help="with --sign-report: the examiner's certificate")
    ap.add_argument("--key", metavar="PEM", help="with --sign-report: the examiner's private key (stays on this host)")
    ap.add_argument("--outcome", choices=REVIEW_OUTCOMES, help="with --review-report")
    ap.add_argument("--yes", action="store_true", help="with --lab: start without asking")
    ap.add_argument("--to", metavar="PATH", help="with --restore: where to put the file instead of its original path; with --archive-evidence: "
                    "the folder for the archive (default: the evidence folder's Archives); with --custody-transfer: "
                    "where the case is copied")
    ap.add_argument("--step", type=int, help="with --playbook: the step number to record")
    ap.add_argument("--result", choices=STEP_RESULTS, help="with --playbook --step: done, skipped or not-applicable")
    ap.add_argument("--match", default="", help="with --except: text of the log line that identifies the false positive")
    ap.add_argument("--days", type=int, default=None, help=f"with --except: days until it expires (1-{EXCEPTION_MAX_DAYS}, default "
                    f"{EXCEPTION_DEFAULT_DAYS}); with --treat --option accept: days until the acceptance is reviewed (default 180)")
    ap.add_argument("--reason", default="", help="why: with --supplement, --except, --unexcept or --maintenance")
    ap.add_argument("--level", choices=LEARN_LEVELS, help="with --lesson: show the questions and steps of this level")
    for flag in ("rto", "rpo", "mtpd", "achieved-rto", "achieved-rpo"):
        ap.add_argument(f"--{flag}", type=float, default=None, help=f"with --bia-set: {flag.replace('-', ' ')} in hours")
    ap.add_argument("--mbco", default=None, help="with --bia-set: the minimum that must work first")
    ap.add_argument("--closed", action="store_true", help="with --list: also show closed alerts")
    ap.add_argument("--network", action="store_true", help="with --prove-it: also the exercises that contact the internet")
    ap.add_argument("--forget", action="store_true", help="with --host-accept: forget the files instead")
    ap.add_argument("--json", action="store_true", help="with --findings: one JSON object per line; with --host-analyse: the report as JSON")
    ap.add_argument("--server", default=None, help="with --assistant-setup: path to llama.cpp's llama-server")
    ap.add_argument("--model", default=None, help="with --assistant-setup: path to the .gguf model file")
    ap.add_argument("--threads", type=int, default=None, help="with --assistant-setup: CPU threads for the model")
    ap.add_argument("--about", default=None, help="with --ask: RSK-ID, CTL-ID, TP-ID or 8+ characters of an alert digest")
    ap.add_argument("--tutor", action="store_true", help="with --ask: you write your hypothesis first, the assistant compares")
    ap.add_argument("--lef", default=None, help="with --fair-set: events a year as MIN,MOST-LIKELY,MAX")
    ap.add_argument("--loss", default=None, help="with --fair-set: euros per event as MIN,MOST-LIKELY,MAX")
    ap.add_argument("--reset", action="store_true", help="with --fair-set: back to CyberShield's starting values")
    for k in ("used", "mfa", "recovery", "copy", "fallback"):
        ap.add_argument(f"--{k}", default=None, choices=THIRD_PARTY_ANSWERS, help=f"with --third-party-set: {k}")
    ap.add_argument("--before", default=None, help="with --close-rule: only alerts up to this UTC time (2026-12-10T12:00:00Z)")
    ap.add_argument("--deep", action="store_true", help="with --decoys: hash the decoys' content (those reads are recorded as "
                    "explained, EXP-DECOY-SELF)")
    ap.add_argument("--option", choices=TREATMENT_OPTIONS, help="with --treat: the treatment")
    ap.add_argument("--owner", default="", help="with --treat: who owns the risk")
    ap.add_argument("--due", default=None, help="with --treat: date the treatment is due (YYYY-MM-DD)")
    ap.add_argument("--activity", metavar="ACT-ID", help="with --actors: only this activity (ids are shown by --actors)")
    ap.add_argument("--layer", metavar="FILE", help="with --actors: also write the activity's ATT&CK Navigator layer (JSON)")
    a = ap.parse_args(expand_subcommand(sys.argv[1:] if argv is None else argv))
    cfg = load_config()

    if a.daemon:
        return run_daemon(cfg)
    if a.verify:
        return verify_vault(cfg=cfg)
    if a.notify:
        return run_notifier(cfg)
    if a.triage_digest:
        try:
            al = find_alert(cfg, a.triage_digest)
        except OSError as e:
            print(f"Cannot read the alert queue: {e}", file=sys.stderr)
            return 1
        if not al:
            print("Alert not found in the queue.", file=sys.stderr)
            return 1
        return launch_triage_gui(al, cfg, a.triage_tab)
    if a.blackbox_seal:
        if os.geteuid() != 0:
            print("Run with sudo.", file=sys.stderr)
            return 1
        done = blackbox_seal(cfg)
        print(", ".join(f"{k} {v}" for k, v in done.items()))
        return 1 if done["failed"] else 0
    if a.intel or a.intel_hunt:
        if a.intel in ("on", "off"):
            ok, msg = set_intel(cfg, a.intel == "on")
            print(msg, file=sys.stdout if ok else sys.stderr)
            return 0 if ok else 1
        lines = intel_hunt(cfg, a.hours) if a.intel_hunt else intel_status(cfg)
        print("\n".join(lines))
        return 0
    if a.stix_export:
        ok, msg = stix_export(cfg, os.path.abspath(a.stix_export), a.hours if a.hours != 24 else 24 * 30)
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.import_logs:
        ok, lines = import_logs(cfg, a.import_logs, a.import_out)
        print("\n".join(lines), file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.timeline or a.timeline_csv:
        rows, notes = unified_timeline(cfg, a.hours)
        if a.timeline_csv:
            n = write_timeline_csv(rows, os.path.abspath(a.timeline_csv))
            print(f"{n} row(s) written to {a.timeline_csv} (Timesketch CSV: message, datetime, timestamp_desc).")
        else:
            print(timeline_text(rows, notes, a.hours, detail=a.all))
        return 0
    if a.custody or a.custody_transfer:
        if os.geteuid() != 0:
            print("Run with sudo: cases are readable only by root.", file=sys.stderr)
            return 1
        if a.custody:
            code, text = custody_text(cfg, a.custody)
            print(text, file=sys.stdout if code == 0 else sys.stderr)
            return code
        if not a.to:
            print("Add --to DIR (where the case is copied) and --purpose \"why\".", file=sys.stderr)
            return 1
        ok, lines = custody_transfer(cfg, a.custody_transfer, a.to, a.purpose)
        print("\n".join(lines), file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.volatile:
        if os.geteuid() != 0:
            print("Run with sudo: several steps (firewall, kernel ring buffer, open files, packet capture) need root.",
                  file=sys.stderr)
            return 1
        ok, lines = volatile_cli(cfg, os.path.abspath(a.volatile), a.pcap, approved_by=a.approved_by or "",
                                 approval_ref=a.approval_ref or "")
        print("\n".join(lines), file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.install_avml or a.memory_image:
        if os.geteuid() != 0:
            print("Run with sudo.", file=sys.stderr)
            return 1
        if a.install_avml:
            ok, msg = install_avml()
            print(msg, file=sys.stdout if ok else sys.stderr)
            return 0 if ok else 1
        ok, lines = memory_image(cfg, os.path.abspath(a.memory_image), allow_same_disk=a.allow_same_disk)
        print("\n".join(lines), file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.offline_copy:
        if os.geteuid() != 0:
            print("Run with sudo.", file=sys.stderr)
            return 1
        ok, lines = offline_copy(cfg, a.offline_copy)
        print("\n".join(lines), file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.blackbox_verify:
        ok, lines = blackbox_verify(cfg)
        print("\n".join(["BLACK BOX — every log line the service read, checked against the vault"] + lines), file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.evidence:
        ok, msg = alert_evidence_text(cfg, a.evidence)
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 2
    if a.close_rule:
        ok, msg = close_rule_alerts(cfg, a.close_rule, a.verdict, a.note, a.before)
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    for action in TRIAGE_ACTIONS:
        ref = getattr(a, action)
        if ref:
            ok, msg = triage_alert(cfg, ref, action, a.verdict, a.note)
            print(msg, file=sys.stdout if ok else sys.stderr)
            return 0 if ok else 1
    if a.cases or a.metrics:
        try:
            print(cases_report(cfg) if a.cases else metrics_report(cfg))
        except PermissionError:
            print("No access to the alert queue. Ask an administrator to add you to the 'cybershield' group.", file=sys.stderr)
            return 1
        return 0
    if a.list is not None and a.all:
        try:
            print(all_detections_report(cfg, a.list))
        except PermissionError:
            print("No access to the SIEM export. Ask an administrator to add you to the 'cybershield' group.", file=sys.stderr)
            return 1
        return 0
    if a.opensnitch_logging:
        ok, msg = enable_opensnitch_logging()
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.set_auto_open is not None:
        ok, msg = set_auto_open(cfg, a.set_auto_open)
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.record_acceptance:
        ok, msg = record_acceptance(cfg, a.record_acceptance)
        print(msg)
        return 0 if ok else 1
    if a.coverage:
        print(coverage_report())
        return 0
    if a.top is not None:
        print(top_report(cfg, a.top, a.hours))
        return 0
    if a.actors:
        print(actors_report(cfg, a.hours, activity=a.activity))
        if a.layer:
            ok, msg = write_activity_layer(cfg, os.path.abspath(a.layer), a.hours, a.activity)
            print("\n" + msg, file=sys.stdout if ok else sys.stderr)
            return 0 if ok else 1
        return 0
    if a.explain:
        print(explain_rule(a.explain.strip(), juris=jurisdiction(cfg)))
        return 0
    if a.scan:
        code, text = run_scan(cfg, a.scan)
        print(text)
        return code
    if a.dashboard:
        return launch_dashboard(cfg)
    if a.risk_centre_gui is not None:
        return launch_dashboard(cfg, focus_risk=a.risk_centre_gui)
    if a.doctor:
        text, code = doctor_report(doctor(cfg))
        print(text)
        return code
    if a.seal_report:
        ok, msg = seal_report(os.path.abspath(a.seal_report), cfg)
        print(msg)
        return 0 if ok else 1
    if a.verify_report:
        code, msg = verify_report(os.path.abspath(a.verify_report), cfg)
        print(msg)
        return code
    if a.timestamp_report or a.sign_report or a.review_report or a.supplement:
        if a.timestamp_report:
            ok, msg = timestamp_report(os.path.abspath(a.timestamp_report), cfg)
        elif a.sign_report:
            ok, msg = sign_report(os.path.abspath(a.sign_report), a.cert, a.key, cfg)
        elif a.review_report:
            ok, msg = (review_report(os.path.abspath(a.review_report), cfg, a.outcome, a.note) if a.outcome
                       else (False, f"Give the outcome: --outcome {'|'.join(REVIEW_OUTCOMES)}"))
        else:
            ok, msg = supplementary_report(os.path.abspath(a.supplement), cfg, a.reason)
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.reports:
        print(reports_overview(cfg))
        return 0
    if a.disclaimer:
        print(disclaimer_text())
        return 0
    if a.except_rule or a.unexcept:
        ok, msg = (add_exception(cfg, a.except_rule, a.match, a.reason, a.days or EXCEPTION_DEFAULT_DAYS) if a.except_rule
                   else remove_exception(cfg, a.unexcept, a.reason))
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.exceptions:
        print(exceptions_report(cfg))
        return 0
    if a.playbook:
        if a.step is not None or a.result:
            ok, msg = record_response(cfg, a.playbook, a.step, a.result, a.note)
            print(msg, file=sys.stdout if ok else sys.stderr)
            return 0 if ok else 1
        if re.fullmatch(r"cs-[a-z]{3}-\d{3}", a.playbook):
            print(playbook_text(a.playbook))
            return 0
        alert, err = resolve_alert(cfg, a.playbook)
        if err:
            print(err, file=sys.stderr)
            return 1
        print(playbook_text(alert, cfg))
        return 0
    if a.glossary is not None:
        print(glossary_text(a.glossary, jurisdiction(cfg)))
        return 0
    if a.update_content is not None or a.check_content is not None:
        src = a.update_content if a.update_content is not None else a.check_content
        return update_content(cfg, src or None, apply=a.update_content is not None, assume_yes=a.yes)
    if a.rollback_content:
        return rollback_content(cfg)
    if a.trust_content_key:
        return trust_content_key(cfg, a.trust_content_key)
    if a.quarantine or a.restore:
        ok, msg = (quarantine_file(cfg, a.quarantine, a.reason) if a.quarantine else restore_file(cfg, a.restore, a.reason, a.to))
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.quarantine_list:
        print(quarantine_list())
        return 0
    if a.case_studies:
        print(cases_text())
        return 0
    if a.replay:
        return replay_case(a.replay)
    if a.academy is not None:
        print(academy_text(a.academy or None))
        return 0
    if a.controls is not None:
        results = assess_controls()
        _keep_tests(results)
        print(controls_text(results, jurisdiction(cfg), a.controls or None))
        return 0
    if a.doctor_daily:                                # the daily timer: every layer not OK becomes an alert (cs-lin-040)
        wait_for_service()
        results = doctor(cfg)
        lines = doctor_health_lines(results)
        if lines:
            try:
                os.makedirs(os.path.dirname(HEALTH_LOG), exist_ok=True)
                _append_private(HEALTH_LOG, "\n".join(lines) + "\n", 0o640)
            except OSError as e:
                warn(f"daily check: {e}")
        print(doctor_report(results))
        return 0
    if a.bia:
        print(bia_text(bia_rows()))
        return 0
    if a.bia_set:
        ok, msg = set_bia(a.bia_set, {"rto_h": a.rto, "rpo_h": a.rpo, "mtpd_h": a.mtpd, "achieved_rto_h": a.achieved_rto,
                                      "achieved_rpo_h": a.achieved_rpo, "mbco": a.mbco})
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.host_analyse:
        rep_ = host_analysis()
        if a.about:
            print(host_text(rep_, a.about))
            return 0
        try:
            path, digest = save_host_report(rep_)
        except OSError:
            path, digest = "", ""
        if a.json:
            print(json.dumps(rep_, ensure_ascii=False))
            return 0
        print(host_text(rep_))
        if path:
            print(f"\nSaved: {path} (sha256 {digest[:16]}…)")
        if a.host_analyse == "deep":
            lines, _ = lynis_analysis(save=os.geteuid() == 0)
            print("\n" + "\n".join(lines))
        return 0
    if a.desktop_icon:
        ok, msg = desktop_icon(a.desktop_icon == "remove")
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.host_accept:
        print("\n".join(host_accept(a.host_accept, a.forget)))
        return 0
    if a.host_review:
        has_ai = bool(load_assistant_config().get("model"))
        if has_ai:
            print("Reviewing with fixed patterns and the local model (usually 5-30 s a file on the CPU)…", file=sys.stderr)
        leads, notes = review_paths(a.host_review, progress=(lambda m: print("  " + m, file=sys.stderr, flush=True)) if has_ai else None)
        record_leads(leads)
        print(leads_text(leads, notes))
        return 0
    if a.detection_health:
        print(detection_health_text(detection_health()))
        return 0
    if a.alerts_ask:
        if load_assistant_config().get("model"):
            print("The local model reads the question (a few seconds to a minute on the CPU)…", file=sys.stderr)
        print(ask_alerts_text(a.alerts_ask, *ask_alerts(cfg, a.alerts_ask)))
        return 0
    if a.summary:
        day = None
        if a.summary == "today":
            day = _local_now().date()
        elif a.summary != "yesterday":
            try:
                day = datetime.strptime(a.summary, "%Y-%m-%d").date()
            except ValueError:
                print("Give a day as yesterday, today or YYYY-MM-DD.", file=sys.stderr)
                return 2
        print(daily_summary_text(daily_summary(cfg, day=day)))
        return 0
    if a.summary_notify:
        return summary_notify(cfg)
    if a.log_origin is not None:
        print(journal_origin_text(*journal_origin_summary(a.log_origin)))
        return 0
    if a.log_review:
        if load_assistant_config().get("model"):
            print("Reading the logs, then the local model reviews the rare lines (usually 10-60 s on the CPU)…", file=sys.stderr)
        leads, notes, rare = review_logs()
        record_leads(leads)
        print(logs_review_text(leads, notes, rare))
        return 0
    if a.leads:
        print(leads_text(load_leads()))
        return 0
    if a.lead_confirm or a.lead_reject:
        ok, msg = decide_lead(a.lead_confirm or a.lead_reject, "confirmed" if a.lead_confirm else "rejected", a.note or "")
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.host_gui:
        return launch_dashboard(cfg, focus_host=True)
    if a.cite:
        ok, text = cite_text(a.cite, jurisdiction(cfg))
        print(text, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.framing:
        ok, msg = set_framing(a.framing)
        print(msg)
        return 0 if ok else 1
    if a.commands:
        print(subcommands_text())
        return 0
    if a.findings:
        items = findings(cfg)
        if a.json:
            for f in items:
                print(json.dumps(f, ensure_ascii=False))
        else:
            print(f"FINDINGS ({len(items)}): controls not passing and open alerts. Details and citations: cybershield cite ID")
            for f in items:
                print(f"  [{f['kind']:<7}] {f['id']:<18} {str(f['status']):<8} {f['title'][:70]}")
                for c in f["citations"][:3]:
                    print(f"      {c['label']} — for you: {c['applicability']}")
            print("\n" + NOT_COMPLIANCE)
        return 0
    if a.assistant_setup:
        ok, lines = assistant_setup(a.model, a.server, a.threads)
        print("\n".join(lines), file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.assistant_harden:
        ok, lines = assistant_harden()
        print("\n".join(lines), file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.assistant_verify:
        ok, lines = assistant_verify()
        print("\n".join(lines), file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.session_story:
        print(session_story_text(*session_story(a.session_story, start=a.session_start)))
        return 0
    if a.report_coverage:
        try:
            with open(a.report_coverage, "r", encoding="utf-8", errors="replace") as f:
                body = f.read(400_000)
        except OSError as e:
            print(f"Cannot read {a.report_coverage}: {e}", file=sys.stderr)
            return 1
        print(report_coverage_text(*report_coverage(body), source=os.path.basename(a.report_coverage)))
        return 0
    if a.assistant_redteam:
        ok, text = assistant_redteam_text(*assistant_redteam())
        print(text, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.assistant_status:
        ok, msg = assistant_status()
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.ask:
        hyp = None
        if a.tutor:
            try:
                hyp = input("Your hypothesis first (what do you think happened, and why?): ").strip()
            except EOFError:
                hyp = ""
            if len(hyp) < 10:
                print("Tutor mode needs your hypothesis (at least a sentence).", file=sys.stderr)
                return 1
        print("Asking the local model (this computer only; it can take a minute on the CPU)…", file=sys.stderr)
        ok, text, _ = ask_assistant(cfg, a.ask, a.about, hyp)
        print(text, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.assistant_eval is not None:
        ok, text = assistant_eval(cfg, a.assistant_eval)
        print(text, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.fair is not None:
        results = assess_controls()
        print(fair_text(results, risk_register(results, detections_by_rule(cfg)), load_risk_profile(), a.fair or None))
        return 0
    if a.fair_set:
        ok, msg = set_fair(a.fair_set, a.lef, a.loss, a.reset)
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.insurance:
        print(insurance_text(assess_controls()))
        return 0
    if a.third_parties:
        print(third_parties_text())
        return 0
    if a.third_party_set:
        ok, msg = set_third_party(a.third_party_set, {k: getattr(a, k) for k in ("used", "mfa", "recovery", "copy", "fallback")})
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.gap_analysis:
        results = assess_controls()
        print(gap_text(results, a.gap_analysis, risk_register(results, detections_by_rule(cfg)), load_risk_profile(), cfg))
        return 0
    if a.risk_standards:
        print(risk_standards_text())
        return 0
    if a.risk_report is not None:
        ok, msg = export_risk_report(cfg, os.path.abspath(a.risk_report) if a.risk_report else None)
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.treat:
        ok, msg = set_treatment(a.treat, a.option, a.owner, a.reason, a.due, a.days or 180)
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.appetite:
        ok, msg = set_appetite(a.appetite)
        print(msg)
        return 0 if ok else 1
    if a.risk_centre is not None:
        results = assess_controls()
        rows = risk_register(results, detections_by_rule(cfg))
        _keep_tests(results, rows)
        print(risk_overview_text(cfg, results, rows, load_risk_profile()) if not a.risk_centre
              else risk_detail_text(a.risk_centre, cfg, results, rows, load_risk_profile()))
        return 0
    if a.risk_profile:
        return risk_profile_interactive()
    if a.privacy_scan:
        print(privacy_text(privacy_scan()))
        return 0
    if a.learn_level or a.think_first:
        ok, msg = set_learn_setting("level", a.learn_level) if a.learn_level else set_learn_setting("think", a.think_first)
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.maintenance is not None:
        ok, msg = end_maintenance(cfg) if a.maintenance == 0 else set_maintenance(cfg, a.maintenance, a.reason)
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.seal:
        if os.geteuid() != 0:
            print("Sealing reads the root-only vault: sudo cybershield --seal", file=sys.stderr)
            return 1
        seal = write_seal(cfg)
        if not seal:
            print("The vault is empty: nothing to seal.")
            return 0
        print(f"[OK] Vault sealed: {seal['count']} entries, last of {seal['last_entry_time']}, digest {seal['last_digest'][:16]}..., "
              f"fingerprint {seal['fingerprint']}\nCopies: " + ", ".join(seal_paths(cfg)) +
              "\nKeep a copy off this computer: write the fingerprint down or send it to yourself, and/or let the Wazuh agent "
              "ship the seals to the manager (integrations/wazuh/agent-localfile-linux.xml). Someone with root here can change "
              "every local copy, never the ones elsewhere.")
        return 0
    if a.decoys:
        if os.geteuid() != 0:
            print("The decoy list is root-only: sudo cybershield --decoys", file=sys.stderr)
            return 1
        print(decoys_text(decoys_status(cfg, deep=a.deep)))
        return 0
    if a.changes:
        if os.geteuid() != 0:
            print("Comparing snapshots reads root-only files: sudo cybershield --changes", file=sys.stderr)
            return 1
        prev, explained = run_drift(cfg)
        print(changes_text(prev, explained))
        return 0
    if a.explained:
        print(explained_report(cfg, a.hours if a.hours != 24 else 24 * 30))
        return 0
    if a.risks is not None:
        results = assess_controls()
        rows = risk_register(results, detections_by_rule(cfg))
        _keep_tests(results, rows)
        print(risk_text(rows, results) if not a.risks else risk_detail_text(a.risks, cfg, results, rows, load_risk_profile()))
        return 0
    if a.set_evidence_dir is not None or a.archive_evidence:
        ok, msg = (set_evidence_dir(cfg, a.set_evidence_dir) if a.set_evidence_dir is not None
                   else archive_evidence(cfg, a.archive_evidence, a.to))
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.lesson:
        alert = None
        rid = a.lesson
        if not re.fullmatch(r"cs-[a-z]{3}-\d{3}", a.lesson):
            alert, err = resolve_alert(cfg, a.lesson)
            if err:
                print(err, file=sys.stderr)
                return 1
            rid = alert.get("id", "")
        text = lesson_text(rid, jurisdiction(cfg), alert=alert, level=a.level, cfg=cfg)
        print(text)
        if not text.startswith("No rule"):
            mark_progress(rid, "read", utc_stamp())
        return 0
    if a.prove_it is not None:
        return prove_it(cfg, a.prove_it, a.network, a.yes)
    if a.proofs:
        print(proofs_text(cfg))
        return 0
    if a.attack_map is not None:
        try:
            rows, path = write_attack_map(cfg, a.attack_map or None)
        except OSError as e:
            print(f"Cannot write the map: {e}", file=sys.stderr)
            return 1
        print(attack_map_text(rows, path))
        return 0
    if a.lab is not None:
        return run_lab(a.lab, cfg, a.yes) if a.lab else (print(lab_list()) or 0)
    if a.lab_record:
        ok, msg = lab_record(cfg, a.lab_record)
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if a.report_guide:
        print(report_guide_text())
        return 0
    if a.block:
        ok, msg = block_ip_safely(a.block, cfg)
        print(msg)
        return 0 if ok else 1
    if a.list is not None or a.triage is not None:
        try:
            alerts = read_alerts(cfg, max(a.list or 0, a.triage or 0, 1))
        except PermissionError:
            print("No access to the alert queue. Ask an administrator to add you to the 'cybershield' group.", file=sys.stderr)
            return 1
        threshold = cfg.get("min_cvss", 0.0)
        if not alerts:
            print(f"No queued alerts (the queue holds alerts with score >= {threshold}). "
                  "Every detection, also below it: cybershield --list --all")
            return 0
        if a.list is not None:
            states = alert_states(cfg)
            if not a.closed:                                # numbers stay those of the whole queue (1 = newest)
                alerts = read_alerts(cfg, 100000)
            lines, hidden = queue_lines(alerts, states, a.closed)
            lines = lines[:max(1, a.list)]
            print(f"Queue: {'alerts' if a.closed else 'open alerts'} with score >= {threshold}, newest first. "
                  "Every detection: cybershield --list --all")
            print("\n".join(lines) if lines else "  Nothing open: every queued alert has been closed.")
            if hidden:
                print(f"({hidden} closed alert(s) not shown: cybershield --list {a.list} --closed)")
            return 0
        if a.triage > len(alerts):
            print(f"Only {len(alerts)} alerts are queued.", file=sys.stderr)
            return 1
        return launch_triage_gui(alerts[a.triage - 1], cfg)
    if a.demo:
        return launch_triage_gui(dict(DEMO_ALERT, timestamp=utc_stamp()), cfg)
    ap.print_help()
    return 0


def run_cli(argv=None):
    """main(), quiet when the output is cut short (cybershield --controls | head): the way the Python documentation
    recommends handling SIGPIPE, so the reader's exit is not reported as an error."""
    try:
        code = main(argv)
        sys.stdout.flush()
        return code
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 141                                   # 128 + SIGPIPE, as the shell reports it


if __name__ == "__main__":
    sys.exit(run_cli())
