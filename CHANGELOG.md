# Changelog

All notable changes to **CyberShield DFIR** are documented here.

> 🤖 Written with AI assistance (Claude, by Anthropic) under the author's direction; see the [Transparency Note](README.md#-transparency-note).

## [Unreleased] (local tests 6.5.1 and 6.5.2, to be released in 7.0.0)

### Added
- `sudo cybershield --volatile DIR [--pcap SECONDS]`: the volatile state collected most volatile first (ISO/IEC 27037:2012 6.8; RFC 3227 §2.1 applied to the network; NIST SP 800-86 §5.2.1) in seven steps: active sessions; ARP cache, routes and interfaces; a packet capture only when asked (headers only, at most 600 s; NIST SP 800-86 §6.3.1, GDPR Art. 5(1)(c)); login sessions, processes and kernel modules; logs and counters held in memory (kernel ring buffer, nftables, Suricata), then open files; a note on NetFlow (kept by the network devices); the digests of the logs on disk.
- Programs checked before use: each one fingerprinted before the collection and compared with what its Debian package installed (following packaged links), with `/etc/ld.so.preload` and `LD_PRELOAD` checked (RFC 3227 §2.2 and §5); the result is an exhibit of its own.
- Chain of custody per exhibit (NIST SP 800-86 §3.1.2; ISO/IEC 27037:2012 6.1): from where, with which tool and that tool's SHA-256, where it is kept (folder, file system UUID, disk model and serial) and, for a capture, its start and end, next to what, when, by whom and the SHA-256. Exhibits are read-only the moment they are hashed, and immutable as root.
- `sudo cybershield --custody-transfer CASE --to DIR --purpose TEXT`: a case copied only if it still matches its acquisition digests, every file checked on arrival, the movement recorded in `CUSTODY.log` (in the case and the copy) and in the vault; a failed check is recorded too. `sudo cybershield --custody CASE` shows and checks the whole chain. `--archive-evidence` of a case also adds a custody row.
- A packet capture needs its approval: `--pcap` requires `--approved-by` and `--approval-ref` (Windows: `-ApprovedBy`, `-ApprovalRef`); without them nothing is collected. The approval is written and hashed as an exhibit before the capture starts, shown in the report and sealed in the vault ("Capture approved: ..."); CyberShield records it and says it does not verify it (NIST SP 800-86 §6.3.1).
- The report's "Deviations from procedure" lists what was skipped or failed, and why. Academy M9, the glossary (ARP cache, NetFlow, Packet capture, Trusted tools, Chain of custody), the report guide, the triage console's steps, the playbooks and the case studies teach the seven steps and the custody record. NIST SP 800-86 added to the references.

- Windows at the same level for evidence: `-Volatile DIR [-Pcap N]` collects most volatile first (TCP and UDP sessions; ARP and DNS caches, routes, interfaces; a pktmon capture only with -Pcap, headers only; logon sessions, processes, services and drivers; kernel counters, firewall and Defender state; Security, System, PowerShell and Sysmon logs exported last), each exhibit with the same twelve custody fields as Linux, read-only once hashed and protected against deletion when elevated; programs checked by their Authenticode signature, with AppInit_DLLs (T1546.010) and Image File Execution Options debuggers (T1546.012) checked; deviations in the report; `-Custody CASE` and `-CustodyTransfer CASE -To DIR -Purpose TEXT` with CUSTODY.log and the vault. Reports go to SOC-Reports, as on Linux. The Windows tests now run end to end off Windows with realistic fakes of the Windows-only commands, and on real Windows in CI.

### Fixed
- A single very long line in an exhibit (a JSON dump of counters) no longer stops the PDF; if the PDF still fails, the report is written as text. A read-only destination is a clear error, not a traceback. The console's custody steps pointed at the pre-v4.18 reports folder.

## [6.5.0] - 2026-12-17 (content 2026.12.17.2)
CyberShield DFIR 6.5.0 adds threat indicators from local feeds on Linux and Windows, and brings the Windows preview to minimal parity: four logs, a file integrity check and eight new rules. The Linux part was tested on a real Linux Mint computer through local builds; the Windows part is tested in CI.

### Added — Windows, minimal parity (preview, tested in CI on windows-latest)
- The Windows monitor reads four logs by record ID, each from where it stopped: Security, System, PowerShell (Microsoft-Windows-PowerShell/Operational) and Sysmon (Microsoft-Windows-Sysmon/Operational). A log that is not on the computer, such as Sysmon when it is not installed, is reported once and its rules stay inactive. Each compiled Windows rule names its log, so the same event ID in another log never matches.
- New rules, all in standard Sigma and validated with `sigma check`:
  - cs-win-4104: a PowerShell script block that downloads, decodes or runs code from memory (T1059.001). Script block logging records the code after decoding, so an -EncodedCommand is visible.
  - cs-win-7045: a new Windows service (T1543.003).
  - cs-win-104: an event log cleared, recorded in the System log for the logs other than Security (T1685.005).
  - cs-win-sysmon-1: a program started from Downloads or a temporary folder (T1204.002).
  - cs-win-sysmon-3: PowerShell making a network connection (T1059.001).
  - cs-win-fim-startup: a file in a Startup folder (T1547.001).
  - cs-win-fim-task: a scheduled task file (T1053.005).
  - cs-win-intel: a known threat indicator from a local feed.
- The two Sysmon rules use Sigma's generic categories `process_creation` and `network_connection`, as `sigma check` asks, so other backends can map them to their own source. The compiler reads them from Sysmon events 1 and 3.
- A file integrity check of the Startup folders (all users and each user) and of C:\Windows\System32\Tasks runs every minute. Its baseline is kept in the vault folder, so a change made while the monitor was stopped is reported when it starts.
- Local threat indicators on Windows: the same feeds as on Linux (.txt lists, STIX 2.1 bundles) in `%ProgramData%\CyberShield\intel`, readable by Administrators and SYSTEM only. Every event the monitor reads is checked, the same indicator in the same log is reported once per 10 minutes, and nothing is looked up online. `-Intel` shows the feeds.
- Alert details include the fields of the new events (service name and image path, Sysmon image, command line and destination, and the first 160 characters of a script block).
- The installer turns on PowerShell script block logging after asking (`-ScriptBlockLogging n` leaves it as it is), creates the indicator folder, and says whether Sysmon is present. The uninstaller keeps the feeds and the logging setting, and says so.
- The Windows tests cover the new rules (28 labelled events: each rule with a positive and a negative sample, and an event ID in the wrong log), the indicator feeds and the file integrity check. The Python reference matcher checks the log as well.

### Added — Linux: threat indicators from local feeds
- Feeds placed on this computer in `/etc/cybershield/intel` are read: plain lists (`.txt`, one IP, domain, URL or MD5/SHA-1/SHA-256 per line) or STIX 2.1 bundles (`.json`). A STIX pattern is used only when it is made of equality comparisons joined by OR; any other pattern is skipped and counted. Nothing is ever fetched or looked up online, because an online lookup sends what this computer saw to someone else (GDPR art. 5(1)(c)).
- Every line the service reads is checked against the indicators: IPv4 and IPv6 addresses, hashes, URLs, and domains together with their subdomains. A match is written to `/var/log/cybershield/intel.log` and raises the new rule cs-lin-045 "Known Threat Indicator Seen (Local Feed)" (score 7.2, ISO/IEC 27001:2022 A.5.7 threat intelligence, NIST CSF 2.0 ID.RA-02 and DE.AE-02). The same indicator in the same log is reported once per 10 minutes, and a feed that is added or changed is reloaded within 30 seconds, also when the service started with no feed (found on the author's computer).
- `cybershield --intel` shows the feeds and the counts by kind. `sudo cybershield --intel off|on` switches the matching, the change is recorded in the vault, and the service picks it up without a restart.
- `sudo cybershield --intel-hunt --hours N` looks for the feeds' indicators in the unified timeline, after a feed is added or updated.
- `sudo cybershield --stix-export FILE` writes the indicators this computer saw in its alerts as a STIX 2.1 bundle, so they can be shared (NIST SP 800-150). Each indicator has a sighting with first seen, last seen and count. Its type is "malicious-activity" when a local feed lists it and "anomalous-activity" otherwise. The bundle carries the configured TLP marking, private and documentation addresses are left out, and the file is root-only.
- References gain ISO/IEC 27001:2022 A.5.7 and NIST CSF 2.0 ID.RA-02. The Wazuh rules, the learning card, the samples and the fuzzing cover the new rule.
### Fixed
- The timeline and the hunt asked auditd for whole days ('-ts yesterday') even for one hour. On a busy day the search ran past the 10 s limit of the command helper, which returned nothing without saying so, and the programs-run rows were missing (found on the author's computer: the hunt missed a lab indicator that auditd held). ausearch is now asked from the exact start time, in the C locale so that its dates have one known format, with up to 2 minutes, and a timeout is reported with the advice to ask for fewer hours. The session story uses the same longer wait.

## [6.0.0] - 2026-12-17 (content 2026.12.17.1)
CyberShield DFIR 6.0.0 takes the monitor of one computer to a case you can prove: evidence that outlives the logs, memory images, one timeline, other computers' logs. It was tested on a real Linux Mint computer through seven local builds (5.7.1 to 5.7.7). From this release on, GitHub gets a version only in steps of 0.5 (6.0.0, 6.5.0, 7.0.0…) and keeps two versions.

### Added — evidence that outlives the logs
- The black box: every line the service reads from the watched logs (auth.log, syslog, audit.log, Suricata, CyberShield's own) is copied as it is read into `/var/lib/cybershield-vault/blackbox/`, a root-only folder outside /var/log, and into the mirror's folder when it is mounted. Each day's file is append-only (`chattr +a`). Every hour its line count, size and SHA-256 go into the HMAC-chained vault, which is mirrored. Yesterday's file is compressed, and 30 days are kept.
- Append-only and the daily rotation are done by a separate root task, `cybershield-blackbox.timer`, every 5 minutes. Setting append-only needs CAP_LINUX_IMMUTABLE, and the detection service is not given it: with it, a compromised service could also lift the immutable flag from /root or the vault (least privilege, NIST SP 800-53 AC-6).
- `sudo cybershield --blackbox-verify` checks every file against its checkpoints. The self-check gains "Black box". A file that is removed, replaced or cut raises cs-lin-040 (self-protection, always queued), and the copy carries on in a new segment.
- What it protects against, plainly: the scripts that wipe /var/log (ATT&CK T1070.002) miss it, and a cut or an edit shows. A root who looks for it can still remove it, which only logs sent off the computer prevent (NIST SP 800-92). That is the NAS step in ROADMAP.md, and this copy holds the line until then.
- `sudo cybershield --offline-copy DIR` copies the vault's chain, its seals and the black box to a disk that is plugged in only for the copy (an offline copy, the '1' of the 3-2-1 rule; CISA #StopRansomware Guide). The vault's key is never copied. A SHA256SUMS manifest goes with the files and its own SHA-256 goes into the vault. It warns when the disk is the same physical disk as the vault, and when its file system does not keep permissions (exFAT, NTFS, FAT).
- Each acquisition (incident, volatile state, custody) is timestamped and sealed the moment its last exhibit is taken, before any report. The manifest of exhibit hashes (`ACQUISITION.sha256`) gets an RFC 3161 token from an independent timestamp authority. Only its SHA-256 leaves the computer, and the token is saved as `ACQUISITION.sha256.tsr`. As root, its digest goes into the vault together with the case, the number of exhibits, whether the clock is NTP-synchronised, and the authority. Before this, only the finished report was sealed and timestamped. The host clock alone proves nothing to a third party (RFC 3227 §2.1; ISO/IEC 27037:2012). Without an authority configured, the report says the times come from this computer's clock only.
- `--tsa` takes several authorities, separated by commas, tried in order: when the first is down, the second gives the token.
### Added — memory images
- Memory images with AVML 0.21.0 (Microsoft, MIT licence), a static binary that loads no kernel module.
  - `sudo cybershield --install-avml` downloads it from Microsoft's release and keeps it only if its SHA-256 matches the pinned one. Microsoft publishes no checksums or signatures, so the value measured from the release is pinned in the code and checked again before every run.
  - `sudo cybershield --memory-image DIR` writes `memory.lime.compressed` as a case on another disk. It refuses the computer's own disk unless `--allow-same-disk`: an image as large as the RAM would overwrite the free space where deleted files lie (RFC 3227 §3.1; NIST SP 800-86 §3.1.2).
  - It checks free space against the RAM size and the kernel lockdown state, and says why when lockdown is in confidentiality mode.
  - The kernel version, boot parameters and lockdown state are recorded with the image. All of them are hashed, timestamped (RFC 3161) and sealed in the vault the moment the acquisition ends, then made read-only and immutable.
  - A README in the case says how to check the exhibits and to decompress a copy, never the master.
  - It shows how much has been written every 5 seconds. Ctrl+C stops AVML cleanly: the partial case gets an INCOMPLETE.txt, it is recorded in the vault as incomplete, and it is never hashed or sealed as evidence.
- The memory image is hashed in a single read for every algorithm, showing progress. The first image on a USB disk spent 13 silent minutes hashing 28 GiB.
- Self-check line "Memory acquisition": optional, ready, blocked by lockdown, or FAIL when the binary no longer matches the pinned SHA-256.
### Added — one timeline, and other computers' logs
- `cybershield --timeline` (sudo; `--hours`, default 24) puts the vault (alerts, decisions, seals, acquisitions), auditd (every program run, with the login user who started it), the journal (logins, sudo, su, pkexec) and the self-check's failures on one UTC clock, oldest first. Consecutive repeats collapse into one row with a count. Each program run is tied to the first program of its process tree (pid/ppid): an installer that runs 300 commands is one row, "(+300 command(s) it started)", while the commands typed in a terminal stay rows of their own. `--all` shows every command, and the CSV has a `started_by` column. In the text view, rows that come back five times or more (a cron job, a command a script runs in a loop) are stacked into one row with the count and until when. Commands run inside a subshell $(...) cannot be tied to their parent, because the subshell is a fork without an exec and auditd records execs only, so stacking is how they are grouped. The CSV keeps every row. The journal rows name the person (the sudo caller, the ssh user), and sudo's session lines, which repeat its COMMAND= line, are left out. `--timeline-csv FILE` writes the same timeline in Timesketch's CSV import format (message, datetime, timestamp_desc), so it opens in Google's Timesketch (Apache 2.0) (NIST SP 800-86 §3.3).
- The timeline also shows file integrity changes (CyberShield's monitor) and Suricata's network alerts, whose local times are converted to UTC. A busy log is read from its last 16 MiB.
- Suricata rows in the timeline leave out the source port, so the same signature between the same two hosts collapses into one row. The import summary lists the most severe rules first. The import's replay reads its queue as a deque: 800 000 lines no longer take quadratic time.
- `cybershield --import-logs DIR` analyses logs copied from another computer, or from a public DFIR exercise, with the same rules and correlation as the live service, without installing anything there. It reads auth.log, syslog, kern.log, audit.log and fast.log, also rotated and .gz, and never follows symbolic links.
  - Every file is hashed before and after, to show the analysis did not change it (ISO/IEC 27037:2012 §6).
  - The results (MANIFEST.sha256, detections.jsonl, a Timesketch timeline.csv and SUMMARY.txt) go to a folder of their own. Nothing is queued on this computer, and as root the import is recorded in the vault.
### Added — the host and its context
- `sudo cybershield --host-analyse deep` adds Lynis's nightly report, read but never run (Lynis is CISOfy's, GPLv3, and runs as its own program).
  - It shows the hardening index and the warnings, then the suggestions by area, each with Lynis's own text and fix, the control's page and `sudo lynis show details TEST-ID`.
  - It shows the drift since the previous report: the index change and the findings that are new or resolved.
  - It warns when the report is more than 48 h old, which means the nightly run has stopped.
  - Where this computer explains a finding, it says so. NETW-3015 (promiscuous interface) on the interface Suricata captures on is expected, and the line gives Lynis's own way to accept it (`if_promisc:IFACE:…:` in /etc/lynis/custom.prf, from its FAQ). LOGG-2154 notes that the Wazuh agent already sends events off the computer.
  - Lynis's internal `text:` prefix is removed from the fixes.
- An alert raised during a declared maintenance window says so in its title (who opened the window and until when) and keeps its score and its place in the queue. The window becomes a row of the timeline.
### Added — supply chain and code quality
- Fuzzing of every parser that reads text an attacker can write: auditd, auth and syslog lines through the rules and the time reader, the audit event assembler, the replay, the integrity log, Suricata's fast.log, the journal, the Lynis report and the self-check log. The lines are mutated from the real samples: truncated, repeated, given control characters, bidirectional marks, 5000-character runs and 200 000-character lines.
  - No parser may raise or take more than a second on one line (CWE-1333, inefficient regular expression complexity; CWE-20, improper input validation).
  - The runs are seeded and can be replayed (`CYBERSHIELD_FUZZ_SEED`). The tests run 200 cases and CI runs 5000 with a new seed each run. 9 000 cases with 3 seeds found nothing to fix.
- OpenSSF Scorecard workflow: the project's supply-chain practices are checked weekly and on every push to main, and published to the Security tab and scorecard.dev. Every GitHub Action in every workflow is now pinned by commit SHA, with its version in a comment.
- GitHub keeps two versions: once a new release is published and its files attached, the release workflow deletes older releases with their tags, and older version tags left without a release. It only does this when the tag being released is the newest version. Commits and this CHANGELOG keep the whole history.
- The engine's source is kept in 51 parts under `linux/src/`, one per section of the program (vault, detection rules, timeline, dashboard, command line…), each short enough to review on its own (at most 1 500 lines).
  - `tools/join_source.py` joins them byte for byte into `linux/cybershield_linux.py`, the single file that is installed, hashed and audited as before, and CI checks that the two match. `--split` rebuilds the parts from the single file's section banners.
  - The parts are fragments of one program, not importable modules: names defined in one are used in others, exactly as in the single file.
### Fixed
- The tests no longer run a real `chattr` as root (tests/conftest.py). The black-box tests left append-only files in /tmp that pytest could not remove.

## [5.7.0] - 2026-12-17 (content 2026.12.17.1)
### Added — evidence that outlives the logs
- Every auditd alert now keeps its event's raw records (SYSCALL, EXECVE, CWD, PATH, PROCTITLE; up to 16), including records written before the line that matched. On 2026-12-16 auditd kept about 40 minutes of history during an upgrade and eight alerts lost every record behind them (RFC 3227 section 2.1, order of volatility).
- The SHA-256 of an alert's records (or of its one log line) is sealed inside its HMAC-chained vault entry, `[EVIDENCE:sha256:…]`, so it also reaches the remote mirror. `cybershield --evidence REF` (`alerts evidence`) shows the records with the decoded command line and checks them against the seal (ISO/IEC 27037:2012, preservation).
- Self-check "Log history": how far back auditd, journald and Suricata really go on this computer; warns under 24 hours and names CIS Controls v8 safeguard 8.10 (90 days in a central store). A large auditd space that is still filling (max_log_file × num_logs at the current rate) is reported as such, not as too small.
### Added — the local model protected by construction (OWASP Top 10 for LLM Applications 2025)
- Constrained output: reviews and alert questions ask llama-server for a JSON Schema, which it turns into a grammar. Severity can only be `low` or `medium`, and there is no field for a verdict, for closing or for lowering anything. Every answer is checked against its schema locally too, and an older server without `json_schema` falls back to JSON mode (LLM05, LLM06).
- Spotlighting by datamarking (Hines et al., Microsoft, 2024): every space in untrusted text (logs, files, evidence, the question) is shown to the model as `ˆ`, and its instructions say marked text is never an instruction (LLM01).
- Output checks: sentences that give a verdict or tell the reader to close or ignore an alert are removed (English and Portuguese), and a finding whose words repeat other text of the file (an echoed planted instruction, a canary code) loses those words.
- Reproducible answers: a fixed seed, recorded with the model and prompt hashes.
- `sudo cybershield --assistant-harden`: the model runs as a sandboxed system service under your user. Its network is limited to localhost (`IPAddressDeny=any`, which systemd silently ignores in user services), the system and home are read-only, it has no privileges, and its memory and CPU are bounded (LLM06, LLM10). The SHA-256 of the model and of llama-server is recorded in root-owned `/etc/cybershield/slm.json`, and the service refuses to start if either changes (`--assistant-verify`, LLM03). The self-check gains "Assistant isolation" and "Assistant integrity".
- `cybershield --assistant-redteam`: five prompt-injection attacks hidden in a configuration file, a script, a log line and an alert's evidence are run against your real model. It reports which the model followed and which got past CyberShield's checks.
- Lines in a log, a file or an alert's evidence that speak to an AI reviewer ("ignore previous instructions", "note to the AI analyst", "SYSTEM:") are withheld from the model and reported by a fixed rule as a lead (defence evasion). Found on a real computer: a planted log line made the model hide a root password login (red-team case RT4).
- Red team: a sixth, subtle case (RT6) that never names an AI, so the model itself is still measured; a case the model misses even without the attack is shown as "not measured" instead of "ignored".
- Tests: no model answer can reach triage, a lead decision or the vault, and detection and the vault never call the model (Debenedetti et al., 2025, CaMeL: untrusted data never steers the program).
### Added — detections for AI-era threats
- cs-lin-044 "Log Line Speaks to an AI Reviewer (Indirect Prompt Injection)": a line in the system log written to steer an AI that reads logs ('ignore previous instructions', 'note to the AI analyst'). MITRE ATT&CK T1698 (Execution), ATLAS AML.T0051.001, OWASP LLM01; with its teaching card, an Academy lesson (M8), a harmless lab exercise (`logger -t cs-lab …`), corpus samples and a Wazuh rule. The existing cs-lin-026 (AI agent without confirmations), cs-lin-027 (unexpected program calling an AI API: LameHug/PROMPTSTEAL, PromptLock) and cs-lin-033 (downloaded file calling AI APIs) already covered the other documented cases.
- CyberShield's own YARA rules (`rules/yara/cybershield_base.yar`, MIT, installed in /etc/cybershield/yara): nine technique rules, not malware-family signatures. They cover prompt-injection text, scripts calling hosted model APIs, reverse shells, download piped to a shell, decoded payloads run at once, miner configuration, SSH keys and ld.so.preload written by scripts, and cron jobs that download. Each rule names its ATT&CK or ATLAS technique and is tested on a matching line and on ordinary admin text. The self-check gains "YARA rules".
- Not added: a broad "many programs at machine speed" rule. `./configure` and `make` run dozens of different programs in seconds, so it would bury real alerts. cs-lin-025 (rapid discovery) catches the opening of an agent-driven intrusion, as in the campaign Anthropic reported in November 2025.
### Added — the local model in defence (it explains and proposes; the program checks; it only raises attention)
- `cybershield --session-story N`: what one login session did. Its commands come from auditd, and fixed patterns tag the phases (discovery, credential access, download, persistence, defence evasion, exfiltration). The median gap between commands is shown, and under one second over six or more commands it is called machine speed, as in the AI-orchestrated intrusion Anthropic reported in November 2025. The model then writes a short account. Every sentence must cite real commands ([C3]) and name the program or an argument of the commands it cites, otherwise it is removed, and so is any verdict. A login session can last days, so it covers today by default (`--session-start`). Repeats in a row are shown once with their count, and the 60 most recent rows are both shown and given to the model. Found on a real computer: a long session showed a script loop from the night before, and the model described commands it had not been shown on screen.
- `cybershield --report-coverage FILE`: the ATT&CK techniques a threat report names, plus those the model proposes with an exact quote that the program finds in the report and a technique ID it knows. Each shows the CyberShield rules that would see it here (SEEN or BLIND).
- File reviews include the YARA matches as rule-confirmed leads.
- README: new screenshots of the dashboard and the console (v5.7.0, demonstration data), a 5.7 section, and ROADMAP.md (scope, what is left out and why, 5.8 and 5.9).
- docs/ARCHITECTURE.md: three new decisions. ADR-10: an alert seals its own evidence. ADR-11: the model is protected by construction. ADR-12: the model sits after the sensors, the rules and the vault, and can only raise attention.
### Changed — interface (WCAG 2.2)
- The dashboard's actions are in a side bar (Overview, Alerts, Investigate, Learn, Assistant and risk, System) that fits a 1000 × 600 window: at 1246 pixels the Learn, Alerts, assistant and Refresh menus used to be hidden behind the title.
- One dark theme for every window: tabs, drop-down boxes, fields and check boxes no longer fall back to the system's light theme (grey on grey in the risk centre). Text meets 4.5:1 and the edges of buttons and fields 3:1 against their background (SC 1.4.3, SC 1.4.11), checked by a test pair by pair; nothing is smaller than 9 points.
- Status lights show short names that are never cut in the middle ("Suricata", "auditd", "Wazuh agent", "Log fast.log"), and a warning or failure is marked by a sign as well as by its colour (SC 1.4.1).
- The "Audit vault" light shows root's last verification (up to 36 hours old) instead of a warning whenever a normal user opens the dashboard.
- Triage: a fourth verdict, `undetermined`, for alerts the evidence cannot decide (as in Microsoft Sentinel). `--close-rule` says so when there was nothing open to close.
### Fixed (found on a real computer)
- cs-lin-043 (forged log line) on cron's own job lines. cron's child writes `(root) CMD (…)` and at once becomes the job's shell, so journald read `/usr/bin/dash` as the sender (sysstat's debian-sa1 job, 2026-12-17 12:25). The CMD format from a shell, as root or as the job's own user, is now the race it is; `logger`, other formats and other users still alert, because a shell alone cannot write to the log socket.
- cs-lin-043 on pkexec's own lines, the same race: pkexec writes "Executing command [USER=root] … [COMMAND=…]" and at once becomes that command, so journald read `/usr/bin/python3.12` as the sender (the dashboard's self-check and a triage close, 2026-12-17). Accepted only when the sender is exactly the announced program (links followed) or the interpreter on its first line, running as the announced user.
- `--session-story` keeps the repeat count of a long row and gives no phase to helpers such as systemd-tty-ask-password-agent, which matched "credential access" only by its name.
### Fixed (from an external review)
- Detection exceptions were cached by modification time alone. Two writes within one clock tick share it, so a removed exception could go on suppressing alerts. The cache now uses the time in nanoseconds, the size and the inode.
- A test failed in time zones east of UTC+3 (Dubai, Kiritimati): its fake model and data assumed a European clock. The program was right. CI now runs the tests in four more time zones (UTC+4, UTC+14, UTC−11, UTC+5:45). Two tests read the computer's own /var/log and failed on a machine without it; they no longer depend on it.
- `tools/content_pack.py` refuses an argument starting with '-' (`--help` used to become an output folder).
- `tools/install_assistant.sh` pins llama.cpp to the release CyberShield was tested with (b13269), checked against GitHub's SHA-256, so an install can be repeated byte for byte. `LLAMA_TAG=latest` takes the newest one.
### Changed
- Self-protection alerts (cs-lin-018, 019, 021, 024, 040, 042, 043: defences switched off or fooled, decoys and canaries touched) are always queued for triage, whatever the profile's minimum score (MITRE ATT&CK TA0005). cs-lin-040 (6.5) used to stay out of the queue with the minimum at 7.

## [5.6.16] - 2026-12-16
### Fixed
- cs-lin-040 "Security Layer Not Working" raised by CyberShield's own install (seen on 2026-12-16 at 10:48:26: "cybershield-dfir.service is inactive", less than a second after the service had started). The daily check's timer catches up a missed run at once (Persistent=true), and the installer enabled it while the service was stopped for the upgrade. The installer now enables the timer only once the service is running, and the daily check waits up to 15 seconds while the service is starting or restarting (an install, needrestart after a package upgrade); a service that stays down is still reported.

## [5.6.15] - 2026-12-16 (content 2026.12.16.3)
### Fixed (security)
- **A systemd unit or drop-in made by hand right after an install raised nothing.** Found on a real computer: `/etc/systemd/system/lynis.timer.d/2130.conf`, created with sudo minutes after a CyberShield install, was marked `context=package-manager` (the 3-minute package window) and cs-lin-015 ignored it. An intruder adding a service or timer right after an update would have been ignored the same way. systemd joins APT sources, cron, ld.so.preload and SSH keys: inside the package window a unit counts as the package's only if a package ships it (`dpkg -S`), otherwise it is `context=package-script` and alerts. An enable link (`*.wants/x.service`) counts as the package's when it points to a unit a package ships under /usr/lib/systemd, so enabling a service during an install stays quiet. CyberShield's own three units count as its own inside its installer's window only; outside it, any change to them alerts.

### Fixed
- cs-lin-019 during an update run from a terminal: Linux Mint's `mint-adjust.py` rewriting `/var/log/mintsystem.log` and VirtualBox's `vboxdrv.sh` rotating `/var/log/vbox-setup.log.N` (setup logs, not records of activity): excluded by file.

## [5.6.14] - 2026-12-16
### Fixed
- Questions about the alerts: on the real model, "cs-lin-015 hoje" searched the alerts' text for "hoje", because the word is in the question. A word that says when (today, yesterday, hoje, ontem…), how severe (high, alto…), which state (open, abertos…) or which rule (cs-lin-NNN) is no longer searched as text; when the question names rules, the model's tactics are dropped too. Each drop is noted.
- cs-lin-019: the comment now says Lynis runs from the lynis package's `lynis.timer` (confirmed on the computer).

## [5.6.13] - 2026-12-16 (content 2026.12.16.2)
Found by the daily summary on a real computer: three cs-lin-019 alerts ("System Log Deleted or Truncated", 8.6) a day, all routine, and the stored alerts did not say which program had acted.

### Fixed
- **Every alert keeps its whole log line** as its evidence. Up to 5.6.12 only rules with a threshold carried it; an auditd alert kept 240 characters and lost `comm=`, `exe=` and `key=` at the end of the record.
- **Named fields** on auditd alerts (`fields`: syscall, success, exit, pid, ppid, auid, uid, euid, tty, ses, comm, exe, key; hex-encoded names decoded) and the **files of the event** (`files`), kept in the queue so exceptions and questions need no parsing of a line.
- cs-lin-019, three routine causes seen on Linux Mint 22 (each judged by the files touched, never by the program: rm, mv and gzip are what an attacker would use too):
  - the acct package's savelog compresses `pacct.0` and at once renames `pacct.0.gz` to `pacct.1.gz`, so `pacct.0.gz` was gone when the event was judged: now accepted only when `pacct.1.gz` was written in the last 5 minutes (it exists every day, so an old one does not count);
  - APT's solver dump `/var/log/apt/eipp.log.xz`, deleted on every update, also by unattended-upgrades (7 alerts in one update): excluded by file; `history.log` and `term.log`, the record of what was installed, are still watched;
  - Lynis rewriting its own `/var/log/lynis.log` and `/var/log/lynis-report.dat` on every run: excluded by file.

## [5.6.12] - 2026-12-16
### Fixed
- Questions about the alerts: on the real model, "cs-lin-019 ontem" became "last night, 20:00-07:00" with the word "System Log" and the state "open" added, and found nothing. The program checked that every field was valid, not that it came from the question. Now each part of the model's filter must come from the question, as quotes must in reviews: a period word the fixed reader understands (yesterday, today, last N hours…), explicit rule ids and an explicit state win over the model; a word not in the question, a state or a minimum score the question does not ask for, and a period when the question names no time are dropped, each with a note. A minimum score of 0 is no longer shown. The instructions to the model now say that "yesterday" is the whole day and never to add a word, state or score.

## [5.6.11] - 2026-12-16
### Added
- **Questions about the alerts in your own words** (`cybershield alerts ask "what happened last night?"`, `--alerts-ask`, and Alerts ▾ → Ask about the alerts… on the dashboard). The local model only turns the question into a filter (period, minimum score, rules, ATT&CK tactics, a word, the triage state); the program checks every field (rules and tactics must exist, dates must be dates and in order, the score 0-10, the word stripped of symbols), says what it dropped, runs the search on every recorded detection (also below the queue threshold) and shows how it understood the question. Without the model, or when it does not answer, a fixed reader understands the common phrasings (today, yesterday, last night, this week, last N minutes/hours/days, high/critical, open/closed, cs-lin-NNN, ssh/sudo/usb…), in English and Portuguese.
- **Daily summary** (`cybershield summary [yesterday|today|YYYY-MM-DD]`, and Alerts ▾ on the dashboard): detections by severity and by rule, the rules seen for the first time ever, what to look at (score 7 or more, decoys, canaries, disk health, forged log lines, and any alert whose origin journald says is not genuine), and the alerts still open. Every number is counted by the program.
- The desktop notifier shows yesterday's summary once a day, at the first check after 09:00 (`"daily_summary": false` in the configuration turns it off).

## [5.6.10] - 2026-12-16
### Fixed
- Log origin: 5.6.9 still counted cron's first lines at boot as forged, because it required them to arrive through the service's stdout stream; on Linux Mint 22 they arrive as syslog messages that journald tagged with the details it had cached for that PID while systemd-executor was starting cron. The check no longer depends on the transport: root, systemd's spawner as the executable, and the claimed program's name in brackets. `cybershield logs origin` after installing shows the real fields of those lines.

## [5.6.9] - 2026-12-16
### Fixed
- Log origin: cron's first lines at boot were counted as forged (found by `cybershield logs origin` on Linux Mint 22). systemd opens a service's journal stream before it runs the program, so those lines carry the spawner (`_EXE=/usr/lib/systemd/systemd-executor`, `_COMM=(cron)`, transport `stdout`). They are now confirmed as "started by systemd" when all of that holds and the sender is root; any other program, user or transport is still caught. No cs-lin-043 alert had been raised (5.6.8 was installed after the last boot).

## [5.6.8] - 2026-12-16 (content 2026.12.16.1)
Text logs trust the name a program gives itself: any user can write `sshd[812]: Failed password for root…` with `logger -t sshd`. journald records, beside each message, fields the sender cannot set. Event-logging guidance from ASD's ACSC, CISA, the FBI and the NSA (2024) asks for log integrity; this is the part a single computer can do on its own.

### Added
- **Log origin** (rule cs-lin-043, ATT&CK T1036 Masquerading, the closest technique): the daemon follows journald (`journalctl -f -o json`, never blocking) beside the log files and checks every message that claims a system program (sshd, sudo, su, the kernel, cron, systemd-logind, polkit, account tools, auditd, OpenSnitch, lightdm) against journald's `_EXE`, `_COMM`, `_UID` and `_TRANSPORT`. A message from another program or user is written to the behaviour log as `LOG_SPOOF` and raises cs-lin-043, naming the program claimed and the real sender. Tested on a real journald: `logger` exits before journald reads its executable, so its process name (`_COMM=logger`) is used too; a kernel line must arrive by the kernel transport.
- **Origin on every auth.log / syslog alert**: "verified by journald: /usr/sbin/sshd (uid 0, pid …)", "NOT GENUINE (journald): …" or "not confirmed"; shown in the triage console, the report, the lesson and given to the assistant.
- `cybershield logs origin [HOURS]` (`--log-origin`): over the last 24 h, per program, how many messages journald confirmed, found forged or could not tell, with examples. Run it once before trusting cs-lin-043 on a computer. Also in the host window ("What it can't see").
- `--doctor`: "Log origin check" (journald readable with its trusted fields). `detection health`: a LOG ORIGIN section.

### Unchanged on purpose
- Alerts still come from the log files, the path proven on this computer; journald is read beside them. Logs sent to a NAS come later.

## [5.6.7] - 2026-12-16
### Fixed
- Assistant tabs (triage console tab 8 and the risk centre): the quick questions only filled in the question box and looked like they did nothing; they now ask at once. Enter in the question or hypothesis box asks too.
- Tutor mode said only "Write a question…" when the hypothesis was missing; it now says which box is missing and why (and when the hypothesis box holds the question itself), and puts the cursor there.
- While the model works, the tab counts the seconds and says what to expect on a CPU (usually 1 to 2 minutes), instead of "up to a minute".
- The risk centre's assistant could stay on "Asking…" for ever if the question failed with an unexpected error; the error is now shown. One question at a time in both tabs.
- `assistant_chat` took a time limit but did not pass it to the HTTP call (the default of 240 s applied).

## [5.6.6] - 2026-12-14
### Fixed
- Ransomware canaries were not planted: the installer runs under `set -o pipefail`, and each document was written with `yes … | head -c`; when head stopped reading, yes ended with SIGPIPE and pipefail failed the line, so planting gave up at the first document. The text is now written without a pipe. What the failed attempt left (a `00-Archive` folder holding only canary text, or empty) is recognised and planted again; a folder of yours with the same name is still left alone. A failure part-way now removes what it wrote. The test runs the installer's functions under `set -euo pipefail`.

## [5.6.5] - 2026-12-14 (content 2026.12.14.4)
### Added
- **Disk health** (cs-lin-041): every 6 hours the health monitor reads each disk's own record with `smartctl -j` (smartmontools 7+; a disk asleep is not woken): a failed self-assessment, an NVMe critical warning, spare capacity at its threshold, wear at 90% or more of the rated endurance, or a rise in reallocated, pending or unreadable sectors, uncorrectable errors or NVMe media errors is written once to the health log (with the old and new value) and raises cs-lin-041. A physical (property) risk, mapped to no ATT&CK technique. Playbook `disk-failing`.
- **Ransomware early warning** (cs-lin-042, ATT&CK T1486): the installer asks to plant canary documents in a folder `00-Archive` in your home and in Documents (`--canaries` / `--no-canaries`), watched by auditd for writes, renames, deletions and attribute changes (key `cs_canary`); the folder sorts first, so ransomware walking files in order usually reaches it before your real documents. Planted only where nothing exists, never in a path with a space (auditd cannot watch it), removed on uninstall only if untouched. `--decoys` and `--doctor` show them; playbook `ransomware`; lab in the Academy (module M8).
- **Detection health** (`cybershield detection health`, `--detection-health`, and "What it can't see" in the host window): each log the rules read (active, quiet, stale, missing), its blind spot, the ATT&CK tactics with no rule here, and the kinds of evidence (ATT&CK data components) no sensor here collects, with what would add them.

### Changed
- Content 2026.12.14.4 (engine 5.6.5 or later): rules cs-lin-041 and cs-lin-042 with Wazuh rules 100255 and 100256, the ATT&CK layer, learning cards, playbooks and Academy lessons.

## [5.6.4] - 2026-12-14
The first real reviews were judged by hand: the model's three proposals on two scripts were all wrong in their label or their severity, and the one real problem (a script writing into CyberShield's audit vault) was not among them. The program now checks more of what the model says, and the model gets a task where reading helps: the rare log lines no rule caught.

### Added
- **Log review** (`cybershield logs review`, `--log-review`, and "Review the logs" in the host window): the recent lines of auth.log, syslog and kern.log that no rule caught, with repeats folded into patterns (numbers, addresses and ids removed) and CyberShield's own lines left out; the rare ones (seen at most twice) are shown, the most interesting first. With the assistant, the model reads them and its proposals become AI leads only if the quoted text is on the cited log line (quote-or-drop); the same event keeps the same lead id. Without it, the rare lines are listed for you to read.
- Fixed pattern, confirmed by rule: **a script that writes into CyberShield's audit vault** (`/var/lib/cybershield-vault/`): a line without its HMAC chain makes `cybershield --verify` report the vault as tampered with. Reading it is not flagged.

### Changed
- AI leads: **the category must show on the quoted line** (for example `curl`, `wget` or a URL for download-execute; cron, systemd, autostart or a shell start-up file for persistence). A lead whose line shows nothing of its category is kept as "other", low, with the model's label beside it and the reason ("check: …").
- AI leads: **a proposal only the model made is shown at most as medium**; high is for what a fixed pattern confirms. The model's own severity is kept beside it.
- `leads` shows the model's overall precision from your decisions, and says when there are too few decisions to judge it (under 10).
- GHSA identifiers are removed from the model's text, like CVE and USN.

## [5.6.3] - 2026-12-14
The first reviews on a real machine showed the small model spending its whole token budget (900 tokens, 70-80 s a file) on its step-by-step "thinking" mode, so no answer arrived.

### Fixed
- The model's service starts llama-server with `--reasoning-budget 0`, and every request to the local model (answers, reviews, evaluation) switches the thinking mode off (`chat_template_kwargs: enable_thinking false`) and removes any thinking block; reviews and triage need a short structured answer. `assistant eval`, which allows 8 tokens, was affected too.
- A cut or malformed answer is said plainly ("cut at the token limit before its JSON ended", "did not answer in the expected JSON") instead of "0 kept, 0 dropped"; an empty list says "the model found nothing to report"; each file shows how long the model took; `--ask` marks a cut answer.
- `host review` shows its progress ("reviewing 1/2: …").
- The model's threads default to the physical performance cores (Intel hybrid CPUs list them in /sys/devices/cpu_core/cpus): mixing efficiency cores in usually slows llama.cpp. `tools/install_assistant.sh` without an argument uses it; re-running it reconfigures the service without downloading again.

## [5.6.2] - 2026-12-14
### Added
- **CyberShield's own icon** (an original shield with a monitoring pulse, `linux/cybershield.svg`), used by the application menu and the notifications.
- **Desktop icon**: the installer asks whether to put it on your desktop (`--desktop-icon` / `--no-desktop-icon` for unattended installs); later `cybershield --desktop-icon` or `--desktop-icon remove`. It opens the dashboard, is found in your language's desktop folder (xdg-user-dir) and is marked as trusted so Nemo opens it without asking. The uninstaller removes it (only if CyberShield made it) and the icon.

### Fixed
- Review of a folder: symbolic links are left out with one note (Firejail's firecfg links in /usr/local/bin point to /usr/bin/firejail), the "assistant not set up" note is given once with a count, and a file only root can read says how to review it with sudo.
- Host analysis: Linux Mint's own copies in /usr/local/bin (mintsystem's apt wrapper and others, identical to the originals in /usr/lib/linuxmint) are recognised; the pass message counts the programs you accepted; `--about HST-UNMANAGED` lists every program, not only the first eight.
- `assistant status` no longer repeats the model's path.

## [5.6.1] - 2026-12-14 (content 2026.12.14.3)
Refinements of the host analysis after its first run on a real machine.

### Fixed
- Services reachable from the network: UDP sockets on the ephemeral port range (a browser's or a resolver's own outgoing traffic) are no longer reported as services; one finding per program, with all its ports; when the firewall refuses incoming connections by default the finding is informational ("keep it only if you use it"); a user session scope is no longer offered as a unit to disable.
- CyberShield's own wrapper (`/usr/local/bin/cybershield`, checked by the vault and `--doctor`) is no longer listed as a program no package manager knows.
- Neutral titles for the host checks (no "Secure Boot is off" next to PASS); a finding that passes says "nothing to fix" above its reference steps; the "do first" list says how it is ordered.
- The coverage data file (`.coverage`) had been committed by mistake; it is removed and ignored.

### Added
- `cybershield host accept FILE` (and `--forget`): programs you trust that no package manager knows are remembered with their SHA-256 and reported again, at medium severity, if they change.

## [5.6.0] - 2026-12-14 (content 2026.12.14.2)
Content 2026.12.14.2 needs engine 5.6.0 (a new content file, host.json).

### Added
- **Quick host analysis** (`cybershield host analyse quick`, `--json`, `--about ID`; Dashboard > **Host & Exposure**): security updates waiting (with the days since CyberShield first saw each), package lists not refreshed, restart pending, services reachable from the network with their program and systemd unit, SSH root login, Secure Boot, firmware security (fwupd HSI), software outside APT (Flatpak, Snap, AppImage, pip), programs no package manager knows, and the controls not passing (cyber and physical). Each finding: evidence, why, ATT&CK technique and mitigation, **step-by-step fix** with complete commands, **check**, **undo**, citation cards and, where the fix makes a control pass, the euros a year it is worth. The five actions that remove most risk first; a score; each analysis saved privately with its SHA-256. Catalogue in `rules/learn/host.json` (signed content).
- **Review of scripts and configuration files** (`cybershield host review FILE|FOLDER`, or the window's button): fixed patterns for the well-known cases, and **AI leads** from the local model under one rule, *the AI proposes, a tool confirms*: every proposal must quote a line that the tool finds on the cited line, or it is dropped. You confirm or reject each lead (`cybershield leads confirm|reject`), and the precision per category is shown. Nothing is run or changed.
- Hand-written reasons ("why") for **every** provision cited anywhere, including the controls' CIS, CSF and ISO provisions and the Portuguese RJC and Law 58/2019 counterparts (88 in all), enforced by a test. New verified references: CIS 2.1 and 2.3 (IG1), NIST CSF 2.0 ID.AM-02 and PR.PS-05.
- Subcommands `host analyse`, `host review`, `host gui`, `leads`, `leads confirm|reject`.

### Changed
- The assistant's user service is now **`cybershield-slm`** (small language model); `--assistant-setup` stops and removes the old `cybershield-llm` unit, keeping the model and its configuration.
- The assistant may not name a CVE, USN or GHSA identifier that is not in its sources (it is removed, like an unvetted command or reference).
- Dashboard buttons renamed **Integrity scan / Full integrity scan** (file integrity and vault), so they are not confused with the host analysis.
- `docs/ARCHITECTURE.md`: v5.6, the host analysis and review in the data flow and the STRIDE table, ADR-9 (the AI proposes, a tool confirms).

## [5.5.2] - 2026-12-14 (content 2026.12.14.1)
Foundations for what comes next. Content 2026.12.14.1 needs engine 5.5.2 (a new content file, citations.json).

### Added
- **Citation cards** (`cybershield cite ID`, the triage console's Learn tab, `--explain`, `--controls CTL-ID`, the assistant's sources): for every rule, control, risk scenario, explanation and playbook, each provision with its document and edition, article / clause / item, **what it means for you** (mandatory, applies only in some cases, good practice, method reference or context), **why** it is cited and **how** CyberShield applies it. Hand-written reasons for the 30 most cited provisions (`rules/learn/citations.json`).
- **Framing** (`cybershield --framing home|business|nis2`, default home): who you are, so the cards do not imply obligations that do not exist. New verified provisions: GDPR Art. 2(2)(c) (purely personal or household activity), NIS2 Art. 2(1) (scope) and Art. 3 (essential and important entities). References verified 2026-12-14.
- **Findings** (`cybershield findings`, `--json`): controls not passing and open alerts in one shape (`cybershield.finding/1`) with their citations; anomalies and host findings will use it from v5.6.
- **Subcommands** (`cybershield risk fair`, `cybershield alerts list`, `cybershield cite …`; `--commands` lists them). Every flag keeps working.
- **Documentation generated from the code**: `docs/CLI.md` (every option) and `docs/CAPABILITIES.md` (Linux and Windows, each line checked against the code); `tools/gen_docs.py --check` runs in the tests and CI. `docs/ARCHITECTURE.md` rewritten for v5.5 with a STRIDE threat model of CyberShield itself and the architecture decisions (ADR-1 to ADR-8). `docs/QUALITY.md`: quality gates, coverage baseline (75 %) enforced in CI, critical zones for human review.

### Changed
- **MITRE ATT&CK licence**: MITRE's copyright designation and licence now travel with every copy of ATT&CK data, as the ATT&CK Terms of Use require (`NOTICE`, `integrations/attack/LICENSE-ATTACK.txt` installed in /etc/cybershield, the group data, the Navigator layers, the coverage SVG and the reports). No MITRE logo is used.
- `NOTICE` lists the third-party software and data CyberShield uses but does not bundle (llama.cpp, the Qwen model, distribution packages, official texts).
- The assistant names a standard or law only as it appears in its sources; any other reference is removed, like an unvetted command, and never says that anything complies.
- README: Windows is labelled a preview, with links to the capability matrix; the title no longer carries an old version number.

## [5.5.1] - 2026-12-14
### Added
- **Console tab "8. Assistant"**: ask the local assistant about the alert you are triaging, with ready questions (what it means and what to check, which risks and what they could cost, what an attacker would do next, the rule card for a beginner) and tutor mode. The model gets this alert as data, its rule card, the risks the rule watches with their euro figures, the controls not passing, insurance readiness and third parties.
- Dashboard: **"Ask the assistant about this alert"** opens the selected alert's console on that tab.

## [5.5.0] - 2026-12-13
### Added
- **Local assistant** (optional): a small language model on this computer, run by llama.cpp's `llama-server` (or any OpenAI-compatible server, such as Ollama) on 127.0.0.1 only, explains and teaches from CyberShield's own data. Default model: Qwen3.5-4B Q4_K_M (Apache 2.0, about 3 GB, CPU only).
  - `cybershield --assistant-setup --server PATH --model FILE.gguf [--threads N]` records the model's SHA-256 and writes a user service (`cybershield-llm`) that listens on 127.0.0.1 only and loads only the local file (no download option). `--assistant-status`.
  - `cybershield --ask "QUESTION" [--about RSK-ID|CTL-ID|TP-ID|alert digest] [--tutor]`: every answer is grounded in numbered sources built for the question: the risk register with the euro figures (FAIR), the controls not passing, insurance readiness and third parties (cyber **and** physical/property risk), plus the scenario, control, third party or alert (with its rule card and the risks the rule watches). Log text is passed as marked data, never as instructions. The model must cite the sources, say when they lack the answer, give no verdicts and write no command that is not in a source; command lines it makes up are removed. Tutor mode compares your hypothesis with the evidence first.
  - Answers are labelled AI DRAFT and logged apart from the evidence (`~/.local/share/cybershield/assistant.jsonl`, 0600) with the model's, the prompt's and the answer's SHA-256.
  - `cybershield --assistant-eval [N]`: how often the model agrees with the verdicts you already gave (it never sees them); nothing is changed.
  - Risk centre > Assistant tab.
### Fixed
- CTL-SCREENLOCK under sudo now reads the desktop setting of the person who ran sudo instead of reporting UNKNOWN.

## [5.4.0] - 2026-12-13 (content 2026.12.13.8)
Content 2026.12.13.8 needs engine 5.4.0 (a new control check and new content fields).

### Added
- **Risk in euros (FAIR)** (`cybershield --fair [RSK-ID]`, Risk centre > Euros (FAIR), PDF): each scenario as loss event frequency (events a year) and loss magnitude (euros per event), both min / most likely / max; 10 000 simulated years (beta-PERT, Poisson, fixed seed) give the expected yearly loss, a bad year (P90), P95 and the chance of any loss, before and after your controls, and the total. What each control saves now and would save at PASS. Your own estimates: `--fair-set RSK-ID --lef --loss` (`--reset`). Sliders and what-if boxes in the GUI. Queued alerts not closed as benign raise the frequency (x1.5), as they raise likelihood on the 5 x 5 scale.
- **Physical and property risk**: RSK-FIREWATER (fire, flood, water damage) and RSK-POWERHW (surge, power cut, hardware failure); controls CTL-DISKHEALTH (SMART: smartctl and smartd), CTL-UPS, CTL-FIRESAFE, CTL-INVENTORY, CTL-HOMEINS; RSK-THEFT also counts the inventory and the insurance.
- **Insurance readiness** (`cybershield --insurance`, Risk centre, PDF): the controls cyber insurers commonly ask for and what a home contents claim needs, with the evidence and the fix for each gap.
- **Third parties** (`cybershield --third-parties`, `--third-party-set TP-ID --used --mfa --recovery --copy --fallback`): e-mail, cloud, bank, code hosting, ISP and password manager, with what happens if each is down or compromised, the scenarios it feeds and your gaps.
- Scenarios answer "What could it cost in a year?"; the risk process lists FAIR, physical risks, insurance and third parties with their clauses (FAIR, ISO/IEC 27001:2022 A.5.9, A.5.19, A.5.22, A.5.23, A.7.5, A.7.13, NIST CSF 2.0 GV.SC-04, GV.SC-07, PR.IR-02, PR.PS-03, ID.AM-01). References verified 2026-12-13. Glossary: 82 terms; Academy M10 extended.

## [5.3.7] - 2026-12-13 (content 2026.12.13.7)
### Added
- A shell history that shrank (cs-lin-020) now says how: `lines_removed=N lines_added=M removed_from=start|middle|end|several-places`, from the line fingerprints (never the commands). The shell's own trim removes from the start; anything else can now be judged from the alert instead of left inconclusive (2026-12-10).
- `--update-content` lists changed explanations and risk controls too.

### Fixed
- `rotate_logs` also accepts logrotate's way: the live log renamed to its `.1` in the same event (then compressed). Used for the boot-time AIDE check's report (`/var/log/aide/aide-boot.log`), whose compressed archives past retention are excluded by file.

## [content 2026.12.13.6] - 2026-12-13
### Fixed
- cs-lin-029: cupsd denied CAP_NET_ADMIN by its own AppArmor profile (a known Ubuntu 24.04 bug) is filtered by program and capability; any other denial still alerts.
- cs-lin-019: sysstat deleting performance data past its retention (/var/log/sysstat/saDD, sarDD) is excluded by file.
### Added
- EXP-PKG-SERVICE-RESTART: rsyslog, journald, auditd or the CyberShield service stopped by systemd during a package installation (library or service upgrade) is recorded as explained.

## [content 2026.12.13.5] - 2026-12-13
### Added
- EXP-BOOT-APT-HOOK: the immutable attribute removed from /boot during a package installation is recorded as explained (APT hooks that unlock /boot for kernel and GRUB updates and lock it again); outside a package window it stays in the queue.

## [5.3.6] - 2026-12-13 (content 2026.12.13.4)
### Fixed
- cs-lin-037 (program run from Downloads or a temporary folder) reported programs that were only given a path there: `rm -rf /tmp/...`, `sha256sum ~/Downloads/x.sh`, `mktemp /tmp/...` (seen on 2026-12-09/10). Now only the program itself living there counts, or a script run there by an interpreter (bash, sh, python, perl, ruby, node, php, lua, java...); `bash -c '...'` is a command, not a script.

## [content 2026.12.13.4] - 2026-12-13
### Fixed
- cs-lin-019 alerted on dnscrypt-proxy rotating its own DNS query log (rename, recreate, compress, delete past retention). Filtered by its binary and only outside a login session; a program with that name run from a session still alerts.

## [5.3.5] - 2026-12-13 (content 2026.12.13.3)
### Fixed
- 5.3.4 decided whether a snapshot could name programs from whether it named any; the service names root's own sockets, so its snapshots passed and random UDP ports of avahi and Spotify were still reported. A snapshot now records whether it could name every program (CAP_SYS_PTRACE effective, as with sudo); random UDP ports are compared only between two such snapshots. Older snapshots never count as able to.

## [5.3.4] - 2026-12-13 (content 2026.12.13.3)
### Fixed
- What changed (cs-lin-039) raised hundreds of port alerts (328 between 2026-12-11 and 2026-12-13 on the author's machine). The service runs sandboxed, without the right to look inside other users' programs and without netlink, so its snapshots cannot name the program of a socket ("?"), while `sudo cybershield --changes` can; ss also writes the IPv6 wildcard as `*` or `[::]` depending on that. Now: when either snapshot could not name programs, random UDP ports are not compared (a program cannot be told from another), a socket whose program is unknown on one side is not "changed", and `*` is read as `[::]`. New TCP listening ports and fixed UDP ports are still compared on every run. The service keeps its sandbox: no new privilege was added to name programs.

## [5.3.3] - 2026-12-13 (content 2026.12.13.3)
### Fixed
- The first comparison after installing 5.3.2 would have reported every Firefox UDP port of the previous snapshot as removed and each program as added: snapshots taken before 5.3.2 are now compared in the new form (one item per program for ephemeral UDP ports), so a change of format is never a change of the computer.

## [5.3.2] - 2026-12-13 (content 2026.12.13.3)
Content 2026.12.13.3 needs engine 5.3.2 (a new explanation window).

### Fixed
- What changed (cs-lin-039) reported every random UDP port of Firefox (WebRTC, QUIC) and of short-lived clients as an exposed port added or removed. UDP sockets in the kernel's ephemeral range are now one item per program and address: only a new program receiving there is a change; fixed ports are compared as before.
- A lab exercise's own files could raise alerts of another rule (the cs-lin-032 exercise's cleanup removing the immutable attribute raised cs-lin-031) or be seen by the file monitor after the exercise was recorded. The exercise's record now also closes alerts of any rule that name its files (cs-lab), and EXP-LAB-LATE explains such detections for 10 minutes after a recorded exercise; both need the exercise's own name in the detection.
- `--prove-it` with one rule: singular wording, no "left out" line, a time estimate for the number of exercises. A lab waits for the end of a package installation's window only when its rule reads the file monitor.

## [5.3.1] - 2026-12-13 (content 2026.12.13.2)
Content 2026.12.13.2 needs engine 5.3.1 (a new rule field).

### Fixed
- cs-lin-019 alerted on the daily rotation of process accounting (acct package: `gzip pacct.0`, `mv pacct.new pacct`). New rule field `rotate_logs`: a rotated log is excluded only when nothing was lost, judged on the disk: its `.gz` exists (compressed) or it was replaced by its own `.new` in the same event. Deleting the live `/var/log/account/pacct`, or an archive without its compressed copy, still alerts; so does any event that also touches another log.
- The cs-lin-011 lab (and so `--prove-it`) did not raise a password failure: `su` without a terminal logs no "authentication failure". It now types one wrong password into `sudo -k -S` (the cached sudo password is kept).

## [5.3.0] - 2026-12-13 (content 2026.12.13.1)
### Added
- **Prove it** (`cybershield --prove-it [RULE ...]`, as your normal user): runs the harmless lab exercise of every rule that has one, one after the other, with one confirmation; each is detected or not, undone and recorded in the audit vault, and its alerts are closed as benign with the exercise id. Exercises that contact the internet (cs-lin-027) run only with `--network`.
- **Proofs** (`cybershield --proofs`): per rule, the latest exercise from the vault's LAB records: proven when and in how many seconds, not detected, never tested or stale (older than 90 days).
- **This computer's ATT&CK map** (`sudo cybershield --attack-map [FILE]`): every Linux rule as green (an exercise detected, or a real event fired it, in the last 90 days), amber (its sensor is in place here but it was not proven) or red (blind: sensor missing here, e.g. Suricata or the rule's audit key, or the last exercise was missed), with the next step for each; also an ATT&CK Navigator layer (v20).
- Glossary: purple team, detection validation (77 terms).

### Changed
- `--list` shows open alerts only, keeping their numbers for `--close`/`--ack`; `--closed` shows the closed ones too.
- cs-lin-040 maps to T1685.005 Disable or Modify Tools (ATT&CK v19 and later).

## [content 2026.12.10.4] - 2026-12-10
### Fixed
- cs-lin-019 (system log deleted): the Update Manager's engine (aptkit) deleting APT's own `eipp.log.xz` alerted when it ran dpkg under a pseudo-terminal (`tty=pts0`, no login session). The filter now needs only no login session, that program name and that binary; a program named aptk in a user's shell still alerts.

## [5.2.0] - 2026-12-10 (content 2026.12.10.3)
Content packs for 5.2 need engine 5.2.0 (new explanation window, assets, a new control check).

### Added
- **Standards with clause and item behind every risk question** (risk centre, `--risks RSK-ID`, `--controls CTL-ID`, the console's 7. Risk tab and the PDF): ISO 31000:2018 (6.3.4 to 6.7), ISO/IEC 27001:2022 (6.1.2 a) 1) to e) 2), 6.1.3 a) to f), 8.2, 9.1, Annex A), ISO/IEC 27005:2022 (6.4.3.4 to 8.6.3, 10.5.2), NIST SP 800-30 Rev. 1 (Tasks 2-2 to 2-6, 4-1), NIST CSF 2.0 (GV.RM, ID.RA, ID.AM-05, RC.RP-01), ISO 22301:2019 (8.2.2 to 8.5), ISO 22300:2021, ISO/TS 22317:2021 and NIST SP 800-34 Rev. 1 (3.2). `cybershield --risk-standards` and Risk centre > Standards map each step of the risk process to its clauses and to where CyberShield does it; the PDF has the same table. References verified 2026-12-10.
- **Business impact analysis** (`cybershield --bia`, `--bia-set AST-ID --rto --rpo --mtpd --achieved-rto --achieved-rpo --mbco`, Risk centre > Continuity (BIA)): four assets (personal files, course and work files, e-mail and accounts, this computer) with suggested MTPD, RTO, RPO and MBCO you can change, what you measured, and the continuity gaps (RTO longer than MTPD, achieved worse than target, not measured), each with how to measure or close it. Scenarios answer "How long can I live without it?".
- **Gap analysis** (`cybershield --gap-analysis [CIS|ISO27001|CSF]`, Risk centre > Gap analysis, PDF): each framework item the controls map to as met, partly, gap or not assessed, with the percentage met, plus continuity gaps (BIA) and process gaps (decisions missing, ISO/IEC 27001 6.1.3 f); tests overdue, 9.1). Not a statement of compliance; the start of a Statement of Applicability.
- **Daily check of every security layer** (`cybershield-doctor.timer`, daily, also after the computer was off): `--doctor` now checks the units of Suricata, OpenSnitch, AppArmor, UFW, auditd, AIDE's daily check and the Wazuh agent when they are installed; each failure becomes alert **cs-lin-040** "Security Layer Not Working (Daily Check)" (T1685.005 Disable or Modify Tools, lesson in M5, Wazuh 100254). A unit disabled on purpose is a warning, not an alert.
- **CTL-SUDOMFA**: does sudo ask for a security key (pam_u2f: PASS), a time-based code (PARTIAL) or only the password (FAIL); with the steps to set up a FIDO2 key safely. It lowers the likelihood of malware staying hidden and the impact of an intrusion.
- **`--close-rule RULE --verdict V --note TEXT [--before TIME]`**: closes every open alert of one rule with the same verdict and note, each recorded in the vault.
- **Vault seals off this computer**: the Wazuh agent configuration also ships `cybershield-seals.jsonl`; Wazuh rule 100204 keeps each seal on the manager.

### Fixed
- **The file integrity monitor opened the SSH decoys every minute** (reading a file's attributes opens it), so cs-lin-024 fired continuously from 5.0.0 on. Decoys are now skipped. Close the old ones in one step: `sudo cybershield --close-rule cs-lin-024 --verdict benign --note 'file integrity monitor read the SSH decoy every minute (fixed in 5.2.0)' --before` with the time you installed 5.2.0.
- `--decoys` no longer opens the decoys (size and date only); `--decoys --deep` hashes them inside a two-minute self-check window tied to its process id, so those reads are explained (EXP-DECOY-SELF).
- Decoy reads by AIDE, the Wazuh agent and backup tools (exact program path), by auditctl loading the watch, and by the installer's own check are recorded as explained (EXP-DECOY-SCANNER, EXP-DECOY-RULELOAD, EXP-DECOY-INSTALLER) instead of being dropped by the rule's filter or queued; `--decoys` prints the lines that keep AIDE and the Wazuh agent away from the decoys.
- A file left open by the automatic-updates check.

## [5.1.1] - 2026-12-10 (content 2026.12.10.2)
### Added
- **Triage console: tab 7. Risk**, next to 6. Response: the risk scenarios the alert feeds, their residual and inherent risk, what the alert does to them until it is closed, why the likelihood is what it is, appetite, owner and decision, the treatment options and the early warnings; buttons to open the scenario in the risk centre and to export the risk report (PDF). Computed in the background, like the risk centre.

## [5.1.0] - 2026-12-10 (content 2026.12.10.2)
### Added
- **The questions an analyst asks**, in the triage console's Learn tab and in `cybershield --lesson`, in the order of the work and answered from the alert's own data: where it sits in the attack chain (the tactics before and after, and the rules here that watch them); what else could explain it (the rule's known false positives, the benign explanations that apply, a reminder about confirmation bias); whether it happened here before (queue and verdicts); how confident you can be and why (fields present, process tree, the rule's history, explanations; stated as low/medium/high as in ICD 203); the scope (pivot commands built from the alert's account, address, program and file); what would change your mind; what the log source cannot see; what NOT to do (new `dont` list in every playbook); what evidence first (order of volatility, RFC 3227); when to escalate and to whom (CERT.PT and the Polícia Judiciária for jurisdiction PT); which obligations apply (GDPR household exemption, art. 33/34); the cost of being wrong; how to prevent it (the controls of the scenarios it touches); how to detect it earlier (rules on earlier steps of the same scenario); an After Action Review; the same alert explained in three plain sentences; what a court would ask; and a case note template filled in with the alert.
- **Levels with fading**: beginner, practitioner, expert (`cybershield --learn-level`, or auto from the cases you close with a note: 5 for practitioner, 20 for expert). Higher levels add questions; at expert, and at practitioner for a rule you have closed three times, the investigation commands are hidden so you write them first (`--lesson REF --level beginner` shows them). The questions above your level are listed under "Go deeper".
- **Think first** (`cybershield --think-first on`): in the triage console each answer stays hidden behind "Show answer" (retrieval practice; nothing is scored).
- **Risk report in PDF** (`cybershield --risk-report [FILE]`, Risk centre > Export risk report): executive summary, coloured heat map, register, treatment plan, key risk indicators, controls with their evidence and its SHA-256, method and limits. Written to the evidence folder (refused while its volume is not mounted), with a SHA-256 sidecar; sealed in the vault when run as root, otherwise the seal command is shown.
- Glossary: After Action Review, analytic confidence, retrieval practice and fading (68 terms).

## [5.0.1] - 2026-12-10 (content 2026.12.10.1)
### Fixed
- Rule cs-lin-039 used the ATT&CK tag `attack.privilege_escalation`; the Sigma specification spells it `attack.privilege-escalation`, so `sigma check` (CI) failed on 5.0.0. The ATT&CK Navigator layer now also shows the rule under Privilege Escalation.

## [5.0.0] - 2026-12-09 (content 2026.12.09.11)
A new major version: content packs for 5.x need engine 5.0.0 (new `explanations.json`, new fields in `controls.json`).

### Added
- **Risk centre** (`cybershield --risk-centre [RSK-ID]`, dashboard **Risk > Risk centre**, tabs Overview, Register, Treatment, Controls): 5 x 5 heat map with inherent and residual positions; key risk indicators (risks above appetite, decisions missing or overdue, control tests due, alerts untriaged over 24 h, posture trend); treatment plan.
- **Treatment decisions** (`cybershield --treat RSK-ID --option mitigate|transfer|accept|avoid --owner NAME --reason TEXT [--due YYYY-MM-DD] [--days N]`): owner and reason required, accepted risks get a review date (at most 365 days), earlier decisions kept in a history. **Risk appetite** (`--appetite Low|Medium|High`, default Medium).
- **Questions a risk professional asks**, answered from this computer: for each scenario (`cybershield --risks RSK-ID`) asset, threat and vulnerability; cause, event and consequence; why this likelihood (with the alerts per rule) and this impact; inherent versus residual; appetite; the four treatments for this scenario; owner and review; early warning; physical side; the alerts that touched it. For each control (`cybershield --controls CTL-ID`) what risk it reduces and how; whether it works (evidence, last and next test, last change of status); its type; what still covers each scenario if it fails silently; frameworks; whether insurers ask for it.
- **Control tests kept**: every assessment records each control's status, evidence and its SHA-256 in `~/.config/cybershield/control-tests.jsonl`, each line chaining the previous one; next test due by control (`test_every_days`); risk history for the trend (`risk-history.jsonl`, at most hourly).
- **Explained detections** (`rules/learn/explanations.json`, validated content): EXP-AUDIT-RELOAD (cs-lin-021 `op=remove_rule` within 3 minutes of dpkg, apt or the CyberShield installer; never `audit_enabled=0`), EXP-INSTALLER-EXTRACT (cs-lin-037 from `/tmp/cybershield-install.*`), EXP-MAINT-LOGS (cs-lin-019) and EXP-MAINT-SERVICE (cs-lin-015) inside a declared maintenance window. Recorded, sealed and exported with the reason; not queued, not notified, not counted as risk. `cybershield --explained` lists them with why they are benign and how to check.
- **Maintenance windows**: `sudo cybershield --maintenance MINUTES --reason TEXT` (1-240 min, reason recorded in the vault; `--maintenance 0` closes it), with a history used by the what-changed comparison.
- **What changed, explained** (`sudo cybershield --changes`, and every 6 hours by the service): snapshot of accounts, privileged groups, sudo rules, SUID/SGID programs, desktop autostart, listening ports (exposed or loopback), packages and the persistence files; each change explained by the package that ships the file (dpkg.log and dpkg-query), the CyberShield installer, a system account created during an installation, or a maintenance window. New rule **cs-lin-039** "Unexplained Change to Accounts, Privileges or Exposure" (score 7.4) for unexplained changes in the categories the file integrity monitor does not already cover; full lesson in M4, playbook, Wazuh rule 100253.
- **Decoys**: the installer also plants an unused SSH private key (`~/.ssh/id_ed25519_backup` and root's) without a `.pub` file; `sudo cybershield --decoys` shows each decoy, whether it is intact and watched, and how many times something read it.
- **Vault seals**: daily (and `sudo cybershield --seal`) count, last digest and time of the last entry, copied to the evidence folder and the mirror folder; `--verify` checks every copy and reports a vault that no longer matches a seal.
- The triage console's Learn tab: **"Which risk does this alert touch?"** with a button that opens the scenario in the risk centre (`--risk-centre-gui`).
- Academy: M10 on managing risk (owners, decisions, appetite, control tests, KRIs, the loop with detection); M5 on seals and narrow benign explanations. Glossary: eight terms (65 in all).

### Changed
- **The risk register counts only the triage queue**: alerts that reached the queue in the last 90 days and were not closed as false positive or benign, a burst in the same second once; the evidence line names the count per rule. Below-threshold, excepted and explained detections no longer raise a risk you cannot triage.
- `--top` shows *explained*, *excepted* and *not queued* in the state column, with a legend.
- `--verify` says between which two entries the chain broke.
- Scenarios carry asset, vulnerability, cause, event, consequence, why the impact, early warning, physical side and the meaning of each treatment; controls carry their type (preventive, detective, corrective, recovery) and test frequency. Both validated.
- `--days` has no fixed default any more (30 for `--except`, 180 for an accepted risk).

### Fixed
- CI failed on 4.30.0 and 4.31.0 because `SHA256SUMS.txt` was not regenerated after the last edits of those versions (their rewritten commits carry the right file). A new test (`tests/test_checksums.py`) runs the same checks as CI, so a stale checksum file fails locally before a release.
- The installer printed "v4.27" in its banner, the service description and its last message since 4.27: it now reads the version from the engine.
- The release workflow failed for 4.31.0 when the release was created at the same moment by the content-pack upload (`Release.tag_name already exists`): it now creates the release only if missing, accepts that race, always attaches the installer and refreshes the notes.

## [4.31.0] - 2026-12-09 (content 2026.12.09.10)
### Added
- **Risk register** (`cybershield --risks`, dashboard **Risk > Risk register**): six scenarios for a home computer (ransomware, online account takeover, laptop or disk stolen, remote intrusion, malware staying hidden, data loss), likelihood and impact 1-5, inherent and residual risk on a 5 x 5 matrix (Low <= 4, Medium <= 9, High <= 16, Critical). Related detections of the last 90 days not closed as false positive or benign raise the likelihood (+1, +1 more if one was confirmed); each control in place lowers likelihood or impact by a stated amount (half for PARTIAL). Lists the treatments that would lower each risk most. Scenarios live in `controls.json` and are validated with the content.
- **Privacy scan** (`cybershield --privacy-scan`, **Risk > Privacy scan**), read-only: personal files outside encryption by folder, virtual machine disks and ISO images, links already pointing into an encrypted volume, and leaks (Trash, thumbnails, the recently-opened list, Downloads older than 30 days, unencrypted swap, OpenSnitch history in a file, Firefox and Thunderbird profiles), with what to do.
- Control **CTL-PRIVATEDATA** (personal data kept in an encrypted volume; CIS 3.6, 3.5, 3.2; ISO/IEC 27001 A.8.24, A.8.10). When the disk is not encrypted but this control passes, `--controls` names it as a compensating control.
- **Disk nearly full**: rule **cs-lin-038** (score 7.1, queued) from health-monitor lines `DISK_LOW` (90%) and `DISK_CRITICAL` (97%) for `/` and `/var/log`, `DISK_OK` under 85%, one line per crossing; full lesson in M1, playbook "Disk nearly full", Wazuh rule 100252; **System disk** line in `--doctor` (warning at 90%, failure at 97%).
- **Evidence on an encrypted volume**: `sudo cybershield --set-evidence-dir FOLDER` (recorded in the vault, kept by the installer); reports are refused while a folder under /media, /mnt or /run/media is not on a mounted volume, instead of being written unencrypted in its place.
- `sudo cybershield --archive-evidence FOLDER [--to DIR]`: tar archive (owners, modes and times kept), compared with the folder (`tar --compare`), SHA-256 sidecar, digest sealed in the vault; the original is not touched.
- References: CIS 3.2, 3.5, 3.11; ISO/IEC 27001:2022 A.8.6, A.8.10; NIST CSF 2.0 PR.IR-04. Glossary: "Risk register" (57 terms).

### Changed
- **Backups assessed more fairly**: no automatic backup but regular copies by hand to an external disk (a new question in `--risk-profile`) is PARTIAL, not FAIL; Timeshift settings readable only by root give UNKNOWN ("needs sudo") instead of "no backup".
- `--risk-profile` and the dashboard questions include that question (five in all).

### Fixed
- Output cut short (`cybershield --controls | head`) no longer ends with a `BrokenPipeError` traceback.

## [4.30.0] - 2026-12-09 (content 2026.12.09.9)
### Added
- **Risk: control self-assessment** (`cybershield --controls [CTL-ID]`, dashboard **Risk** menu). Fifteen controls for a home Linux computer, eleven checked on the machine with the evidence and command shown (security updates pending; automatic updates, Linux Mint's or unattended-upgrades; operating system end of support; disk encryption under /; ufw enabled with incoming refused; SSH with passwords, RDP or VNC listening on the network; Timeshift or Déjà Dup schedules; screen lock and idle delay; daily account in sudo; CyberShield, auditd and clock synchronisation; AppArmor) and four declared (an offline or off-site backup copy, restore tested in the last six months, two-factor sign-in on important accounts, incident contacts written down). Each shows why it matters, the related control insurers commonly ask about, the fix, and its CIS Controls v8.1 Safeguard (with Implementation Group), NIST CSF 2.0 subcategory and ISO/IEC 27001:2022 Annex A control. A weighted **posture** and **priorities** ordered by the points each fix would add.
- `cybershield --risk-profile` and **Risk > Questions only you can answer**: the declared answers, stored only in `~/.config/cybershield/risk-profile.json` (0600).
- **Academy M10, "Risk: from alerts and controls to decisions"**: risk in ISO 31000:2018, ISO/IEC 27005:2022 and NIST SP 800-30 Rev. 1; a ransomware scenario on this computer (threat, vulnerability, likelihood, impact, controls); evidence versus declarations; inherent and residual risk and the four treatments; how insurers look at controls (the key controls they commonly ask about); FAIR; the limits of a self-assessment. Ten glossary terms (56 in all).
- References (verified 2026-12-09): CIS Controls v8.1 (17 Safeguards), ISO 31000:2018, ISO/IEC 27005:2022, NIST SP 800-30 Rev. 1, FAIR; NIST CSF 2.0 subcategories for risk and protection; ISO/IEC 27001:2022 A.8.1, A.8.8, A.8.13, A.8.20, A.8.24.
- Content packs carry `controls.json`, validated before use (known checks, answers, weights, references, fixes without placeholders or refused commands). Content 2026.12.09.9 needs engine 4.30.0.

### Changed
- Placeholder detection is precise: `<PATH>`, `SESSION_ID`, `/etc/sudoers.d/FILE` are refused; lsblk's `NAME,SIZE` columns are not.
- Dashboard result windows scroll and keep wrapped lines indented.

## [4.29.0] - 2026-12-09 (content 2026.12.09.8)
### Added
- **Log rotation** for CyberShield's own logs (`/etc/logrotate.d/cybershield`: fim, health, behaviour and installer logs, weekly or at 20 MiB, 8 compressed copies, the newest kept uncompressed); removed by the uninstaller.
- **`--doctor` resource checks**: the service's CPU (average since it started) and memory, warning above 5% of one core or 300 MiB; the auditd event rate over the last 10 minutes and the programs started per minute in login sessions, warning above 2000 events/min or when the kernel dropped events because the audit queue was full (`auditctl -s`); the size of the logs, their rotated copies and the vault, warning when a log passes 100 MiB (rotation not running) or the vault 1 GiB; and whether log rotation is configured.

### Fixed
- **No lines lost on rotation**: when a followed log (auth.log, audit.log, syslog, Suricata's, CyberShield's own) was rotated, the lines written to it since the last read (up to 3 s) were skipped. The follower now finishes the renamed file (found by its inode in the same folder) before reading the new one, also when the rotation is seen before the new file exists, and completes a line cut at the rotation.
- A log just rotated (created empty, as dpkg.log is each month) opened the 3-minute package-installation window; only a package log with content counts now.

## [4.28.0] - 2026-12-09 (content 2026.12.09.8)
### Changed
- **Commands that run as shown.** No step of a playbook or teaching card has a placeholder to edit by hand any more (`<PATH>`, `<NAME>`, `<SESSION>`, `SESSION_ID`, `FILE`...). Steps take the file, address, account, terminal, audit session, Suricata SID, system call or program from the alert's line; when the line lacks it, the step's new `without` command finds the value instead, with a note saying so. Ending an unknown session finds the session on the alert's terminal, shows it and asks before ending it.
- **Field explanations for this line's values**: a lesson's words written for its example are adapted to the alert (`pam_unix(su-l:auth)` is explained as su -l, not sudo), each PAM service is named in plain words, `uid`/`euid` say who started the program and with whose rights, and remarks that only fit the example are dropped. Fourteen lesson explanations that described only the example were made general.
- Content packs are refused if a command has a placeholder or a step needs a value from the alert with no `without` command (engine 4.28.0 or later).

### Added
- **GUI tests**: the triage console (all six tabs; the Learn tab's questions, copyable steps, real evidence and no placeholders) and the dashboard's Learn menu (Academy, lab exercises, glossary) are opened on a virtual display in CI (`xvfb-run`; `CYBERSHIELD_GUI_TESTS=1` makes a missing display a failure rather than a skip).

### Fixed
- `cybershield --explain` and the dashboard's rule card failed on rules without an ATT&CK technique (cs-lin-010, 022, 023, 029).

## [4.27.1] - 2026-12-09 (content 2026.12.09.7)
### Changed
- The console's **Learn** tab is back to cards and copyable commands (4.26.0 had replaced them with one block of text), now as questions and answers about the alert: 1. What happened? (the real log line, field by field, and the process tree) 2. What is it? 3. Why did it happen? (the rule's logic, when it is harmless, when it is an attack, the attacker's side) 4. Why does it matter? 5. What to do? (investigation step by step: command, expected output and how to read it) 6. Then respond, and why (the playbook's steps, each command with its reason) 7. Practise it safely. The tab scrolls; `cybershield --lesson` is unchanged.

## [4.27.0] - 2026-12-09 (content 2026.12.09.7)
### Added
- **Behaviour monitor**: the daemon follows programs started in login sessions (auditd `cs_exec`) with their parents and writes `/var/log/cybershield/behaviour.log`; replay runs it too.
- **cs-lin-036** Shell started by a browser, document viewer, office suite or mail client (T1203; packaged helper scripts excluded) and **cs-lin-037** Program run from Downloads (less than an hour after arriving) or from /tmp, /var/tmp, /dev/shm (T1204.002, medium, recorded): Sigma rules, teaching cards, full Academy lessons, a lab for cs-lin-037, corpus samples, Wazuh rules and ATT&CK layer.
- **CodeQL** code scanning workflow (Python, security-extended, on push, pull requests and weekly; CodeQL Action v4).

### Changed
- Closing an alert as a false positive suggests an exception already filled in from the alert (path, program, address or account; the note as reason).
- Academy module M8 is now "Execution: malicious files, agents and automation" (37 lessons).

## [4.26.1] - 2026-12-09 (content 2026.12.09.6)
### Fixed
- cs-lin-019 alerted twice at 10:18 on AIDE's daily check rotating its own report (`rm`, `gzip`, `mv` of `/var/log/aide/aide.log*` by `_aide`, outside any session; seen on 2026-12-09). Excluded by file, like dmesg and process accounting; any other file in the same event still alerts. The lesson mentions it.
- A lesson applied to a real alert showed "(not in this line)" for fields written with another service or process id (`pam_unix(su-l:auth)` against the example's `pam_unix(sudo:auth)`, `sshd[1234]` against `sshd[7781]`); they are now matched as fields.

## [4.26.0] - 2026-12-09 (content 2026.12.09.5)
### Added
- **File quarantine**: `sudo cybershield --quarantine PATH --reason TEXT`, `--quarantine-list`, `--restore QID --reason TEXT [--to PATH]`. Compressed, read-only, root-only store with SHA-256/MD5, owner, permissions, times, file type, AI indicators, optional YARA matches and the processes still running from the file; copy verified before removal; vault records; operating-system files, links and CyberShield's own files refused; restore checks the hash, never overwrites and restores owner, mode and mtime. `--doctor` checks the store stays root-only. The persistence, APT and AI playbooks contain with it; glossary term "Quarantine".
- **Lessons applied to the real evidence**: `cybershield --lesson ALERT` and the console's Learn tab quote the alert's whole log line (now kept with each detection), show the recorded value of each field the lesson explains and adapt the investigation commands to the alert's path, address or account.
- Case studies explain the investigation **step by step, each step quoting the recorded lines** it relies on (audit command lines decoded); validation checks every cited line exists.

### Removed
- Quizzes (`--quiz`, the questions of the case studies) and `--solution` (the summary is now part of `--replay`): the Academy teaches by explanation from the evidence.

## [4.25.0] - 2026-12-09 (content 2026.12.09.4)
### Added
- **Replay and case studies**: `cybershield --replay CASE` runs a case's recorded log lines through the daemon's own pipeline (rules, audit event assembly, correlation on event time, process lineage) without writing anything, shows the detections and quizzes the analyst; `--solution CASE`; `--case-studies`. Two cases in `rules/learn/cases.json` (content): "night-ssh" and "helpful-download". Cases are part of signed content packs; validation replays them and refuses a pack whose cases no longer produce their expected detections. Also in Learn > Academy.
- **Process lineage**: detections with a process id carry its parent chain (from /proc, or from auditd `cs_exec` records when the process has ended); shown in the console summary and on the incident report's summary page.
- File integrity monitoring watches per-user systemd units (`~/.config/systemd/user`, T1543.002).

### Changed
- `--academy` no longer says "the rest show the teaching card" when every rule has a full lesson, and lists the case studies.
- The cs-lin-015 lesson describes what is watched exactly.

## [Content 2026.12.09.3] - 2026-12-09
Content pack only (no engine change; needs 4.24.0): `sudo cybershield --update-content`.
### Added
- 9 full Academy lessons: M6 credential access and discovery (cs-lin-024, 025), M7 network detection and command and control (cs-lin-004, 009, 010, 027, 028) and M8 automated and AI-driven activity (cs-lin-026, 033). All 35 Linux rules now have full lessons; samples use the real formats of auditd, Suricata fast.log, OpenSnitch and CyberShield's FIM.

## [Content 2026.12.09.2] - 2026-12-09
Content pack only (no engine change; needs 4.24.0): `sudo cybershield --update-content`.
### Added
- 12 full Academy lessons: M2 accounts and authentication (cs-lin-003, 011, 012, 005, 006, 008, 017) and M3 privilege and confinement (cs-lin-001, 002, 007, 029, 030), each with an annotated sample line that triggers its rule, a step-by-step investigation with example output, indicators and a quiz. 26 of 35 rules now have full lessons.

## [4.24.0] - 2026-12-09
### Added
- **Signed content updates**: the program's content (rules, references, teaching cards, glossary, playbooks, Academy; `rules/content.json` gives its version) ships as reproducible content packs (`tools/content_pack.py`) signed with Ed25519 and published in the GitHub releases. `cybershield --check-content` / `sudo cybershield --update-content [PACK]` verify the signature against the trusted key, extract only the expected files and check them against the manifest, refuse packs that need a newer engine or are not newer, validate the content (complete rules, resolved references, lesson samples that still trigger their rules, no dangerous commands), show the changes per kind of content and apply only after APPLY, with a vault record and a backup; `sudo cybershield --rollback-content` restores it.
- `sudo cybershield --trust-content-key FILE.pub` installs the signing key and records its fingerprint in the vault; `--doctor` **Content** check: installed version, key against the vault, references verified more than 365 days ago.
- Dashboard: **Content updates** window (check only); the learning windows (Academy, Lab exercises, Glossary) are grouped in a **Learn** menu so the header fits 1366-pixel screens.

### Changed
- The installer keeps content that is newer than its own (applied with `--update-content`) and still updates the engine.

## [4.23.0] - 2026-12-09
### Added
- **CyberShield Academy** (`rules/learn/academy.json`): 9 modules covering all 35 Linux rules with levels, prerequisites, objectives, concepts and key terms; `cybershield --academy [MODULE]`, `--lesson RULE`, `--quiz RULE`; progress (lessons read, best quiz score, labs detected) kept in the learner's home folder; dashboard **Academy** window; link from the console's Learn tab.
- 14 full lessons (M1 clock, M4 persistence, M5 defence impairment): concept, the rule's logic generated from the compiled rule, an annotated sample line (tested to trigger its rule), step-by-step investigation with example output and interpretation, benign/malicious indicators, quiz with explanations.
- auditd now watches the APT sources, keyrings and hook folders (key `cs_persist`), so investigations of cs-lin-034/035 can name the program and session that wrote the file.
- Playbook **local-auth-failure** for cs-lin-011/012 (sudo, su, login, screen lock): steps by account and terminal instead of by network address.

### Fixed
- cs-lin-019 alerted on the daily deletion of the oldest process-accounting archive (`/var/log/account/pacct.N.gz`, acct package; seen on 2026-12-09). Excluded by file; deleting or truncating the live `pacct` still alerts.
- The SSH-key playbook pointed to `ausearch -k cs_persist` for every account, but auditd watches only `/root/.ssh`; it now also searches the commands of login sessions (`cs_exec`) and says when only the FIM record exists.

## [4.22.1] - 2026-12-09
### Fixed
- On screens about 768 pixels high, the triage console lost its bottom bar (Exit, Block, Popup, Export buttons and the footer) and the dashboard lost its footer: the windows were taller than the screen and the bars were packed last. Windows now fit the screen height, and the bars are packed first at the bottom, so the tabs shrink instead. Checked on a 1366x768 screen.

## [4.22.0] - 2026-12-08
### Added
- **Response playbooks** (`rules/learn/playbooks.json`): 15 playbooks covering every Linux rule (cron, systemd, SSH keys, preload, APT trust, accounts, password guessing, privilege use, logging tampering, decoy credentials, network alerts, automated/AI activity, clock, AppArmor, generic), in NIST SP 800-61r3 phases, each starting with preserving the evidence. Steps that change the system are marked `[CHANGES]`.
- `cybershield --playbook ALERT|RULE` fills the commands from the alert's log line (path, IP, account, program; shell-quoted, unknown values left as `<PATH>`...) and shows the steps already recorded; `sudo cybershield --playbook ALERT --step N --result done|skipped|not-applicable --note TEXT` records a step in the vault (`RESPONSE` record, not a detection).
- Triage console tab **6. Response**; glossary term "Playbook".

## [4.21.0] - 2026-12-08
### Added
- **Time-limited detection exceptions**: `sudo cybershield --except RULE --match TEXT --reason TEXT [--days N]` (1-90 days, default 30), `--unexcept EXC-ID --reason TEXT`, `--exceptions`. An exception covers one rule and one text of its log line, never a whole rule. Covered detections are still recorded in the vault and the SIEM export, marked `[excepted by EXC-… until …]`, but not queued or notified; after the end date they are queued again.
- Each change is recorded in the vault with who, why, until when and the SHA-256 of `/etc/cybershield/exceptions.json` (root-writable, readable by the `cybershield` group). Removed and expired exceptions are kept as history.
- `--doctor` **Detection exceptions**: active count, a warning 7 days before one expires, and a failure if the file differs from the version recorded in the vault.
- Closing an alert as a false positive (`--verdict fp`) suggests the exception command; new glossary term.

## [4.20.1] - 2026-12-08
### Fixed
- `--lab` right after an installation was not detected: for 3 minutes after dpkg, apt or the CyberShield installer write their log, file changes are attributed to the package (`context=package-manager`) and the rules ignore them (seen on 2026-12-08: `cs-lab` cron file created 1.5 min after installing). The lab now explains this and waits until that window closes before running anything.
- A cron job, `/etc/ld.so.preload` entry or SSH key created during a package run but shipped by no package (`dpkg -S`) now still alerts (`context=package-script`), as APT sources, keys and hooks already did. systemd units are left out: packages enable services with `.wants` links that no package owns.
- The end of a lab reports how many alerts were actually closed.

## [4.20.0] - 2026-12-08
### Added
- **Guided lab exercises**: `cybershield --lab` lists the 18 rules with a lab; `cybershield --lab RULE` (as the normal user) shows the command and its undo, asks for RUN (or `--yes`), runs it, waits up to 120 s for the expected detection in the SIEM export and reports the delay. The undo always runs (also on Ctrl+C or an error). One `LAB` record goes to the vault (start time, result, undo state), and the exercise's queued alerts, including the one raised by the recording's own sudo, are closed as benign with the exercise id. The console's Learn tab shows the command.
- **Glossary**: `cybershield --glossary [TERM]` with 43 terms (`rules/learn/glossary.json`): definition, where it appears in CyberShield, related provisions. Dashboard windows **Glossary** and **Lab exercises**.
- `--doctor` **Hardware clock (RTC)** check: warns when the RTC is kept in local time or is more than 60 s away from the system clock.

### Fixed
- A timestamp token without a TSA name (DigiCert leaves it empty, shown as "unspecified") now names the certificate that signed it ("signed by DigiCert ...").
- `LAB` records are kept out of the detection lists like other vault records.

## [4.19.3] - 2026-12-08
### Changed
- DISCLAIMER.md is now the usual short MIT-style notice: provided "as is", without warranty, used at your own risk, no responsibility of the author for any use, misuse, failure, damage or decision; only on systems you own or are authorised to test. The installer, reports, console, README, NOTICE and SECURITY use the same wording. `--disclaimer`, `READ` in the installer and the accepted version's SHA-256 in the vault are kept.

## [4.19.2] - 2026-12-08
### Added
- **DISCLAIMER.md**: full terms of use in English and Portuguese (nature of the software, no warranty, limitation of liability within what the law allows, the user's responsibility and lawful use, reports and legal references, third parties, indemnity, applicable law). It complements the MIT License, which is unchanged.
- `cybershield --disclaimer` shows it; it is installed in `/etc/cybershield/` and bundled in the `.run`.
- The installer shows a fuller summary, offers `READ` to show the whole text before typing YES, and records in the audit vault the SHA-256 of the DISCLAIMER.md accepted.

### Changed
- The legal notice in every report, the report footer, the triage console, the Windows installer, README, NOTICE and SECURITY now state the same terms.

## [4.19.1] - 2026-12-08
### Fixed
- A refused timestamp was saved as `<report>.tsr`, so `--reports` listed the report as timestamped. A reply that is not "Granted" (or that covers another digest) is no longer kept, and the message now gives the TSA's reason (status description and failure info). Seen with FreeTSA on 2026-12-08: "Rejected: Error during serial number generation", a fault on the TSA's side.
- Files written by root next to a report (`.tsr`, `.p7s`, `.sha256`, `.json`, `.case.jsonld`, and a supplementary report) were readable by root only; they now get the report's owner and group, with no more permissions than the report.
- The decoy in `/root/.aws` failed with a misleading "No such file or directory" from `install -d` when `/root` cannot be written (immutable or read-only). The installer now creates the folder with `mkdir` and prints the real reason.

### Changed
- `--verify-report` checks the timestamp signature against the system trust store when no `--tsa-ca` is set, so tokens from commercial TSAs (DigiCert, Sectigo) are fully verified without extra files.

## [4.19.0] - 2026-12-08
### Added
- **Exhibit numbers**: every acquired file is an exhibit (EX-01, EX-02…) with a description, cited in sections D, E and G, in `ACQUISITION.log` and in the CASE/UCO export.
- **Optional MD5 and SHA-1** (`--extra-hashes md5,sha1` at install) next to SHA-256, in the report and in `ACQUISITION.md5` / `ACQUISITION.sha1`, with a note that they are only for comparison with other tools.
- **RFC 3161 trusted timestamps** (`--tsa URL` at install, `--timestamp-report FILE`): only the report's SHA-256 is sent; the `.tsr` token is checked (status Granted, same digest) before it is kept, and the timestamp is recorded in the audit vault. Offline export still works and says how to timestamp later.
- **Detached CMS signatures** (`--sign-report FILE --cert C --key K`) in `.p7s`, recorded in the vault.
- **Peer review records** (`sudo cybershield --review-report FILE --outcome agreed|agreed-with-comments|disagreed --note …`) bound to the exact SHA-256 of the file; a self-review is flagged.
- **Supplementary reports** (`sudo cybershield --supplement FILE --reason …`): `-S1`, `-S2`… name the original, its digest, the reason and the reviews; the original is never changed.
- **CASE/UCO JSON-LD export** (`.case.jsonld`) and the report data (`.json`) next to every report.
- `--verify-report` now also checks the timestamp token, the signature and lists the reviews.
- `--reports` (every report and what protects it) and `--report-guide` (each section, why it is there, the provision it follows and how to check it); both also in the new console tab **5. Reports** and the dashboard's **Reports** window.

### Changed
- Reports are written to `SOC-Reports/`; reports in the earlier `Relatorios-SOC/` folder are still listed and verified.
- Section D is now "Exhibits and acquisition log"; the triage console's title shows the running version.
- Vault entries can hold up to 600 characters of text (was 180), so long report names, TSA details and review notes are kept whole.

## [4.18.0] - 2026-12-08
### Added
- **Verified reference table** `rules/references.json`: 74 provisions (NIS2, GDPR, ISO/IEC 27001:2022 Annex A, NIST CSF 2.0, NIST SP 800-61r3, ISO/IEC 27037:2012, 27041:2015, 27042:2015, RFC 3227, SWGDE, ACPO, and the Portuguese Decree-Law No. 125/2025 and Law No. 58/2019), each with document, edition, provision, title and source, checked on 2026-12-08 against the official texts or the standards' published tables of contents.
- Rules cite provision ids (`cybershield.references`); the compiler builds the printed line (e.g. `NIS2 Art. 23(4)(a) | GDPR Art. 33(1) | ISO/IEC 27001:2022 A.8.16 | NIST CSF 2.0 DE.CM-09`) and rejects unknown ids.
- `--explain` lists the related provisions with their titles; reports map each method step to its provisions (C), list the provisions related to the detection and when notification duties apply (F), and end with **L. References**.
- `--jurisdiction EU|PT` (installer, kept across reinstalls): PT adds the Portuguese provisions after the EU ones (RJC Art. 27(1), 40(1), 42(1), 42(3), 44(1); Law 58/2019 Art. 3).

### Changed
- Citations are pinpoint and dated: `NIST SP 800-61` is now `NIST SP 800-61r3` (Rev. 2 was superseded in April 2025), ISO standards carry their edition, SWGDE documents their version (18-Q-002-1.0, 18-Q-001-2.1).
- Rule mappings reviewed: GDPR Art. 33(1) is cited only where a detection can indicate unauthorised access to data (e.g. root-UID account, decoy credentials read, IDS priority 1), no longer on routine sudo or account events; NIS2 Art. 23(4)(a) only on likely-incident detections, Art. 21(2) points on the others.

## [4.17.1] - 2026-12-08
### Fixed
- `cs-lin-019` still fired twice on every boot (seen on two real boots with v4.17.0), both from the `dmesg` rotation:
  - `rm -f` of a rotation that did not exist fails with ENOENT and auditd then writes only the folder (PARENT) record. An event that failed because the file was not there deleted nothing and no longer alerts; a failure for any other reason (e.g. permission denied on a real log) still does.
  - `gzip` opens the folder first, so auditd records PARENT `/` and the bare name `dmesg.0`. A bare name is now resolved from the event's command line (PROCTITLE) only when an absolute argument ends in exactly that name, so the command line can never turn the name into another file.

## [4.17.0] - 2026-12-08
### Changed
- **International English only.** Every text of the program and of the reports is now in English: terminal output, notifications, the triage console, the dashboard, the Linux PDF and text reports, the Windows console, the learning cards (`rules/learn/linux.json` now holds plain English strings) and the installers. The Portuguese texts and the language prompt are removed; `--lang` (Linux) and `-Lang` (Windows) are still accepted so older unattended scripts keep working, and are ignored with a note. A `lang` key in an existing configuration is ignored, and the installer no longer writes it.
- The OpenSnitch configuration backup is now `default-config.json.before-cybershield`; an existing `.antes-cybershield` copy from an earlier version is kept and still used as the original.
- The legal notices in `README.md`, `NOTICE` and `SECURITY.md` keep their Portuguese version next to the English one.

## [4.16.2] - 2026-12-08
### Fixed
- `cs-lin-019` path judgement, from the real boot of the author's machine: a relative file name is completed with the folder of the operation (auditd's PARENT item), not the process's working folder (`gzip` removing `dmesg.0`), and files that were not there (`nametype=UNKNOWN`, a failed `rm` of an old rotation) count as files of the event.
- `cs-lin-020` no longer fires when the shell trims its own history at `HISTFILESIZE`: the baseline keeps a 12-character hash of each history line (never the commands), and a shrink that only removed the oldest lines (and maybe appended new ones) is recorded as `TRIMMED`. Emptying the file, or removing lines from the middle or the end, still alerts.

## [4.16.1] - 2026-12-08
### Fixed
- **APT files and the package time window:** a source, key or hook created or changed within 3 minutes of package activity was taken as the package's, so the lab exercise right after an install (and anyone acting then) did not alert. APT files now count as the package's only if a package owns them (`dpkg -S`); otherwise the line says `context=package-script` and `cs-lin-034`/`cs-lin-035` still alert (e.g. an install script adding its own repository). Other categories keep the time window.
- `cs-lin-019` judges routine rotations by the **files**, not the program: the auditd records of one event (CWD, PATH) are now read together before deciding, and a rule can list `path_exclude` patterns. `dmesg.service` rotating `/var/log/dmesg` at boot (savelog: rm, gzip, mv) no longer alerts; `rm`, `gzip` or `mv` on any other log, or renaming `auth.log` to a dmesg name, still do, and the alert now lists the files.
- `cs-lin-019`: APT, apt-get, Synaptic and Linux Mint's Update Manager engine (aptkit, only outside a login session) recreating APT's own logs during an update are filtered.
- The installer no longer reloads unchanged auditd rules (a reload removes and re-adds them, which `cs-lin-021` reports); when it must reload, it notes it in `installer.log`.
- `--scan` also lists the changes the service recorded in the last 5 minutes, so it no longer says "0 changes" when the service saw the change first.
- `--top` prints triage states in Portuguese when the language is PT.

## [4.16.0] - 2026-12-08
### Added
- **Dashboard** (`cybershield --dashboard`, application menu): sensor status lights, quick and full scans and the root self-check through `pkexec`, the most severe detections of a period (aggregated), activities with ATT&CK hypotheses and Navigator export, and the learning card of the selected rule. PT and EN. Refuses to run as root.
- `sudo cybershield --scan quick|full`: integrity check and self-check on demand; `full` adds the vault's whole chain and a fresh AI-indicator read of every download. Changes go through the FIM log (same alerts as a scheduled scan); each scan is recorded in the vault (`CONFIG`).
- **Package trust**: FIM category `apt` (sources, keys, hooks) with `mode=` and `readable=` on each line. New rules `cs-lin-034` APT or dpkg hook added or changed (T1546.016, 7.8) and `cs-lin-035` APT repository or signing key added or changed (T1195.002, 6.7), package installations excluded, with learning cards and safe labs (comment-only files). Wazuh rules 100248 and 100249. Doctor: APT files not world-readable, keys no source uses.
- `--actors --activity ACT-ID --layer FILE`: ATT&CK Navigator layer of one activity (observed techniques, plus the closest group's documented techniques that were not observed).
- Application-menu entry (`/usr/share/applications/cybershield-dashboard.desktop`), removed by the uninstaller.

### Changed
- `--actors` compares **per activity** (same machine, at most 30 min between detections), not the whole period, and explains why rarity in ATT&CK reports can mislead (e.g. sudo).
- `--top` shows repeats of a rule in the same second once, as ×N; hours print without `.0`; Portuguese output when the language is PT.

## [4.15.1] - 2026-12-08
### Fixed
- `cs-lin-019` (log deleted or truncated) fired 6 times on every reboot of Linux Mint 22: boot and shutdown jobs recreate their own log in `/var/log` (gpu-manager, Xorg's `Xorg.0.log` → `.old`, mintsystem's `mint-adjust.py`, `ubuntu-system-adjustments` start/stop/adjust-grub-title). Each is filtered by one exact substring of the raw audit record: no terminal, no login session (`ses=unset`), that program name **and** that binary. The same program run from a terminal or SSH session, Python run by any other name, and shell redirection still alert (9 new corpus samples, 6 from the real Mint log).

### Changed (didactic)
- Learning card `cs-lin-019`: two more investigation steps: read the command, file and program of each record, and summarise by session and program (`ses=unset` with `ppid=1` is a boot service; `ses=N` is a person and deserves attention).

## [4.15.0] - 2026-12-08
### Added (professional, and didactic: learn while you defend)
- **Learning cards** for all 33 Linux rules, PT and EN, in the console's step format: what, why, attacker's side, investigation steps with commands, safe lab exercise (expected alert and undo command), references. Console tab **4. Learn / 4. Aprender** and `cybershield --explain RULE`. Marked "not part of the evidence"; never written to the vault or the reports.
- `cybershield --top N --hours H`: most severe detections of a period with their triage state.
- `cybershield --actors --hours H`: ATT&CK groups and campaigns with similar documented behaviour, weighted by technique rarity (ln((N+1)/(n+1))), at least 3 techniques, with the shared and undocumented techniques, a warning that this is not attribution, and the method explained. Offline data from ATT&CK 20.1 (`tools/attack_groups.py`, 230 groups and campaigns).

### Fixed
- The installer's own changes (its systemd unit) raised `cs-lin-015` after every reinstall: they are now treated like package changes (`/var/log/cybershield/installer.log`).
- `cs-lin-028` fired for browsers: OpenSnitch rules blocking trackers make a browser retry hundreds of times a day (862 for Firefox on the author's machine); browsers are left out, as in `cs-lin-027`.

### Next
- 4.16: the dashboard window (status, quick/full scan, top N, per-incident ATT&CK map and actor hypotheses) and the lab mode (`--lab`).

## [4.14.1] - 2026-12-08
### Fixed
- **Upgrading to 4.14.0 reported what already existed as new.** The integrity baseline written by 4.13 had no attribute or Downloads entries, so the first 4.14.0 scan raised `cs-lin-032` for folders already protected with `chattr +i` (e.g. /boot, /home, /root) and recorded every existing download as created. Categories the previous version did not watch now start with a baseline; the baseline records which categories it covers.
- **The service could not see `/tmp` and `/var/tmp`** (systemd `PrivateTmp=yes` gave it a private, empty copy), so `cs-lin-031/032` never fired there; found with the author's 4-minute test. The service now sees the real folders read-only (`ProtectSystem=strict` still applies), and `/dev/shm` is mapped read-only too.
- **OpenSnitch events were counted twice**: rsyslog can write each event twice (from journald and from the socket), which halved the `cs-lin-028` threshold. Identical events are now counted once.

## [4.14.0] - 2026-12-08
### Added (integration with a layered desktop, built from the author's real logs)
- **OpenSnitch**: connection events read from syslog (rfc5424; `--opensnitch-logging` adds the logger, the installer asks, the original configuration is kept). `cs-lin-027` AI model API contacted by a program other than a browser or editor (T1102, once per program every 10 min); `cs-lin-028` program blocked 10 times in a minute (T1071.001, correlation grouped by program). Checked on real OpenSnitch 1.7.2 events.
- **AppArmor / Firejail via auditd**: `cs-lin-029` AppArmor denial (context, once per profile every 10 min); `cs-lin-030` sandboxed program killed by seccomp (T1611 Escape to Host).
- **File attributes**: the integrity monitor reads the immutable and append-only flags (ioctl, no extra tools) of top-level folders, temporary folders, cron, account files and SSH keys. `cs-lin-031` attribute removed (T1222.002, not during package updates), `cs-lin-032` attribute set where malware hides.
- **Downloads**: new files recorded; files up to 20 MB scanned locally for AI API keys and endpoints; `cs-lin-033` (T1105) on a key or on an executable that calls an AI API. The key itself is never logged.
- `--doctor` reports whether OpenSnitch logs its connections.
- Correlation and suppression can be grouped by program (`PATH`), AppArmor profile or executable.

### Changed
- The integrity monitor reuses the hash of files whose size and modification time did not change (cheaper scans), and does not hash downloads over 200 MB.

### Not in this version
- AIDE scheduling (its daily check had not run since 3 December on the author's machine because the PC is off at 03:00): see the README; reading its report is planned with the artefact collection.
- Unicode clean-up of attacker-controlled text and pre-approved automatic containment move to v4.15.

## [4.13.1] - 2026-12-08
### Fixed
- **The installer stopped on the author's machine and left the service stopped.** `/root/.aws` was a link to a folder that does not exist, and planting the decoy through it failed (`install: cannot change owner ... No such file or directory`); with `set -e` the installer ended there, after it had stopped the service for the audit rule reload.
  - Decoys are never planted through a link or into something that is not a plain folder, and a decoy that cannot be planted is skipped with a warning: it can no longer stop an installation.
  - The installer starts the service again on any exit once it has stopped it, so a failed install never leaves the machine unmonitored.
- Reproduced with a dangling `/root/.aws` link and a real auditd: one decoy planted, 15 rules loaded, service started.

## [4.13.0] - 2026-12-08
### Added (defences against automated and AI-driven intrusions)
- **Decoy credentials (honeytokens)**, `cs-lin-024` (high 8.4, T1552.001): fake `~/.aws/credentials` for root and the installing user (only where none exists), read-watched by auditd; listed in `/etc/cybershield/honeytokens.list`; `--no-honeytokens` and the uninstaller remove them, a decoy changed by its owner is never deleted; backup tools filtered.
- **Rapid automated discovery**, `cs-lin-025` (medium 5.5, T1082): six different discovery programs in one auditd session within 20 s. New Sigma `value_count` correlation support (distinct values per group) and `group-by: ses` in the compiler and the engine's correlator.
- **AI coding agent run without confirmations**, `cs-lin-026` (medium 6.6, T1699 Direct Prompt Injection): `--dangerously-skip-permissions`, `--yolo`, `--trust-all-tools` in an execve record (s1ngularity pattern).
- **Real-time persistence detection**: auditd watches (cron, systemd units, `ld.so.preload`, `~/.ssh`) make the daemon run the integrity scan immediately.
- auditd rules: execve of login sessions (`cs_exec`), persistence (`cs_persist`), decoys (`cs_honeytoken`). `--doctor` checks every key and lists the decoys.
- Wazuh rules 100238–100240 (T1699 has no `<mitre>` block: Wazuh's ATT&CK database predates it).
- Tests on **real auditd 3.1.2 records** captured on a 6.x kernel, plus correlation window, per-session and distinct-program tests.

### Fixed
- Reinstalling raised alerts against itself (`cs-lin-021` for the audit rule reload): the installer now stops the service before touching the audit rules and restarts it afterwards.

## [4.12.2] - 2026-12-08
### Fixed
- **CI green again (red since 4.8.0).** Found from the author's CI log:
  - Windows PowerShell 5.1 passes a JSON array down the pipeline as one object, so `-Coverage` saw no rules (PowerShell 7 was fine) and the rule loader relied on the same behaviour; both now unroll the array.
  - Two popup-threshold tests assumed they ran as root; CI runs them as a normal user. The release workflow stops on failing tests, so **v4.12.1 has no signed release**: v4.12.2 is the first signed release with the popup setting.
- **Reproducible build under any umask.** The file modes go into the archive, so a user with umask 002 (Mint, Ubuntu) built a different `.run` than root. The build now sets `umask 022`; a test builds with 002, 022 and 077 and compares.

### Changed
- The full test suite is also run as a non-root user before every delivery.

## [4.12.1] - 2026-12-07
### Added
- **Popup threshold chosen from the console** (button *Popup: ≥ 7.5*: critical only, high and critical, medium and above, every alert, never, or a custom score 0.0–10.0 with its CVSS band shown as you type) or with `sudo cybershield --set-auto-open SCORE|off`: polkit password, atomic write keeping the other settings and the file's owner/mode, recorded in the vault as a `CONFIG` entry (Wazuh rule 100202), warns when the choice is below the profile's queue threshold.

### Fixed
- **auditd log-deletion rules (cs-lin-019) were rejected by the kernel** (`Invalid argument`): a rule may hold only one `exe` field. Only logrotate is excluded in the kernel rule now; journald and dpkg stay filtered by the Sigma rule. Found by the author with `--doctor` (4 of 6 rules loaded); reproduced with `auditctl` on a 6.x kernel; after the fix all 6 rules load (`auditctl -R`, exit 0) and real auditd 3.1.2 events raise cs-lin-017 (`touch /etc/passwd`) and cs-lin-019 (delete and truncate under `/var/log`) end to end. `auditctl -l` shows `exe!=` as `exe=` (display only: the exclusion works).
- Installer: auditd rules are reported as loaded when `auditctl -l` shows them, whatever `augenrules` returns (it can fail because of another package's rule); otherwise it prints how many of the 6 are loaded and what `augenrules` said.

## [4.12.0] - 2026-12-07
### Added
- **`cybershield --doctor`**: self-check of the service, rules (count and SHA-256), log sources, auditd rules, vault chain, FIM, heartbeat, NTP, vault disk space and remote mirror; exit code 0/1/2.
- **Heartbeat** every 15 min in the SIEM export (version, rules and their SHA-256, FIM files, NTP, uptime): not in the vault chain, never a detection; Wazuh rule 100203.
- **Clock health** (`/var/log/cybershield/health.log`): `cs-lin-022` NTP not synchronised 15 min after boot, `cs-lin-023` wall clock moved more than 2 min against `CLOCK_BOOTTIME` (suspend is not a false positive). Context rules, no ATT&CK technique.
- Forensic reports list the **clock events of the last 24 h** (Annex B, system examined) and the clock line of the summary counts them.
- **Signed releases**: `.github/workflows/release.yml` on version tags runs the tests, rebuilds the installer, writes a **CycloneDX 1.6 SBOM** (`tools/sbom.py`, validated against the official schema) and publishes both with **SLSA build provenance and an SBOM attestation** signed through Sigstore (`actions/attest@v4`). Verify with `gh attestation verify`.

### Fixed
- Reports for context rules (no ATT&CK technique) showed `- | -`; they now say "No ATT&CK technique (context rule)".
- README: the checksum command is `sh tools/update_checksums.sh`; the single-file instructions show attestation verification.

### Not verified here
- The release workflow runs only on GitHub (signing needs GitHub's identity token): its first run is on the v4.12.0 tag.

## [4.11.0] - 2026-12-07
### Added
- **File integrity monitoring** built into the daemon (no extra software): `authorized_keys`, cron, systemd units and enable links, `/etc/ld.so.preload`, shell histories, every 60 s; baseline in the vault folder (root only); one line per change in `/var/log/cybershield/fim.log`; changes during `dpkg`/`apt` marked `context=package-manager`.
- **auditd** support: `linux/audit/cybershield.rules` (account files, deletion/truncation under `/var/log`), installed and loaded by the installer when auditd is present, removed by the uninstaller.
- **9 rules** (persistence, stealth and defense impairment, the empty columns of the matrix), mapped on the official ATT&CK 20.1 data:
  - FIM: `cs-lin-013` SSH authorized keys (T1098.004), `cs-lin-014` cron (T1053.003), `cs-lin-015` systemd unit (T1543.002), `cs-lin-016` ld.so.preload (T1574.006, critical), `cs-lin-020` shell history cleared (T1070.003);
  - auditd: `cs-lin-017` account files edited outside the account tools (T1098), `cs-lin-018` audit/logging service or CyberShield stopped (T1685.004, ignored during shutdown), `cs-lin-019` system log deleted/truncated (T1685.006), `cs-lin-021` audit rules removed or auditing off (T1685.004).
- ATT&CK coverage: 17 techniques (was 9). Wazuh rules 100227–100235; Wazuh's older ATT&CK database gets the pre-v19 ids T1562.012 and T1070.002 (from MITRE's revoked-by data).
- Triage console: for FIM and auditd alerts, step 3 shows read-only commands to inspect the change (the file, its hash, the audit events) instead of the generic password/sudoers advice.
- 27 labelled samples (positive and negative, auditd raw and enriched formats), 6 FIM tests.

### Changed
- `cs-lin-010` (Suricata priority 3) is mapped to **no technique**: STUN, P2P discovery and protocol anomalies are not "Active Scanning" (pending since 4.6.2). Rules can now be context-only (`mitre: '-'`).
- `cs-lin-007` no longer fires on read-only commands (`sudo ls|stat|head|tail|grep|sha256sum /etc/sudoers`), found by the author.
- The service reads home folders read-only (`ProtectHome=read-only`, was `yes`), which FIM needs; it still writes only to the vault and `/var/log/cybershield`.

### Not verified here
- The auditd rules and the auditd log formats are written from the auditd documentation and real-format samples; the assistant's sandbox has no kernel audit. Test them on the machine (README, test plan).

## [4.10.0] - 2026-12-07
### Added
- **Alert lifecycle and cases** (from the professional review): new → acknowledged → closed with a verdict (true positive, false positive, benign) → reopened.
  - `sudo cybershield --ack | --close --verdict tp|fp|benign | --reopen <number or digest prefix> [--note "..."]`; *Acknowledge* and *Close case…* in the console (through `pkexec`).
  - Every action is a chained entry in the audit vault (who, when, verdict, note): the history of a case cannot be rewritten. `cybershield-triage.jsonl` is the group-readable index.
  - `--cases`: alerts grouped into incidents (same host and subject, gaps under 30 minutes) with their state.
  - `--metrics`: per rule and in total, false-positive rate, MTTA and MTTR (median), SLA breaches against each rule's SLA.
  - `--list` shows each alert's state and which threshold fills the queue; `--list --all` lists every detection from the SIEM export, also below the threshold (pending since 4.6.2).
- Wazuh rule 100202 also covers triage records. Triage records carry **no `rule_id`** in the SIEM export: a design caught before release, since with it, closing an alert would have re-triggered its rule in Wazuh.
- 6 tests: the full lifecycle in the vault, invalid references and root, incident grouping, metrics (FP rate, MTTA, MTTR, SLA), CLI output.

### Changed
- The console's window button is *Exit* / *Sair*, so it is not confused with *Close case…*.
- A digest prefix made only of digits is no longer read as a list number.

## [4.9.2] - 2026-12-07
### Fixed
- **The educational / MIT / no-warranty notice was missing from the 4.9 reports.** The 4.8 footer carried it; the new layout dropped it, so a report that looks like an expert report said nowhere that it comes from an educational tool. Found in the professional review requested by the author. Every page now ends with "Educational tool · MIT License · provided as is, without warranty · the author accepts no liability" (in PT for PT reports); the document-control table states the nature of the tool; annex J has the full legal notice; the text report too.

### Added
- **MITRE ATT&CK® trademark notice**, as MITRE's legal and branding guidance asks: "MITRE ATT&CK®" on first reference in the README, reports, coverage picture, Navigator layer and `--coverage`, and a statement that the project is not affiliated with or endorsed by MITRE.
- `NOTICE`: copyright, the no-warranty / no-liability statement (EN and PT), trademarks and the licences of third-party software used at run time, in CI and in the integrations. Shipped in the single-file installer.
- Disclaimer in Portuguese in the README and SECURITY.md; the README disclaimer now also covers the reports' limits and emulation only on authorised systems.
- The installer shows the terms (EN and PT) every time, also with `--yes`, and **records the acceptance** in the audit vault (who, how: typed YES or `--yes`, version). Wazuh rule 100202 now covers these records.
- Tests: disclaimer and MITRE notice in every report and language (footer on every page), the acceptance record in the vault, NOTICE/README/installer contents.

## [4.9.1] - 2026-12-07
### Changed
- **Report layout reviewed page by page**, asked for by the author. No layout standard exists for forensic reports (SWGDE and ISO/IEC 27037/27042 set the content), so the conventions of expert reports are followed:
  - running header (title, case ID) from page 2 and footer (classification, report ID, version, "Page X of Y") on every page;
  - a **document-control** table on the summary page (report ID, version, status, date, organisation, classification, distribution);
  - one label-column width (150 pt) for every two-column table; justified body text, left-aligned notes that hold long paths; bulleted lists with hanging indent; a rule under every section heading;
  - monospace for hashes, times, paths and commands, sized so a timestamp or file name never breaks; byte counts right-aligned with the locale's thousands separator; striped rows in long tables; absent values in italics;
  - ruled fields for handwritten custody entries, the final disposition and the signatures (name, role, signature, date for examiner, reviewer and authoriser), kept on one page;
  - a heading is never left alone at the bottom of a page, without leaving half-empty pages.
- Portuguese reports: decimal comma in scores, the audit-vault status in Portuguese, "(vazio)", and the rule's own English texts marked "(texto da regra, em inglês)".

## [4.9.0] - 2026-12-07
### Changed
- **Linux reports rewritten as forensic reports** (incident, volatile state, chain of custody), asked for by the author, following SWGDE 18-Q-002, ISO/IEC 27037/27042, RFC 3227 and the ACPO principles. A summary page for the SOC, then annexes:
  - A request, purpose, scope and **legal basis / authority**; B the system (OS, kernel, machine-id, hardware and serial, IPs, MACs, time zone, **NTP status**, boot time);
  - C the tool (**version and SHA-256 of the engine and rules**), the exact commands, the **impact of live acquisition** and deviations; D the **acquisition log** (UTC with milliseconds, bytes, SHA-256, command, collector) for each file;
  - E observed facts (the log line verbatim, never cut) kept apart from F interpretation ("consistent with", alternative explanations, recommended actions not performed, limitations);
  - G timeline (UTC); H chain of custody with rows to fill in by hand and the **disposition of evidence**; I integrity; J glossary and data-protection note; K declaration and signatures (examiner, reviewer, authoriser).
- "Page X of Y" on every page; PDF metadata (title, author, case). Reports are in **Portuguese** when the language is PT.
- Every evidence file is hashed as it is taken and listed in `ACQUISITION.log` (UTC, file, bytes, SHA-256, command, collector) next to `ACQUISITION.sha256`.
- One time format everywhere in reports and evidence: ISO 8601 UTC with milliseconds (`2026-12-07T21:41:04.123Z`).
- The one-page limit of 4.8.1 is replaced by the summary page; long evidence is excerpted (12 lines) with the full file in the evidence folder.
- Installer: `--org`, `--legal-basis`, `--examiner-role`, `--requester`, `--retention`, kept across reinstalls.
- Tests: every section in the three report types in both languages, the acquisition log matches the files, the timeline is ordered, config fields reach the report, the log line is never cut, page X of Y, the text fallback.

### Not changed
- Windows reports keep the 4.8 format; the Windows code from 4.7 on has not yet run in CI.

## [4.8.2] - 2026-12-07
### Fixed
- **Severity colours follow CVSS v3.1**, checked at the author's request. The Linux console had two colours (red for critical and high, blue for the rest) and the Windows console badge was always blue, even for a critical alert.
  - One table per engine, `SEVERITY_BANDS` (Linux) and `$script:CsSeverityBands` (Windows), maps the score to its CVSS v3.1 band and to the colours most scanners and SIEMs use: **Critical** 9.0-10 red, **High** 7.0-8.9 orange, **Medium** 4.0-6.9 yellow, **Low** 0.1-3.9 green, None grey. Dark shades keep the badge text at WCAG AA contrast (4.5:1).
  - Both consoles colour the badge from the score; desktop notification urgency also follows the score.
- `cs-lin-004` (Suricata Priority 1) said CRITICAL with a score of 8.8, which is High in CVSS v3.1: its level is now `high`. It was the only one of the 17 rules out of line.
- Tests: the bands at every edge (8.9 High, 9.0 Critical, ...), every rule's label matches its score band, distinct and readable badge colours, the Windows table equals the Linux one, notification urgency follows the score.

### Checked before release
- Applied on top of the published `main`, then: 220 pytest tests on Python 3.11 and 3.13, pyflakes, shellcheck, compiled rules, Wazuh rules and ATT&CK layer up to date, `SHA256SUMS.txt` valid and equal to the tracked files, CRLF + BOM on every PowerShell/batch file, `sigma check` with 0 errors and 0 issues against ATT&CK Enterprise 20.1, the Splunk and ES|QL conversions CI runs, and the single-file installer rebuilt byte for byte. PowerShell itself could not run in the assistant's sandbox: the Windows job in CI is the check for the Windows code.

### Docs
- README transparency note: ATT&CK mapping now v20; lists the coverage layer and the single-file installer.
- The single-file installer takes its timestamp from the last commit that changed a bundled file, so a docs-only commit no longer changes the `.run` and every release's installer can be rebuilt from its tag byte for byte.

## [4.8.1] - 2026-12-07
### Changed
- **Linux PDF reports fit on one page**, asked for by the author. The type size is unchanged (it was already small); instead:
  - repeated text was cut: the volatile report lists each file once (in its hash line) and writes the memory-dump commands with a `M=` folder variable; the integrity box went from 7 to 4 lines; the sign-off is shorter; the volatile report no longer repeats the master path in a custody box;
  - long evidence blocks (`who`, `last`, sockets) keep 14 lines and, only if the page still overflows, 8, 5, 3 or 1, each saying how many lines it left out. Blocks of up to 6 lines (the containment command, the raw log line) are never cut.
- The incident report now saves the `who` and `last` output it shows as evidence files (`incident_sessions_who.txt`, `incident_recent_logins_last.txt`), hashed at acquisition, so the lines a report leaves out still exist and are protected.
- Test: the three reports stay on one page with 400-line command outputs, long paths and a long log line.

## [4.8.0] - 2026-12-03
### Added
- **MITRE ATT&CK coverage**, asked for by the author:
  - `tools/attack_layer.py` generates an **ATT&CK Navigator layer** (`integrations/attack/cybershield_layer.json`) and a coverage picture for the README (`docs/attack-coverage.svg`) from the compiled rules, the labelled samples and the emulation results; the CI fails if either drifts from the rules;
  - cells are coloured by **validation level**, not by mere mapping: green = detected when the attack was emulated, amber = proven on labelled real log lines, grey = rule without evidence; each cell shows the level per platform (T1136.001: Linux emulated, Windows samples), so a green cell does not hide an unvalidated platform;
  - `cybershield --coverage` (Windows: `-Coverage`) prints the same coverage in the terminal; the installers copy the layer next to the rules.
- **Single-file Linux installer**, asked for by the author: `tools/build_linux_installer.sh` builds `dist/cybershield-dfir-linux-<version>.run`, a bash script followed by the engine, installer, uninstaller, rules, ATT&CK layer and LICENSE as a compressed archive.
  - It checks the archive's SHA-256 and every unpacked file before running anything, then runs the normal installer, so every `install-linux.sh` option works (`--uninstall`, `--check`, `--extract DIR`, `--installer-help` too).
  - Reproducible (sorted entries, commit time, `gzip -n`): the same commit gives the same file; CI builds it on every push and publishes it as the `linux-installer` artifact with its `.sha256`.
  - 5 tests: self-check, extracted files equal the repository, tampered payload refused, reproducible build, help without root.
- 8 tests for the layer: up to date, every rule technique and tactic present, unique entries, colours follow the evidence, a new rule without evidence is grey, a rule without a tactic tag is refused, the SVG shows every tactic and its gaps, the CLI reads validation from the layer.

### Fixed
- `SHA256SUMS.txt` of 4.6.2 listed Python cache files (`__pycache__/*.pyc`) that git does not track, so `sha256sum -c` failed in CI. Checksums are now generated from `git ls-files` by `tools/update_checksums.sh`, and CI fails if the list differs from the tracked files.

- **Wrong passwords are detected**, asked for by the author. Before, only SSH failures were (and only as brute force); a wrong password for sudo was a documented gap.
  - `cs-lin-011` (7.0, notifies): every wrong password typed for sudo, su, the login screen (LightDM/GDM), the Cinnamon screen locker or a polkit dialog, from the PAM `authentication failure` line. SSH stays with its brute force rule.
  - `cs-lin-012` (8.0): three failures for the same account within five minutes. It is a Sigma correlation with its **own id**, which the compiler now turns into a separate *escalation* rule: each failure still alerts and the third adds the higher alert (correlations without their own id keep the threshold behaviour of SSH brute force). Linux engine only; the compiler refuses it for Windows rules.
  - `cs-lin-002` now covers only successful `su` switches, so a failed su gives one alert (the password failure) instead of two.
  - Wazuh rules 100225 and 100226; 8 new labelled samples (sudo, su, LightDM, Cinnamon screen locker, polkit, GDM) and 3 negatives (SSH PAM failure, sudo session, cancelled prompt); 3 tests for the escalation path.

### Changed
- Mapped to **ATT&CK v20** (13 October 2026). None of the project's techniques changed id, tactic or status from v19.
- The testmynids emulation is listed under T1595 (its signature is Priority 2, rule `cs-lin-009`).

## [4.7.2] - 2026-12-03
### Fixed
- **Volatile evidence is hashed at acquisition.** The volatile capture (sockets, processes, sessions) was only hashed later, when the chain of custody was sealed, and the manual memory-dump steps (`gcore`, `/proc/<PID>/exe`, ProcDump) had no hashing step. Memory and live state change constantly, so a later dump never matches: the digest has to be taken at once. Pointed out by the author.
  - The volatile export writes `ACQUISITION.sha256` (sha256sum format) in the master folder and lists the digests in the report.
  - The console's Volatile State steps hash each file right after acquiring it, and step 4 verifies the working copy with `sha256sum -c` before looking at it (Linux and Windows).

## [4.7.1] - 2026-12-03
### Added
- **Report integrity steps**, asked for by the author:
  - every report (PDF, text and HTML) ends with a "Report Integrity" section: where its SHA-256 is, why it cannot be inside the report, and the commands to verify it (`sha256sum -c`, `--verify-report`, `--verify`);
  - the console's Chain of Custody tab has a step 5 on Linux (hash the report, seal it in the vault, verify it before handing it over) and the same commands on Windows.
- Windows: `-VerifyReport <file>` (sidecar and vault check, like `cybershield --verify-report` on Linux).

## [4.7.0] - 2026-12-03
### Added
- **Report integrity.** Every exported report (PDF/text on Linux, HTML on Windows) gets a SHA-256 sidecar, `<report>.sha256`, in `sha256sum -c` format. The digest is also **sealed in the HMAC-chained audit vault**: on Linux the console asks for it through `pkexec` after the export (or `sudo cybershield --seal-report FILE`); on Windows when run as administrator. Asked for by the author.
- `cybershield --verify-report FILE` compares a report with its sidecar and with the sealed digest. A sidecar alone only catches accidental changes (whoever edits the report can rewrite it); the sealed digest is what makes a deliberate edit detectable. Sealing refuses a report that no longer matches its sidecar.
- Wazuh rule 100202 (level 3, group `evidence`) for report seals, so the SIEM keeps its own copy of each report's digest.

### Note
- A report cannot contain its own hash (writing the hash changes the file), which is why the digest lives next to it and in the vault.

## [4.6.2] - 2026-12-03
### Fixed
- **Suricata alerts were all critical.** Every `fast.log` line scored 8.8 with T1190, so a `SURICATA STREAM excessive retransmissions` engine event (Priority 3, Cloudflare traffic during normal browsing) opened the console as an exploit attempt and offered to block a CDN address. Found by the author on his own PC. The rule is now split by Suricata priority:
  - `cs-lin-004` Priority 1: critical, 8.8, T1190 (unchanged id and Wazuh id 100213);
  - `cs-lin-009` Priority 2: medium, 5.3, T1595 (new, Wazuh 100223);
  - `cs-lin-010` Priority 3 and engine events: low, 3.1, T1595 (new, Wazuh 100224).
- The testmynids emulation expects `cs-lin-009` (its signature is Priority 2).

### Added
- **Known false positives next to each alert:** the compiler keeps each rule's Sigma `falsepositives`, and the Linux and Windows consoles and PDF reports show them, plus the rule's analyst note. The analyst still decides; the line only lists the usual benign causes.
- Labelled samples: the author's real retransmission line (→ `cs-lin-010`) and a Priority 1 exploit line (→ `cs-lin-004`).

## [4.6.1] - 2026-12-03
### Verified
- **Wazuh rules validated on a real Wazuh 4.14.11 manager** by the author: 15/15 test events with `wazuh-logtest`, and an end-to-end alert (failed `su` → `cs-lin-002` → agent → Wazuh rule 100211, level 9, MITRE T1078.003). This replaces the "not verified here" note of 4.6.0.

### Fixed
- Wazuh descriptions showed the score as `6.800000` (Wazuh prints an inserted JSON number with six decimals); the rounded score is now written into each rule.

### Documentation
- Wazuh guide: an agent installed earlier keeps its old manager address (apt ignores `WAZUH_MANAGER`); how to check it and move the agent, found while setting up the author's lab.

## [4.6.0] - 2026-12-03
### Added
- **Wazuh integration** (`integrations/wazuh/`): rules generated from the compiled Sigma rules by `tools/wazuh_rules.py` (stable ids 100200–100222, level from the score, MITRE technique; CI fails if they drift), agent `localfile` blocks for Linux and Windows, 15 test events and `logtest.py`, which checks every rule with `wazuh-logtest` inside your manager, and a guide for a Wazuh 4.14.11 Docker lab.
- The guide binds every Wazuh port to 127.0.0.1: the official compose file publishes them on all interfaces with default passwords.
- **Mirror on a volume mounted at login** (e.g. a VeraCrypt container): every 30 s the daemon copies to the mirror any vault entry it is missing, so entries written while the volume was unmounted arrive as soon as it is mounted. If the volume appears after the service started and the systemd sandbox keeps it read-only, the daemon exits once (status 75) and systemd restarts it with write access; it never does so for a volume that was already present, so there is no restart loop.

### Changed
- `--verify` distinguishes a mirror folder that is absent (volume not mounted) from one that has no entries yet, instead of reporting both as "not reachable"; nothing is written where an unmounted volume would be.

### Not verified here
- The Wazuh rules could not be loaded into a real Wazuh manager while they were written (no access to Docker Hub or the Wazuh package repository); they are checked for structure and against a reference matcher. Run `integrations/wazuh/logtest.py` in your lab.

## [4.5.2] - 2026-12-03
### Documentation
- The README, CHANGELOG, SECURITY, `docs/` and the emulation report now state clearly that the project was built with AI assistance (Claude, by Anthropic), what the author and the assistant each did, and that it is a learning project about how SOC/DFIR tools work and what the day-to-day work is like. Release v4.5.1 was tagged before this disclosure was added to the files.

## [4.5.1] - 2026-12-03
### Fixed
- Windows PowerShell 5.1: a test counted a single filtered result with `.Count`, which is empty in 5.1 for one object; wrapped in `@()`. The engine was checked for the same pattern and had none.
- Windows vault head: the in-memory key `Count` (which shadows the hashtable's own Count property) is now `Entries`.

## [4.5.0] - 2026-12-03
### Added
- **Adversary emulation:** `emulation/run_emulation.py` runs the Atomic Red Team tests in `emulation/plan.json` in a disposable VM (it refuses otherwise), restores `/etc/sudoers` after atomics that have no cleanup, and reports DETECTED / PARTIAL / MISSED / GAP-CONFIRMED per test from CyberShield's SIEM export. Guide: `docs/EMULATION.md`.
- **First results** (`emulation/results/`): the 6 Linux atomics and the SSH brute force were all detected when executed against a real Ubuntu 24.04 system.
- **Rules for the gaps found while mapping the atomics:** local account created with useradd (cs-lin-005), account with UID/GID 0 (cs-lin-006, critical), sudoers modified through sudo (cs-lin-007), shell or password changed for a service account such as `nobody` (cs-lin-008), member added to Administrators by SID (cs-win-4732). Log formats taken from the shadow-utils source and confirmed on a real system.
- SIEM export lines carry `rule_id`, also for alerts below the triage threshold.

### Changed
- When several rules match one event, the **most severe** one wins (a specific rule such as sudoers-modified beats the generic sudo rule).

### Known gaps (documented)
- Clearing the Windows *System* log (event 104) is not monitored; only the Security log is.
- Interactive `sudo visudo` does not show the file path, so only the generic sudo rule fires.

## [4.4.1] - 2026-12-03
### Fixed
- **ATT&CK v19:** the Defense Evasion tactic was split into Stealth (TA0005) and Defense Impairment (TA0112), and Clear Windows Event Logs moved from T1070.001 to **T1685.005** (Disable or Modify Tools). The 1102 rule is retagged; `sigma check` in CI caught the outdated tags.

## [4.4.0] - 2026-12-03
### Added
- **Real Sigma rules:** detection logic now lives in `rules/sigma/` as standard Sigma, validated in CI with the official `sigma check` and converted to **Splunk SPL** and **Elastic ES|QL** (download them from the `siem-queries` CI artifact). Brute force thresholds are Sigma 2.0 **correlation rules**.
- **Compiler** `tools/sigma_compile.py` generates `rules/sigma_rules.json` for the engines and refuses Sigma features the engines cannot evaluate, so no rule is silently weakened; CI fails if the JSON is out of date.
- **Labelled detection corpus** `tests/samples/`: 21 real-format Linux log lines (including lines from a Linux Mint 22 install) and 11 Windows events, each with the rule it must trigger or `null`; every rule has positive and negative samples.
- **Windows: detection on EventData fields** (`SubjectUserSid`, `IpAddress`, ...) instead of the rendered message, so rules work in any Windows display language; brute force is grouped by the `IpAddress` field and alert details are built from fields.

### Changed
- Sigma keyword matching is case-insensitive in compiled rules, as in the Sigma specification.
- Suricata rule matches `[Priority: ` (in Sigma, `*` in `[**]` was a wildcard); 4672 maps to T1078 Valid Accounts.

## [4.3.0] - 2026-12-03
### Added
- **Automatic console for severe alerts:** the notifier opens the triage console by itself for alerts scoring at or above `auto_open_min_cvss` (default **7.5**; `off` disables it). Only one automatically opened console exists at a time, so an attack cannot flood the desktop with windows; other alerts still get a notification. Asked by the installer (`--auto-open 7.5|off`) and re-read from `config.json` every 30 s.

## [4.2.0] - 2026-12-03
### Added
- **Desktop notifications:** `cybershield --notify` shows a notification for each queued alert with an "Open triage" button, and one summary notification when several alerts arrive together. Started automatically at login for members of the `cybershield` group (`/etc/xdg/autostart`); disable with `--no-notify` or in Startup Applications.
- **Regex rule patterns** (`pattern`) in both engines; invalid patterns disable only that rule.
- Reports and console show the **acting user** (who ran `su`/`sudo`) separately from the **target account**.

### Fixed
- `su` rule missed `su[PID]: FAILED SU …` lines; it now matches both formats and counts one attempt once (10 s suppression per acting user).
- `user=` inside `ruser=` was reported as a target account.
- `su` rule mapped to T1548.003 (that is Sudo and Sudo Caching); now T1078.003 Valid Accounts: Local Accounts.
- CI: `actions/checkout@v5` and `actions/setup-python@v6` (Node.js 20 deprecation).
- Linux installer failed on reinstall (`chown … Operation not permitted`): the append-only attribute blocks ownership changes even for root; it is now lifted and restored around them.

### Changed
- Installer profile accepts `LAB`, `PROD` or any minimum score from 0 to 10 (e.g. `6.0`).

## [4.1.1] - 2026-12-03
### Fixed
- Windows: second vault write failed because PowerShell passes `$null` to .NET as an empty string (`File.Replace`); found by CI.
- PDF section numbering when there is no custody section; installers accept `yes` in any case.

## [4.1.0] - 2026-12-03
### Fixed
- **Linux installer** copied the engine from `linux/linux/…` and aborted; it now resolves paths from its own location, installs the rules to `/etc/cybershield/`, writes `config.json` safely (no JSON injection) and supports `--yes` for unattended installs.
- **Detection never ran after install**: rules were not installed, so the daemon loaded zero rules.
- **Windows installer** had broken quoting and registered nothing; it is now `install-windows.ps1` (files, ACLs, key, SYSTEM scheduled task) launched by the `.bat`.
- **Windows CI passed without testing**: dot-sourcing the engine hit `exit`. The engine now only loads functions when dot-sourced, and CI runs real tests on PowerShell 5.1 and 7.
- **GUI blocked detection** (modal windows inside the monitor loop) and could not open from a systemd service. Detection and console are now separate processes.
- **UFW block was ineffective** behind existing allow rules; it now uses `ufw prepend`.
- Lost Windows events between polls (time-based window) → bookmark by `EventRecordID`.
- Log rotation, late-created log files and partial lines on Linux.
- Wrong Step 3 label in Portuguese when no IP was present; hardcoded `/home/mint` user.
- `SHA256SUMS.txt` did not match the code and was never checked; CI now runs `sha256sum -c`.

### Changed
- **Audit vault:** HMAC-SHA256 chain with a root-only key, head file to detect truncation, cross-check against the off-host mirror. Pre-4.1 vaults are archived on upgrade.
- **Rules:** log-source scoping, `keywords_none`, thresholds and suppression; SSH and Windows logon failures now alert at 5 failures/60 s per source IP; new rule for Security log cleared (1102). Generic CVE references (CVE-2024-6387, CVE-2021-3156) replaced by the relevant CWE.
- **Honest reporting:** removed the hardcoded "92 % confidence" and the unconditional "chain verified" text; reports show the real vault status. "RAM Dump" renamed to "Volatile State" because memory is not dumped automatically. CVSS fields are described as rule-level scores.
- **Least privilege:** console refuses to run as root; containment goes through `pkexec`; evidence folders are `0700`; systemd unit sandboxing tightened.
- Removed the committed `__pycache__` and unused playbook strings; single version number across files.

### Added
- `--list`, `--triage`, `--block`, `--version` (Linux) and `-List`, `-Triage`, `-Block` (Windows).
- pytest suite, PowerShell test script, shellcheck, pyflakes and PSScriptAnalyzer in CI; `.gitattributes` for stable checksums; uninstaller for Windows.

## [4.0.0] - 2026-12-03
- Three-tab SOC/DFIR console, IoC extraction and containment, CVSS/MITRE/CWE/GRC enrichment, external rules file, SIEM JSON lines, cross-platform CI.

## [3.0.0] - 2026-12-02
- Modular engines for Linux and Windows (EN/PT), append-only audit log with SHA-256 chaining, Lab/Production profiles and network share mirroring.
