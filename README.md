# 🛡️ CyberShield DFIR — Educational Endpoint Detection & DFIR Triage Console

![License: MIT](https://img.shields.io/badge/license-MIT-blue)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows-lightgrey)
![Purpose](https://img.shields.io/badge/purpose-education%20%26%20lab-orange)
![AI-assisted](https://img.shields.io/badge/built%20with-AI%20assistance-blueviolet)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/FernandesCyberSec/cybershield-dfir/badge)](https://scorecard.dev/viewer/?uri=github.com/FernandesCyberSec/cybershield-dfir)

**CyberShield DFIR** is an open-source, educational endpoint detection and Digital Forensics & Incident Response (**DFIR**) triage toolkit for **Linux** and **Windows**, in international English. It is built to teach and demonstrate a SOC/DFIR workflow in a lab — not to replace an EDR or a forensic suite.

> **Platforms.** Linux is the reference platform. **Windows is a preview**: it detects (14 rules over the Security, System, PowerShell and Sysmon logs, a file integrity check of the Startup folders and scheduled tasks, and local threat indicators), keeps the vault, triages and contains, and collects evidence in the same order and with the same chain of custody as Linux, but risk, learning, citations and the assistant are Linux only. The exact list, checked against the code, is in [docs/CAPABILITIES.md](docs/CAPABILITIES.md); every command-line option is in [docs/CLI.md](docs/CLI.md); the design and threat model are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

> 🤖 **Built with AI assistance.** Most of the code, rules, tests and documentation in this repository were written with an AI coding assistant (Claude, by Anthropic) under the author's direction, and reviewed, applied and tested by the author. See the [Transparency Note](#-transparency-note) for who did what.

## 🎓 Why this project exists

This is a **learning project**. The goal was to understand **how the tools of a SOC and a DFIR team actually work** (log collection, detection rules, Sigma, SIEM queries, alert triage, containment, evidence handling, attack simulation) and **what the day-to-day work looks like in practice**: tuning noisy rules, separating real alerts from benign activity, documenting gaps honestly and verifying every change. Working alongside an AI assistant was part of that learning: asking why each fix was needed, applying and testing it, and seeing where the AI also got things wrong.

---

## 🖼️ Visual Preview

![Dashboard: status lights, the most severe detections, activities and a side bar for every function](docs/dashboard-preview.png)

| Triage console (8 tabs) | Exported report |
| :---: | :---: |
| ![SOC Triage Console](docs/console-preview.png) | ![Forensic PDF Report](docs/forensic-report.png) |

> The dashboard and the console are from v5.7.0, shown with demonstration data (sample alerts, every sensor green); the
> report is from v4.0. Where the project is going, and what is out of scope and why: [ROADMAP.md](ROADMAP.md).

---

## 🛰️ Version 6.5: threat indicators, and Windows at minimal parity

- **Threat indicators from your own feeds.** Lists or STIX 2.1 bundles in `/etc/cybershield/intel` (Windows:
  `%ProgramData%\CyberShield\intel`) are checked against every line or event read, and nothing is looked up online. A
  match raises cs-lin-045 / cs-win-intel. `--intel-hunt` searches the past days, and `--stix-export` shares what this
  computer saw as STIX 2.1 with sightings and a TLP marking.
- **Windows preview at minimal parity:** the Security, System, PowerShell (4104) and Sysmon logs, a file integrity check of
  the Startup folders and scheduled tasks, and eight new rules (download-and-run scripts, new services, logs cleared,
  programs from Downloads or Temp, PowerShell on the network, Startup and task changes, indicator matches).

## 🧭 Version 6.0: from one computer's monitor to a case

- **Evidence that outlives the logs.** A black box copies every log line the service reads outside /var/log,
  append-only, with hourly checkpoints in the vault (`--blackbox-verify`). `--offline-copy DIR` puts the vault and the
  black box on a disk you plug in only for the copy. Every acquisition is timestamped by an independent authority
  (RFC 3161) and sealed the moment it ends.
- **Memory images.** `sudo cybershield --memory-image DIR` uses AVML (Microsoft, MIT, SHA-256 pinned) and writes the
  image to another disk, as a case that is hashed, timestamped and sealed at once.
- **One timeline.** `--timeline` puts the vault, every program run (as process trees), logins and sudo, file integrity,
  Suricata and the self-check on one UTC clock, and `--timeline-csv` exports it for Timesketch. `--import-logs DIR` runs
  another computer's logs through the same rules, without changing them.
- **The host in context.** `--host-analyse deep` reads Lynis's nightly report, shows what changed since the last one, and
  says when this computer explains a finding. Alerts raised during a maintenance window say so and keep their score.
- **Quality you can check:** fuzzing of every log parser, OpenSSF Scorecard, every GitHub Action pinned by SHA, and the
  engine's source in 51 reviewable parts joined into the one file that is installed.

## 🧠 Version 5.7: evidence and defence in the age of AI

- **Evidence that outlives the logs.** An alert keeps its event's raw auditd records, and their SHA-256 is sealed in its
  HMAC-chained vault entry (`cybershield --evidence N`). The self-check says how far back each log really goes.
- **A local model protected by construction** (OWASP Top 10 for LLM Applications 2025). It produces constrained output
  with no field for a verdict, and untrusted text is spotlighted. Lines that speak to an AI never reach it. It runs in a
  sandboxed, hash-checked service with no network, and `--assistant-redteam` attacks it to show what got through.
- **The model in defence, never in charge.** `--session-story N` explains a login session, and every sentence cites its
  commands. `--report-coverage FILE` shows which techniques of a threat report this computer's rules would see. The
  model only ever raises attention.
- **AI-era detections:** cs-lin-044, indirect prompt injection in the system log (ATT&CK T1698), next to cs-lin-026, 027
  and 033. CyberShield's own YARA rules (MIT) are included.

## ✅ What it actually does

| Component | Linux | Windows |
| :--- | :--- | :--- |
| **Detection** | Daemon (systemd, sandboxed) tails `auth.log`, Suricata `fast.log` and, when installed, the **auditd** log; built-in **file integrity monitoring** of persistence locations (SSH keys, cron, systemd units, `ld.so.preload`, shell history) every minute | Monitor (scheduled task as SYSTEM) reads the Security, System, PowerShell (4104) and Sysmon logs by record ID; integrity of the Startup folders and scheduled tasks every minute; local threat indicators on every event read |
| **Rules** | Standard **Sigma** rules (`rules/sigma/`), validated with `sigma check`, compiled for the engine; brute force as Sigma correlation rules (5 failures/60 s per source) | Same Sigma rules on **EventData fields** (works in any display language): 4625 brute force, 4672, 4720, 4732, 1102 and 104 logs cleared, 7045 new service, 4104 download-and-run script, Sysmon 1 and 3, Startup and task changes, indicator matches |
| **Audit vault** | Append-only (`chattr +a`) log, each entry chained with **HMAC-SHA256** (root-only key), a head file that detects removal of the newest entries, optional mirror (network share or a volume mounted at login, caught up automatically) cross-checked by `--verify` | Same design with a SYSTEM/Administrators-only ACL and a named mutex |
| **Triage console** | Tkinter, run **as the analyst** (`cybershield --triage`), never as root | WPF, run elevated by the analyst (`-Triage`) |
| **Notifications** | Desktop notification per alert with an "Open triage" button; bursts summarised; the console opens by itself for scores ≥ 7.5 (one at a time, configurable) | — |
| **Containment** | `--block IP` / console button → `ufw prepend deny` (placed before existing allow rules), through `pkexec` | `-Block IP` / console button → inbound + outbound Windows Firewall rules |
| **Evidence** | Collects the volatile state most volatile first (ISO/IEC 27037:2012 6.8; RFC 3227 §2.1 applied to the network: sessions, ARP and routes, optional packet capture only with a recorded approval, processes, logs held in memory, digests of the logs on disk; `sudo cybershield --volatile DIR`), programs checked against their package first, each exhibit recorded with what, from where, when, which tool (with its SHA-256), by whom, its SHA-256 and where it is kept, read-only from the moment it is hashed; every later movement in `CUSTODY.log` (`sudo cybershield --custody-transfer CASE --to DIR --purpose TEXT`, `sudo cybershield --custody CASE`), SHA-256 manifest in `sha256sum -c` format, working copy re-hashed, master set read-only (`chattr +i` when run as root) | The same seven steps (`-Volatile DIR [-Pcap N]`: TCP/UDP sessions, ARP and DNS caches, routes, interfaces, a `pktmon` capture only when asked, sessions, processes, services, drivers, kernel counters, firewall and Defender state, event logs exported last), the same custody fields, programs checked by their Authenticode signature (and AppInit_DLLs, IFEO), `-Custody` and `-CustodyTransfer`; exhibits read-only and protected against deletion when elevated |
| **Mapping** | Every rule tagged with **MITRE ATT&CK®** v20 (tactic + technique); coverage layer for the ATT&CK Navigator and `--coverage` | Same rules and layer, `-Coverage` |
| **Reports** | Forensic PDF (summary page + annexes A–K) or text fallback; SHA-256 in `<report>.sha256` and sealed in the audit vault (`--seal-report`, `--verify-report`) | HTML; SHA-256 sidecar, sealed in the vault when run as administrator (`-VerifyReport`) |

**Not included (manual steps shown in the console):** process memory dumps (`gcore`, ProcDump), memory images on Windows (WinPmem), disk imaging, legal-grade chain of custody. Full-RAM images on Linux: `sudo cybershield --memory-image DIR` (AVML).

**About the scores:** each rule assigns a 0–10 severity on the CVSS scale and an illustrative vector. These are *rule-level risk scores*, not CVSS assessments of a vulnerability, and alerts no longer cite unrelated CVEs.

---

## 📂 Layout

```text
cybershield-dfir/
├── linux/
│   ├── cybershield_linux.py   # daemon, vault, rules engine, triage console, reports (joined from src/)
│   ├── src/                   # the same engine in 51 parts, one per section (tools/join_source.py)
│   ├── install-linux.sh       # installer (interactive or --yes), systemd unit, group & key
│   └── uninstall-linux.sh     # removes the service; keeps the vault unless you say otherwise
├── windows/
│   ├── cybershield_win.ps1    # monitor, vault, rules, WPF console, HTML reports
│   ├── install-windows.bat    # elevates and runs install-windows.ps1
│   ├── install-windows.ps1    # installer: files, ACLs, key, SYSTEM scheduled task
│   └── uninstall-windows.ps1
├── rules/
│   ├── sigma/                 # source of truth: standard Sigma rules + correlation rules
│   └── sigma_rules.json       # generated by tools/sigma_compile.py (read by both engines)
├── tools/sigma_compile.py     # Sigma → engine JSON compiler (refuses unsupported Sigma features)
├── tools/wazuh_rules.py       # engine JSON → Wazuh rules
├── tools/attack_layer.py      # engine JSON + validation evidence → ATT&CK Navigator layer and coverage picture
├── tools/build_linux_installer.sh  # single-file Linux installer (dist/*.run)
├── tools/join_source.py       # joins linux/src into linux/cybershield_linux.py, byte for byte (--check in CI)
├── emulation/                 # Atomic Red Team plan, harness (run_emulation.py) and results
├── integrations/wazuh/        # Wazuh rules (generated), agent config, wazuh-logtest validation, guide
├── integrations/attack/       # ATT&CK Navigator layer (generated)
├── tests/                     # pytest (Linux, compiler, corpus, harness) + PowerShell tests (Windows)
│   └── samples/               # labelled real-format log lines and Windows events
├── docs/                      # ARCHITECTURE.md (threat model), EMULATION.md, attack-coverage.svg (generated)
├── .github/workflows/ci.yml   # sigma check + SIEM conversions, shellcheck, pyflakes, pytest, PSScriptAnalyzer, PS 5.1 + 7
├── CHANGELOG.md  SECURITY.md  LICENSE  DISCLAIMER.md
└── SHA256SUMS.txt             # integrity of the code files (tools/update_checksums.sh; checked in CI)
```

---

## 🚀 Installation

**Linux (Ubuntu / Debian / Mint, systemd):**
```bash
git clone https://github.com/FernandesCyberSec/cybershield-dfir.git && cd cybershield-dfir
sha256sum -c SHA256SUMS.txt
sudo bash linux/install-linux.sh          # or: --yes --profile PROD --net-dir /mnt/nas/cs --jurisdiction PT
```
Optional: `sudo apt install python3-tk python3-reportlab` for the console and PDF reports.

**Linux, single file** (no git needed): download `cybershield-dfir-linux-<version>.run` from the [Releases](https://github.com/FernandesCyberSec/cybershield-dfir/releases) page (from v4.12.0 it comes with its SBOM, `.cdx.json`, and signed attestations), then:
```bash
gh attestation verify cybershield-dfir-linux-5.4.0.run -R FernandesCyberSec/cybershield-dfir   # built by this repository's release workflow, from the tagged commit
bash cybershield-dfir-linux-5.4.0.run --check              # its embedded files are intact (lists them)
sudo bash cybershield-dfir-linux-5.4.0.run                 # install; same options as install-linux.sh (--yes --profile 7 ...)
sudo bash cybershield-dfir-linux-5.4.0.run --uninstall     # remove (asks before deleting the vault)
```
The `.run` file is a short bash script followed by the engine, installer, rules and ATT&CK layer as a compressed archive. It verifies the archive's SHA-256 before running anything, then runs the normal installer. To read the code first: `bash cybershield-dfir-linux-5.4.0.run --extract ./cs`. It is built with `bash tools/build_linux_installer.sh` (reproducible: the same commit always gives the same file, byte for byte), by CI on every push, and by the release workflow on every version tag.

**Signed releases (supply chain).** On a version tag, `.github/workflows/release.yml` runs the tests, rebuilds the installer, writes its **CycloneDX 1.6 SBOM** (`tools/sbom.py`: every bundled file with its SHA-256, and the system packages it needs) and publishes both with **SLSA build provenance and an SBOM attestation signed through Sigstore** (`actions/attest`). `gh attestation verify` proves the file was built by that workflow from this repository; without the GitHub CLI, `SHA256SUMS-release.txt` in the release gives the hashes. Older releases (up to v4.11.0) were built and uploaded by hand and have no attestation; v4.12.1 has no release (its tests failed in CI, fixed in v4.12.2).

Daily use:
```bash
sudo cybershield --verify        # verify the audit vault
cybershield --list               # queued alerts with their state (members of the 'cybershield' group)
cybershield --list 50 --all      # every detection, also below the queue threshold
sudo cybershield --ack 1 --note "looking"                  # acknowledge alert 1 of --list
sudo cybershield --close 1 --verdict fp --note "typo"      # close: tp | fp | benign
cybershield --cases              # alerts grouped into incidents
cybershield --metrics            # FP rate, MTTA, MTTR and SLA breaches per rule
cybershield --triage             # open the console for the latest alert
cybershield --demo               # open the console with a sample alert
sudo cybershield --block 1.2.3.4 # contain a public IP with UFW
sudo cybershield --seal-report REPORT.pdf   # record a report's SHA-256 in the audit vault
sudo cybershield --verify-report REPORT.pdf # was the report changed after it was sealed?
cybershield --coverage           # MITRE ATT&CK coverage and how each detection was validated
sudo cybershield --doctor        # self-check: service, rules, logs, auditd, vault, FIM, heartbeat, clock, disk
cybershield --top 10 --hours 24  # the 10 most severe detections of the last 24 h, with their triage state
cybershield --actors --hours 24  # ATT&CK groups/campaigns with similar behaviour (hypotheses, explained)
cybershield --explain cs-lin-024 # teaching card: what, why, investigation steps, safe lab exercise
sudo cybershield --set-auto-open 9   # the console opens by itself only for scores >= 9 (critical); 'off' to disable
sudo cybershield --opensnitch-logging  # let OpenSnitch log connection events for cs-lin-027/028
cybershield --notify             # desktop notifications (autostarted at login)
```
After installing, log out and back in (or reboot) so the `cybershield` group and notifications take effect.

**Windows 10 / 11 / Server (run as Administrator):**
```cmd
windows\install-windows.bat
```
Then, from an elevated PowerShell: `& "$env:ProgramFiles\CyberShield\cybershield_win.ps1" -Verify | -List | -Triage | -Demo | -Block <IP>`.

**Popup threshold:** the console opens by itself for the most severe new alert at or above a score (default 7.5). Change it from the console (**Popup: ≥ 7.5** button: critical only, high and critical, medium and above, every alert, never, or **any custom score from 0.0 to 10.0**) or with `sudo cybershield --set-auto-open`. It needs the administrator password, keeps every other setting, applies within 30 s and is recorded in the audit vault (who, from what, to what). Desktop notifications are not affected; alerts below the profile's queue threshold never open the console.

**Profiles:** `LAB` queues every alert for triage; `PROD` queues only scores ≥ 7.0. Every alert is still written to the audit vault.

---

## 🎯 Detection engineering

```text
rules/sigma/**/*.yml ──sigma check──▶ valid Sigma ──sigma convert──▶ Splunk SPL / Elastic ES|QL (CI artifact)
        │
        └──tools/sigma_compile.py──▶ rules/sigma_rules.json ──▶ Linux & Windows engines
                                                   ▲
tests/samples/*.jsonl (labelled real log lines) ───┘  every sample must trigger exactly its expected rule
```

| Rule | Sigma level | Score | MITRE ATT&CK v20 | Positive samples | Emulated |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `cs-lin-001` Privileged Sudo Command Execution | medium | 6.0 | T1548.003 | 6 | ✅ |
| `cs-lin-002` Privilege or User Context Switch With su (successful) | medium | 6.8 | T1078.003 | 3 | ✅ |
| `cs-lin-003` SSH Brute Force From One Source (correlation) | medium | 6.5 | T1110.001 | 2 | ✅ |
| `cs-lin-004` Suricata Priority 1 Signature Alert | high | 8.8 | T1190 | 1 | — |
| `cs-lin-005` Linux Local User Account Created With useradd | high | 8.0 | T1136.001 | 3 | ✅ |
| `cs-lin-006` Local Account Created With Root UID or GID | critical | 9.0 | T1136.001 | 3 | ✅ |
| `cs-lin-007` Sudoers Configuration Modified Through Sudo | high | 7.8 | T1548.003 | 3 | ✅ |
| `cs-lin-008` Shell or Password Changed for a Service Account | high | 7.5 | T1078.003 | 3 | ✅ |
| `cs-lin-009` Suricata Priority 2 Signature Alert | medium | 5.3 | T1595 | 2 | — |
| `cs-lin-010` Suricata Priority 3 Event or Protocol Anomaly (network context) | low | 3.1 | — (no technique) | 1 | — |
| `cs-lin-011` Local Password Authentication Failure (sudo, su, login, screen lock, polkit) | high | 7.0 | T1110.001 | 8 | — |
| `cs-lin-012` Repeated Local Password Failures for One Account (3 in 5 min, escalation) | high | 8.0 | T1110.001 | count test | — |
| `cs-lin-013` SSH Authorized Keys File Created or Modified (FIM) | high | 7.8 | T1098.004 | 2 | — |
| `cs-lin-014` Cron Job Created or Modified (FIM) | high | 7.2 | T1053.003 | 2 | — |
| `cs-lin-015` Systemd Unit Created, Modified or Enabled (FIM) | high | 7.5 | T1543.002 | 1 | — |
| `cs-lin-016` Dynamic Linker Preload File Created or Modified (FIM) | critical | 9.1 | T1574.006 | 1 | — |
| `cs-lin-017` Account Files Modified Outside the Account Tools (auditd) | high | 8.1 | T1098 | 2 | — |
| `cs-lin-018` Audit or Logging Service Stopped (auditd) | high | 8.2 | T1685.004 | 3 | — |
| `cs-lin-019` System Log Deleted or Truncated (auditd) | high | 8.6 | T1685.006 | 6 | — |
| `cs-lin-020` Shell History Truncated or Deleted (FIM) | high | 7.1 | T1070.003 | 2 | — |
| `cs-lin-021` Audit Rules Removed or Auditing Disabled (auditd) | high | 8.8 | T1685.004 | 2 | — |
| `cs-lin-022` System Clock Not Synchronised (health) | medium | 5.3 | — (no technique) | 1 | — |
| `cs-lin-023` System Clock Changed by More Than Two Minutes (health) | medium | 4.4 | — (no technique) | 2 | — |
| `cs-lin-024` Decoy Credential File Read (Honeytoken) (auditd, decoy) | high | 8.4 | T1552.001 | 1 | — |
| `cs-lin-025` Rapid Automated Discovery in One Session (auditd, correlation) | medium | 5.5 | T1082 | 1 | — |
| `cs-lin-026` AI Coding Agent Run With Its Confirmations Disabled (auditd) | medium | 6.6 | T1699 | 1 | — |
| `cs-lin-027` AI API Contacted by an Unexpected Program (OpenSnitch) (OpenSnitch) | medium | 5.4 | T1102 | 2 | — |
| `cs-lin-028` Program Repeatedly Blocked Calling Out (OpenSnitch) (OpenSnitch, correlation) | medium | 4.3 | T1071.001 | 1 | — |
| `cs-lin-029` AppArmor Denied an Action (auditd/AppArmor) | low | 3.3 | — (no technique) | 1 | — |
| `cs-lin-030` Sandboxed Program Killed for a Forbidden System Call (seccomp) (auditd/seccomp) | high | 7.5 | T1611 | 1 | — |
| `cs-lin-031` Immutable or Append-Only Attribute Removed (FIM, attributes) | high | 7.9 | T1222.002 | 1 | — |
| `cs-lin-032` Immutable or Append-Only Attribute Set Where Malware Hides (FIM, attributes) | medium | 5.5 | T1222.002 | 1 | — |
| `cs-lin-033` Downloaded File Embeds AI API Keys or Calls AI APIs (FIM, Downloads) | medium | 5.6 | T1105 | 2 | — |
| `cs-lin-034` APT or Dpkg Hook Added or Changed (FIM, APT) | high | 7.8 | T1546.016 | 2 | — |
| `cs-lin-035` APT Repository or Signing Key Added or Changed (FIM, APT) | medium | 6.7 | T1195.002 | 4 | — |
| `cs-win-1102` Security Audit Log Cleared | high | 8.5 | T1685.005 | 1 | — |
| `cs-win-4625` Windows Logon Brute Force From One Source (correlation) | medium | 6.5 | T1110.001 | 2 | — |
| `cs-win-4672` Special Privileges Assigned to a Human Logon | high | 7.2 | T1078 | 1 | — |
| `cs-win-4720` Windows Local User Account Created | high | 8.0 | T1136.001 | 1 | — |
| `cs-win-4732` Member Added to the Local Administrators Group | high | 8.0 | T1098.007 | 2 | — |

Plus 25 negative samples (benign lines that must not alert: sessions, key logins, cron, a user changing their own shell, service-account logons, lines in the wrong log file, ...). When several rules match one event, the most severe one wins. An escalation rule (a Sigma correlation with its own id, like `cs-lin-012`) is the exception: every single event still alerts, and the correlation adds a higher alert when the count is reached. Each alert shows the rule's known false positives (the Sigma `falsepositives` field) in the console and in the PDF report, so the analyst sees the usual benign causes before deciding.

✅ = detected when the Atomic Red Team test was executed against a real system (see [docs/EMULATION.md](docs/EMULATION.md) and `emulation/results/`).

### MITRE ATT&CK® coverage

![CyberShield DFIR MITRE ATT&CK coverage](docs/attack-coverage.svg)

Each cell is coloured by **how the detection was validated**, not just by whether a rule names the technique: green = the rule fired when the attack was emulated, amber = proven on labelled real log lines only, grey = a rule exists but nothing proves it fires. Each cell also shows the level per platform, so a green cell cannot hide an unvalidated Windows rule. The empty columns are real gaps; they show where the next rules should go. The Linux emulation was run by the AI assistant in a disposable container and has not yet been repeated by the author (see `emulation/results/`).

Open the full, interactive matrix in the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/): *Open Existing Layer → Upload from local →* `integrations/attack/cybershield_layer.json`. In the terminal: `cybershield --coverage` (Windows: `cybershield_win.ps1 -Coverage`). Both are generated by `tools/attack_layer.py` and the CI fails if they drift from the rules.

To add a rule: write it in `rules/sigma/`, add positive and negative lines to `tests/samples/`, then run `python3 tools/sigma_compile.py`, `python3 tools/wazuh_rules.py --assign`, `python3 tools/attack_layer.py` and `python3 -m pytest tests/`. The new technique shows up grey, turns amber with labelled samples and green once an emulation detects it.

---

## 🔎 File integrity monitoring and auditd (Linux)

* **FIM, built in, nothing to install:** every 60 s the daemon hashes `authorized_keys` (root and users), crontabs and `/etc/cron.*`, units and enable links under `/etc/systemd/system`, `/etc/ld.so.preload`, shell histories and, since v4.16, APT sources, signing keys and hooks. A baseline is kept in the vault folder (root only); each change is one line in `/var/log/cybershield/fim.log`, read by Sigma rules like any other log. Changes made while `dpkg`/`apt` are running are marked `context=package-manager` and do not alert; histories only report shrinking or deletion.
* **auditd, when installed** (`sudo apt install auditd`, then reinstall CyberShield): `linux/audit/cybershield.rules` watches the account files and deletion/truncation under `/var/log`; the audit system itself records services stopping and rule changes. Without auditd, cs-lin-017/018/019/021 stay inactive and the installer says so.
* Stopping rsyslog, journald, auditd or **CyberShield itself** raises cs-lin-018, except while the machine is shutting down.
* The service reads home folders **read-only** (`ProtectHome=read-only`) so FIM can see `~/.ssh` and histories; it still cannot write outside the vault and its log folder.

---

## 🤖 Defences against automated and AI-driven intrusions (Linux, auditd)

AI agents now run whole intrusions at machine speed, malware asks language models for its next command, and malicious packages have turned developers' own AI coding agents against them. Signatures age fast against code that is generated at run time, so v4.13 watches **behaviour** and sets **traps**:

* **Decoy credentials (honeytokens), `cs-lin-024`:** the installer plants a fake `~/.aws/credentials` for root and for the installing user, only where no such file exists, and watches every read. Nothing legitimate opens them; an agent searching for credentials does, every time. The decoys are listed in `/etc/cybershield/honeytokens.list`; `--no-honeytokens` (or the uninstaller) removes them, and a decoy you edit is never deleted.
* **Ransomware canaries, `cs-lin-042`:** the installer asks to plant a folder `00-Archive` of ordinary-looking documents in your home and in Documents, watched by auditd for any change. It sorts first, so ransomware walking your files in order usually changes it before your real documents: the earliest warning (ATT&CK T1486). Listed in `/etc/cybershield/canaries.list`; `--no-canaries` or the uninstaller removes them if untouched.
* **Disk health, `cs-lin-041`:** every 6 hours the disks' own SMART or NVMe health record is read (smartmontools); a failure, a critical warning, heavy wear or a rising count of bad sectors or media errors is reported once, with the old and new value.
* **Detection health:** `cybershield detection health` says what CyberShield can and cannot see here: the logs the rules read, the ATT&CK tactics with no rule, and the kinds of evidence no sensor collects.
* **Log origin, `cs-lin-043`:** a log line that claims a system program (sshd, sudo, the kernel…) but was written by another program or user (`logger -t sshd …`) is caught from journald's own fields, which the sender cannot set; every auth.log and syslog alert says whether journald confirms its origin. `cybershield logs origin` shows the last 24 hours.
* **Ask about the alerts, daily summary:** `cybershield alerts ask "what happened last night?"`: the local model only writes the search filter, the program checks every field, searches and shows how it understood you (a fixed reader works without the model). `cybershield summary` gives yesterday's hand-over: counts, rules seen for the first time, what to look at; also on the desktop once a day.
* **Rapid automated discovery, `cs-lin-025`:** six or more *different* discovery programs (`whoami`, `id`, `uname`, `ip`, `ps`, `ss`, `getent`...) in the same login session within 20 s. People run a few; scripts and AI agents run the set. Implemented as a Sigma `value_count` correlation (distinct executables per auditd session), which also converts to Splunk `dc(exe) by ses`.
* **AI coding agent without confirmations, `cs-lin-026`:** `claude`, `gemini` or `q` started with `--dangerously-skip-permissions`, `--yolo` or `--trust-all-tools`, the exact pattern of the s1ngularity npm attack (2025). Mapped to ATT&CK **T1699 Direct Prompt Injection** (ATT&CK v19+).
* **Persistence in real time:** auditd watches cron, systemd units, `ld.so.preload` and the `~/.ssh` folders; any change makes the daemon run the integrity scan at once instead of within 60 s, so a key added and removed between two scans is still caught.

All three rules were checked on **real auditd 3.1.2 records from a 6.x kernel** (`tests/samples/auditd_real_v4.13.log`).

**Privacy:** to see programs started in login sessions, auditd records the command line of every program run by a logged-in user (`key=cs_exec`). It stays on the machine, in `/var/log/audit` (root only), rotated by auditd. The installer stops the service while it reloads the rules and checks the decoys, so a reinstall does not raise alerts against itself.

---

## ⚖️ Legal and standards references (v4.18)

Every legal, standard and framework reference CyberShield prints comes from one table, [`rules/references.json`](rules/references.json): the document, its edition, the exact provision and its title, and the source URL. Each provision was checked against the official text (EUR-Lex, Diário da República) or the standard's published table of contents; standards are cited by clause, never reproduced.

* **Pinpoint citations:** laws by article, paragraph and point (`NIS2 Art. 23(4)(a)`, `GDPR Art. 33(1)`), ISO standards by edition and clause or Annex A control (`ISO/IEC 27037:2012 6.1`, `ISO/IEC 27001:2022 A.8.15`), NIST by revision and CSF 2.0 subcategory (`NIST SP 800-61r3`, `NIST CSF 2.0 DE.CM-09`), RFC 3227 by section.
* **Rules** list the ids of the provisions they support (`cybershield.references`); the compiler builds the printed line from the table and rejects unknown ids. The mapping says what a detection supports, not that anyone is compliant.
* **`--explain RULE`** shows the provisions with their titles; **reports** map each step of the method to the provisions it follows (section C), list the provisions related to the detection with a note on when notification duties apply (section F), and end with **L. References**, every cited provision with its document, edition and source.
* **Jurisdiction:** `--jurisdiction PT` at install (kept across reinstalls) adds, after each EU provision, the Portuguese one: the Cybersecurity Legal Regime annexed to Decree-Law No. 125/2025 (e.g. Art. 42(1), initial notification within 24 hours) and Law No. 58/2019 (the CNPD as GDPR supervisory authority). The RJC's Art. 27 measures apply 24 months after the regulations named in Art. 10(2) of the Decree-Law; the table says so.

Legal provisions change: the table records the date they were checked, and a lawyer must confirm which apply to a real case.

---

## 🖥️ Dashboard, on-demand scans and package trust (v4.16)

* **Dashboard:** `cybershield --dashboard`, or *CyberShield DFIR* in the application menu (as your normal user, member of the `cybershield` group). One window with:
  * **sensor status lights** (the `--doctor` checks; click a light for the detail);
  * **Integrity scan / Full integrity scan / Self-check (root)** through `pkexec`, and **Host & Exposure** (v5.6: the host analysis and the AI leads);
  * the **most severe detections** of the last N hours, with repeats in the same second shown once as **×N**: select one to read its learning card, double-click to open the triage console;
  * **activities** with their ATT&CK hypotheses and an **Export ATT&CK layer…** button (see below).
* **Scans:** `sudo cybershield --scan quick` runs the file integrity check now (persistence files, SSH keys, attributes, APT, Downloads) and the self-check. `--scan full` also verifies the vault's whole hash chain and re-reads every file in Downloads for AI keys and endpoints. Changes go to the FIM log like a scheduled scan, so the service raises the same alerts, and every scan is recorded in the vault. Exit code 0 = clean, 1 = changes or warnings, 2 = failures.
* **ATT&CK per activity:** `--actors` no longer mixes a whole day. Detections on the same machine with no more than 30 minutes between them form an **activity** (`ACT-YYYYMMDD-HHMM`), and each activity with at least 3 techniques is compared with the groups and campaigns separately. `--actors --activity ACT-… --layer FILE` writes an **ATT&CK Navigator layer**: observed techniques in red, and in grey the techniques documented for the closest group that were *not* observed, which tells you where to look next. Open it at <https://mitre-attack.github.io/attack-navigator/>. The report also says why rarity can mislead: sudo weighs a lot in ATT&CK because few reports name it, yet every administrator uses it.
* **Package trust (APT):** a new FIM category watches sources (`/etc/apt/sources.list*`), signing keys (`/etc/apt/keyrings`, `trusted.gpg.d`, `/usr/share/keyrings`) and hooks (`/etc/apt/apt.conf.d`). `cs-lin-034` fires when a hook that runs as root on every update is added or changed (T1546.016), and `cs-lin-035` when a repository or key is added or changed (T1195.002). Package installations are excluded. Each line carries the file's `mode=` and `readable=`, and `--doctor` warns about **APT files that normal users cannot read** (the Update Manager then says "APT configuration is corrupt", e.g. after `sudo tee` with root's umask 027) and about **keys no source uses** (forgotten trust anchors).

---

## 🎓 Learn while you defend (v4.15)

### Case studies and replay (v4.25)

Recorded incidents to investigate end to end, safely: `cybershield --replay CASE` shows the scenario, runs the case's log lines through **the same detection pipeline as the service** (rules, audit event assembly, correlation using the events' own times, process lineage) **without writing anything**, lists the detections with their process trees, then **explains the investigation step by step, each step quoting the recorded log lines it rests on** (audit command lines decoded), and ends with the timeline, ATT&CK techniques, response and lessons. `cybershield --case-studies` lists them (also in **Learn > Academy**). Two cases: a night-time SSH break-in (guessing, discovery, sudo, cron persistence, log wiping) and LLM-enabled malware from a "helpful download" (embedded key, decoy credentials read, AI API call, user systemd persistence). Each case's expected detections are checked by the tests and by content-pack validation, so a case can never drift from the engine.

**Process trees.** Detections about a process (audit records, OpenSnitch) now carry the chain of parents, e.g. `-bash(9100) > sudo rm -f /var/log/auth.log.1(9150) > rm(9152)`, from `/proc` while the process runs and from auditd's records of programs started in login sessions afterwards. Shown in the triage console and on the incident report's summary page.

### Behaviour detections (v4.27)

A behaviour monitor follows every program started in a login session (auditd, key `cs_exec`) with its parent, and writes `/var/log/cybershield/behaviour.log`, which two rules read:

* **cs-lin-036 Shell started by a browser, document viewer or mail client** (high): Firefox, Chrome/Chromium, Xreader/Evince/Okular, LibreOffice or Thunderbird starting bash/sh/zsh is how a malicious page, document or attachment gets code running (T1203, T1204.002). Packaged helper scripts (xdg-open, /usr/lib, /usr/share) are excluded.
* **cs-lin-037 Program run from Downloads or a temporary folder** (medium, recorded): from /tmp, /var/tmp, /dev/shm, or from Downloads less than an hour after it arrived; scripts are judged by the script, not by the interpreter. Lab: `cybershield --lab cs-lin-037`.

Both come with full Academy lessons (module M8, now "Execution: malicious files, agents and automation"), playbook and process tree. Closing an alert as a false positive now suggests an exception filled in from the alert (its path, program, address or account, and your note as the reason). The repository also runs **CodeQL** code scanning (security-extended queries) on every push and weekly.

### Quarantine (v4.26)

```bash
sudo cybershield --quarantine /etc/cron.d/sysupdate --reason "unknown cron job, incident 12"
sudo cybershield --quarantine-list
sudo cybershield --restore Q-20261209-112300-7f3c09d2 --reason "false positive: backup job"   # [--to PATH]
```
The file is moved into `/var/lib/cybershield-quarantine` (root-only): stored compressed and read-only, so it cannot run, with its SHA-256 and MD5, size, owner, permissions and times, its type, AI indicators and YARA matches (if `yara` is installed and rules are in `/etc/cybershield/yara/`), and the processes still running from it (moving a file does not stop them). The copy is verified before the original is removed; every quarantine and restore is recorded in the vault. Operating-system files, symbolic links and CyberShield's own files are refused. Restoring checks the hash, never overwrites, and puts back owner, permissions and modification time. The playbooks' containment steps now use it.

**User systemd units** (`~/.config/systemd/user`) are now watched by file integrity monitoring (cs-lin-015): they start at login without root.

### Signed content updates (v4.24)

The program's content (detection rules, playbooks and their commands, Academy lessons, glossary, legal and standards references) can be updated **without reinstalling**, as a signed **content pack** published in the GitHub releases. Code is never updated this way: new features and engine fixes still come with the installer.

```bash
cybershield --check-content           # latest pack: signature, validation and what it would change (also: Dashboard > Content updates)
sudo cybershield --update-content     # the same, then asks you to type APPLY
sudo cybershield --rollback-content   # back to the content saved before the last update
```

A pack is applied only if **all** of this holds: it is signed with the Ed25519 key you trusted (`sudo cybershield --trust-content-key FILE.pub`, fingerprint recorded in the vault; `--doctor` fails if the key file is replaced outside that command); it holds exactly the content files, each matching its manifest digest (no other paths, links or programs); it needs no newer engine; it is newer than the installed content; the rules are complete, every reference resolves, every lesson's sample line still triggers its rule and no playbook or lesson command matches a dangerous pattern (piping a download to a shell, `rm -rf /`, `mkfs`, writing to a disk, reverse shells). You see the changes per kind of content before typing APPLY; the pack's SHA-256 is recorded in the vault and the previous content is kept for rollback. Reinstalling never replaces newer content with older. `--doctor` also reminds you when the legal and standards references were last verified more than a year ago.

Packs are built reproducibly with `tools/content_pack.py` and signed with `openssl pkeyutl -sign -rawin`; the private key stays with the maintainer (it is never in the repository).

### CyberShield Academy (v4.23)

A learning path built on this machine's own rules, logs and exercises: 10 modules (foundations, accounts, privilege, persistence, defence impairment, credential access, network, execution of malicious files and automated/AI activity, response and reporting, and risk) covering all 37 Linux rules.

```bash
cybershield --academy              # modules, levels and your progress
cybershield --academy M4           # a module: objectives, concepts, lessons, key terms
cybershield --lesson cs-lin-019    # a full lesson
cybershield --lesson 1             # the same lesson applied to alert 1 of --list: its real log line, field by field
cybershield --lab cs-lin-014       # practise: a real detection on your machine, undone afterwards
```

Each full lesson has objectives, the concept, **how the rule decides** (generated from the compiled rule, so it can never disagree with the engine), an **annotated example log line** (a test checks that it really triggers the rule), an **investigation step by step with example output and how to read it**, benign vs malicious indicators, the lab, the playbook and the references. **Applied to a real alert** (`--lesson ALERT`, and the triage console's Learn tab), the lesson quotes that alert's whole log line, shows the value of every field it explains as recorded, and adapts the investigation commands to the alert's own path, address or account. Progress (lessons read, labs detected, cases studied) is kept in `~/.local/share/cybershield`. All 39 Linux rules have full lessons. Also in the dashboard (**Learn > Academy**) and linked from the triage console's Learn tab.

### Risk: control self-assessment (v4.30)

From "what happened?" to "how exposed is this computer, and what would reduce it most?". `cybershield --controls` checks 15 controls on the machine itself and shows, for each, the **evidence** and the command that produced it, why it matters, the related control that **cyber insurers** commonly ask about, how to fix it, and its mapping to **CIS Controls v8.1** (Implementation Group), **NIST CSF 2.0** and **ISO/IEC 27001:2022**:

security updates installed and automatic, operating system still supported, disk encryption, firewall, remote access (SSH with passwords, RDP, VNC), automatic backups, a backup kept offline, restore tested, two-factor sign-in, screen lock, daily account without administrator rights, logging and detection running, AppArmor, and incident contacts.

```bash
cybershield --risk-profile         # four questions only you can answer (stored in your home folder, never sent)
cybershield --controls             # the assessment: posture, evidence, fixes, priorities (run without sudo)
cybershield --controls CTL-BACKUP  # one control in full
cybershield --academy M10          # Risk: ISO 31000, ISO/IEC 27005, NIST SP 800-30, insurance, FAIR
```

The **posture** is the weighted share of the achievable risk reduction in place; **priorities** order the fixes by the points they would add. Declared answers are labelled as such (weaker evidence than a check). Also in the dashboard (**Risk > Control self-assessment**, **Risk > Questions only you can answer**). This is an educational self-assessment of one computer, not an audit, insurance assessment or certification; framework mappings show what each control supports, not compliance.

### Risk register, privacy scan and evidence on an encrypted volume (v4.31)

```bash
cybershield --risks                # six scenarios: likelihood x impact before and after the controls, raised by recent detections
cybershield --privacy-scan         # personal data outside encryption, and leaks: Trash, thumbnails, swap, program history (read-only)
sudo cybershield --set-evidence-dir /media/veracrypt1/Evidencias   # reports and evidence inside an encrypted volume
sudo cybershield --archive-evidence ~/evidence --to /media/veracrypt1/Evidencias/Archives   # tar, compared, SHA-256 sealed in the vault
```

* **Risk register**: ransomware, account takeover, theft, remote intrusion, hidden malware and data loss, each scored 1-5 for likelihood and impact (ISO/IEC 27005 style, 5 x 5 matrix). Related detections of the last 90 days that were not closed as false positive or benign raise the likelihood; the controls in place (`--controls`) lower likelihood or impact by a stated amount. Shows inherent and residual risk and the treatments that would lower it most. Every number is shown so it can be checked by hand.
* **Privacy scan** and the control **CTL-PRIVATEDATA** (personal data kept in an encrypted volume, a compensating control when the disk itself is not encrypted).
* **Evidence folder on a VeraCrypt or USB volume**: reports are **refused while that volume is not mounted**, so evidence never lands unencrypted on the system disk in its place.
* **Disk nearly full (cs-lin-038)**: the health monitor writes `DISK_LOW` at 90% and `DISK_CRITICAL` at 97% for `/` and `/var/log`; a full disk stops logs and the vault from writing. Also a **System disk** line in `--doctor`.
* Dashboard: **Risk > Risk register** and **Risk > Privacy scan**.

### Version 5: trust in the data, and managing risk (v5.0)

```bash
cybershield --risk-centre          # heat map, key risk indicators, treatment plan (Dashboard > Risk > Risk centre: tabs)
cybershield --risks RSK-ACCOUNT    # one scenario, with the questions a risk professional asks, answered from this computer
cybershield --treat RSK-ACCOUNT --option mitigate --owner "$USER" --reason "two-factor on e-mail and bank" --due 2027-01-31
cybershield --appetite Medium      # the highest residual level you accept; scenarios above it need a decision
sudo cybershield --changes         # what changed since the last snapshot, each change with what explains it
sudo cybershield --maintenance 30 --reason "moving logs to the encrypted volume"   # declare planned work first
cybershield --explained            # detections explained by an installation or a maintenance window, and how to check
sudo cybershield --decoys          # the decoy files: intact, watched, read or not
sudo cybershield --seal            # seal the vault now (also daily); --verify then catches a rebuilt chain
```

* **Risk centre** (Overview, Register, Treatment, Controls): a 5 x 5 heat map with each scenario before and after the controls; key risk indicators (risks above appetite, decisions missing or overdue, control tests due, alerts untriaged over 24 h, posture trend); a treatment decision per scenario with **owner, reason, due date**, and a **review date** for accepted risks (at most a year); every control test kept with its evidence and SHA-256 (chained records) and a next test date by control type; and, for every scenario and control, the questions a risk professional asks (asset, threat, vulnerability; cause, event, consequence; why this likelihood and impact; inherent versus residual; appetite; treatment options; owner; early warning; the physical side; which controls still cover a scenario if one fails silently; which frameworks and insurers ask for it).
* **Only what can be triaged counts as risk**: the register counts alerts that reached the queue and were not closed as false positive or benign, shown per rule. `--top` tells queued, explained, excepted and below-threshold detections apart.
* **Explained detections** (`explanations.json`, content): an audit-rule reload during an installation (never `audit_enabled=0`), the installer running from its own temporary folder, logs cleaned or a service created inside a declared **maintenance window**. They are recorded and sealed, but kept out of the queue and the risk register. The program no longer alerts about its own installation.
* **What changed, explained** (baseline drift, every 6 hours): accounts, privileged groups, sudo rules, SUID/SGID programs, autostart entries, ports open to the network, packages and persistence files, each change tied to the package that ships it (dpkg.log), the CyberShield installer or a maintenance window. Unexplained changes to accounts, privileges, SUID, autostart or exposed ports raise **cs-lin-039**.
* **Decoys**: a second kind, an unused SSH key (no `.pub`, so desktop keyrings never read it), next to the cloud credentials decoy. Reads by scanners, backup tools and CyberShield's own check are recorded as explained, not queued (v5.2).
* **Vault seals**: the count and last digest, daily, copied to the evidence and mirror folders; `--verify` names the two entries around a break and catches a chain rebuilt by someone holding the key.
* The triage console's Learn tab says **which risk the alert touches**, with a button that opens it in the risk centre; tab **7. Risk** (v5.1.1), next to Response, shows what the alert does to those scenarios.

### Learning like an analyst, and the risk report (v5.1)

```bash
cybershield --lesson cs-lin-019 --level expert   # every question an analyst asks, answered from the rule or an alert
cybershield --learn-level auto      # beginner / practitioner / expert, or auto from the cases you close with a note
cybershield --think-first on        # triage console: each answer hidden until you ask for it (nothing is scored)
cybershield --risk-report           # PDF for whoever decides: summary, heat map, register, plan, indicators, controls
```

The Learn tab follows the work: understand (where in the attack chain), analyse (what else could explain it, has it happened here before, how confident, the scope, what would change my mind, what the log cannot see), act (what not to do, what evidence first, when to escalate and to whom, obligations, the cost of being wrong) and learn (prevent it, detect it earlier, After Action Review, explain it simply, what a court would ask, the case note). Each answer comes from the alert's own data. Levels add questions and, as you close cases, hide the commands so you write them first (fading); nothing is graded.

### Risk in euros, property, insurance and third parties (v5.4)

```bash
cybershield --fair                  # expected yearly loss and a bad year (P90) per scenario, in euros (FAIR, Monte Carlo)
cybershield --fair RSK-RANSOMWARE   # the estimate behind it and what each control is worth a year
cybershield --fair-set RSK-THEFT --loss 900,1200,3000     # your own estimate (min,most likely,max); --reset to undo
cybershield --insurance             # what cyber and home contents insurers ask, answered from this computer
cybershield --third-parties         # e-mail, cloud, bank, code hosting, ISP, password manager: down, compromised, your gaps
cybershield --third-party-set TP-EMAIL --mfa yes --recovery yes --copy partly --fallback no
```

New physical scenarios (fire and water, power and hardware failure) and controls (disk health with SMART, surge protection,
fire precautions, an inventory kept off the computer, home contents insurance). Risk centre > Euros (FAIR) has sliders and
"what if this control passed?" boxes; the PDF report has the euro table, insurance readiness and third parties.

### Prove it: what is detected on this computer, not what is promised (v5.3)

```bash
cybershield --prove-it              # every harmless lab exercise in a row (about 10-20 min; sudo asks for your password)
cybershield --prove-it cs-lin-024 cs-lin-037    # only these
cybershield --proofs                # which rules were proven here, when, in how many seconds (from the audit vault)
sudo cybershield --attack-map       # ATT&CK map of this computer + Navigator layer: green proven, amber not proven, red blind
cybershield --list 20               # open alerts only; --closed shows the closed ones too
```

Each exercise is recorded in the audit vault, so a proof cannot be added by editing a file. A rule is green when its
exercise was detected, or it fired on a real event, in the last 90 days; red when its sensor is missing here or its
last exercise was missed. Exercises that contact the internet run only with `--network`.

### Continuity, gaps and the standards behind them (v5.2)

```bash
cybershield --risk-standards        # each step of the risk process with the clause and item of each standard
cybershield --bia                   # MTPD, RTO, RPO and MBCO of what you depend on, what you achieve, the gaps
cybershield --bia-set AST-FILES --rto 48 --rpo 24 --mtpd 168 --achieved-rto 6 --achieved-rpo 168
cybershield --gap-analysis CIS      # CIS Controls / ISO27001 (Annex A) / CSF items: met, partly, gap
sudo cybershield --doctor           # also every security layer; checked daily by cybershield-doctor.timer (cs-lin-040)
```

CyberShield is a professional tool and a teaching tool, kept in separate layers: the vault, the forensic reports and the SIEM export hold only facts and method; the explanations live in the console and the command line, and are marked "not part of the evidence".

* **A learning card for every Linux rule** (`rules/learn/linux.json`), in the same step format as the triage console: what it is, why it matters, the attacker's side (ATT&CK), numbered investigation steps with their commands, a **safe lab exercise** with the alert to expect and the command that undoes it, and references. Shown in the console's **4. Learn** tab and by `cybershield --explain RULE`.
* **Guided lab exercises (v4.20):** `cybershield --lab` lists them; `cybershield --lab cs-lin-014` (as your normal user) shows the command and its undo, asks you to type RUN, runs it, waits up to 2 minutes for the expected detection and reports how many seconds it took. The undo always runs, also on Ctrl+C or an error. The exercise is recorded in the audit vault as a `LAB` record (not a detection), and the alerts it raised are closed as *benign* with the exercise id, so the queue stays about real activity.
* **Glossary (v4.20):** `cybershield --glossary` (or `--glossary custody`) explains 82 terms used by the program and the reports (exhibit, order of volatility, TTP, RTC, significant incident...), says where each appears in CyberShield and cites the related provisions. Also a **Glossary** and a **Lab exercises** window in the dashboard.
* **Top N:** `cybershield --top 10 --hours 24` lists the most severe detections of a period, with their triage state.
* **ATT&CK actor hypotheses:** `cybershield --actors --hours 24` compares the techniques detected in the period with what MITRE ATT&CK® documents for 230 groups and campaigns (offline, `integrations/attack/attack_groups.json`, regenerated with `tools/attack_groups.py` from the official STIX data). Each technique weighs by rarity (a technique used by 2 groups says much more than one used by 120); at least 3 different techniques are needed. The output starts with a warning that shared techniques **do not prove** who attacked, lists the alternative explanations, and explains the calculation ("Why these groups?").

---

## 🧱 Working with a layered Linux desktop (v4.14)

CyberShield does not replace the firewall, the sandbox or the IDS: it reads what they record, scores it (CVSS v3.1, MITRE ATT&CK) and keeps the evidence.

```text
 UFW (in) · OpenSnitch (out) ──────► connection events (syslog) ─┐
 Suricata ─────────────────────────► fast.log ───────────────────┤
 Firejail (seccomp) · AppArmor ────► auditd ─────────────────────┤──► CyberShield DFIR ──► vault (HMAC chain) · reports
 chattr +i on /root /home /boot ───► file attributes (FIM) ──────┤        │
 ~/Downloads ──────────────────────► FIM + AI-indicator scan ────┘        └──► cybershield-siem.jsonl ──► Wazuh agent
```

* **OpenSnitch** knows which program opened each outbound connection, which an IDS cannot see. With its connection events in syslog (`sudo cybershield --opensnitch-logging`, asked by the installer; the original configuration is kept as `default-config.json.before-cybershield`), `cs-lin-027` flags a program other than a browser or editor calling an **AI model API** (LLM-enabled malware asks the model for its next command), and `cs-lin-028` a program blocked ten times in a minute.
* **AppArmor and Firejail** already report to auditd: `cs-lin-029` records policy denials (once per profile every 10 minutes) and `cs-lin-030` raises a sandboxed program killed for a forbidden system call (a sandbox escape attempt).
* **Immutable attributes:** if you protect folders with `chattr +i`, `cs-lin-031` alerts when the attribute is **removed** (except during package updates, e.g. an apt hook for `/boot`), and `cs-lin-032` when it **appears** where malware protects itself (`/tmp`, `/dev/shm`, cron, SSH keys, account files).
* **Downloads:** every new file in `~/Downloads` is recorded; files up to 20 MB are scanned **locally** for AI API keys (Anthropic, OpenAI, Hugging Face, Google, Groq) and AI API endpoints. `cs-lin-033` fires on a key, or on an executable or script that calls an AI API. Only the provider name is logged, never the key. Files over 200 MB are tracked by size and time, not hashed.

---

## 🖥️ Host analysis and AI leads: the AI proposes, a tool confirms (v5.6)
`cybershield host analyse quick` (or **Dashboard > Host & Exposure > Quick analysis**) looks at what an attacker would look at first, in about a minute, without changing anything:
- **security updates waiting**, with how many days each has been waiting since CyberShield first saw it, package lists not refreshed, a restart pending;
- **services reachable from the network** (program, port, systemd unit), and whether the firewall refuses incoming connections;
- **SSH** letting root sign in, **Secure Boot**, **firmware** security (fwupd's Host Security ID);
- **software outside APT** (Flatpak, Snap, AppImage, pip) and **programs no package manager knows** in /usr/local, /opt and ~/.local/bin;
- the **controls** not passing, cyber and physical (backups, encryption, disk health, UPS...).

Each finding gives what was found, why it matters, the ATT&CK technique and mitigation, **the fix step by step** (complete commands, a button to copy them), **how to check the fix**, **how to undo it**, its citation cards and, where fixing it makes a control pass, what it is worth in euros a year. The five actions that remove most risk come first. Each analysis is saved privately with its SHA-256 (`--json` prints it). Run it with `sudo` to name the programs behind listening ports. The deep analysis (Lynis, CVE matching with KEV and EPSS, attack paths) arrives in v5.7.

Programs that are yours: `cybershield host accept FILE…` keeps their SHA-256 and reports them again only if they change; Linux Mint's own copies in /usr/local/bin (mintsystem) are recognised by themselves.

**Desktop icon** (v5.6.2): the installer offers to put CyberShield's icon on your desktop (it opens the dashboard); later, `cybershield --desktop-icon` (or `--desktop-icon remove`).

**Review scripts and configuration files**: `cybershield host review FILE|FOLDER` (or *Review a script or config…*). Fixed patterns find the well-known cases (download-and-run, persistence, credentials, sending data out, erasing traces, root login over SSH, sudo without a password...). With the local assistant, the model may also **propose** problems, but only on a line it quotes: the tool checks that the quoted text is on that line and **drops** every proposal that is not (*quote or drop*). What remains is an **AI lead**: you confirm or reject it (`cybershield leads confirm|reject L-…`, or the buttons), and CyberShield shows, category by category, how often the model was right. Nothing is run or changed. The model also may not name a CVE or USN that is not on this computer: such identifiers are removed.

## 📚 Citations: which provision, what it means for you, why and how (v5.5.2)
Every rule, control, risk scenario, explanation and playbook cites provisions from one verified table (`rules/references.json`). `cybershield cite ID` (or `--cite ID`) shows, for each provision: the document and edition, the article, clause or item, **what it means for you** — mandatory, applies only in some cases, good practice, a method reference or context — **why** it is cited and **how** CyberShield applies it.
- Set who you are once: `cybershield --framing home` (default), `business` or `nis2`. A private person is not bound by NIS2 (Art. 2(1)) and the GDPR does not apply to purely personal or household activity (Art. 2(2)(c)); the cards say so instead of implying an obligation.
- The wording is controlled: CyberShield says what a mapping *supports*, never that anything is compliant; the tests fail otherwise. This is not legal advice.
- `cybershield findings` lists controls not passing and open alerts in one shape with their citations (`--json` for JSON lines).
- Subcommands: `cybershield risk fair`, `cybershield alerts list`, `cybershield cite CTL-BACKUP`… (`cybershield --commands`); every flag keeps working.

## 🧠 Local assistant (v5.5, optional)
A small language model **on this computer** explains alerts, risks, euros, physical risk, insurance and third parties, and quizzes you in tutor mode. It is a teacher, not an analyst: it answers only from CyberShield's own data, cites it ([S1], [S2]…), gives no verdicts, writes no command that CyberShield did not vet, and its answers are drafts kept apart from the evidence.

- Engine: [llama.cpp](https://github.com/ggml-org/llama.cpp) `llama-server` (MIT), on 127.0.0.1 only. Any OpenAI-compatible local server (for example Ollama) works too.
- Model: Qwen3.5-4B Q4_K_M GGUF (Apache 2.0, about 3 GB of RAM, CPU only; 8 GB RAM is enough).
- Set up: `tools/install_assistant.sh` downloads both, checks their SHA-256 and runs `cybershield --assistant-setup` (user service `cybershield-slm`; from v5.6 the old name `cybershield-llm` is migrated automatically).
- Use: `cybershield --ask "What does my biggest risk cost me?"`, `--about RSK-DATALOSS`, `--about <alert digest> --tutor`; in the triage console, tab **8. Assistant** (about that alert; from the dashboard: "Ask the assistant about this alert"); Risk centre > Assistant (risks, controls, third parties).
- Trust it as far as `cybershield --assistant-eval` shows: it compares the model with the verdicts you already gave.

## 🩺 Sensor health: self-check, heartbeat and clock (Linux)

A sensor that stopped quietly is worse than none: you believe you are protected. Three things watch the watcher:
* **`sudo cybershield --doctor`** checks, in one screen, that the service runs, the rules load (with their SHA-256), each log source exists and is being written, the auditd rules are loaded, the vault chain is intact, FIM is scanning, a recent heartbeat exists, the clock is synchronised, the vault disk has room and the remote mirror is mounted. Exit code 0 = OK, 1 = warnings, 2 = failures (usable from scripts and monitoring).
* **Heartbeat:** every 15 minutes the daemon writes a `HEARTBEAT` record (version, number and SHA-256 of the rules, FIM files watched, NTP state, uptime) to the SIEM export, **not** to the vault chain, and never as a detection. In Wazuh it is rule 100203; pair it with Wazuh's own *agent disconnected* alert to notice a silent sensor.
* **Clock:** forensic times are only as good as the clock. `cs-lin-022` fires when NTP is not synchronised 15 minutes after boot; `cs-lin-023` when the wall clock moves more than 2 minutes against the boot clock (which keeps counting through suspend, so a resume is not a false positive). Both are context rules, mapped to no ATT&CK technique. Every forensic report lists the clock events of the last 24 h in Annex B (system examined), next to the NTP state. Since v4.20, `--doctor` also checks the **hardware clock (RTC)**: kept in local time it jumps at every daylight-saving change, and a drift of more than a minute means every boot starts with the wrong time until NTP corrects it (a `cs-lin-023` at boot).

---

## 🗂️ Alert lifecycle, cases and metrics (Linux)

**Response playbooks (v4.22).** Every Linux rule has a playbook (`rules/learn/playbooks.json`, 15 playbooks) in the phases of NIST SP 800-61r3: preserve the evidence, analyse, contain, eradicate, recover. The commands are filled in from the alert (path, address, account, program, safely quoted); steps that change the system are marked `[CHANGES]`. CyberShield shows the commands and never runs them; each step you take is recorded in the vault, which documents the response:

```bash
cybershield --playbook cs-lin-014                  # the playbook of a rule
cybershield --playbook 1                           # for alert 1 of --list, filled in, with the steps already recorded
sudo cybershield --playbook 1 --step 5 --result done --note "job moved to /root for analysis"
```
Also in the triage console's **6. Response** tab.

**Detection exceptions (v4.21).** When a rule keeps firing on known, legitimate activity, don't silence or edit the rule: add a time-limited exception for that rule and a text of its log line (a path, a program, an account):

```bash
sudo cybershield --except cs-lin-014 --match /etc/cron.d/backup-nas --reason "NAS backup job installed by IT, ticket 42" --days 30
cybershield --exceptions                           # active, expired and removed, with who, why and until when
sudo cybershield --unexcept EXC-20261208-210000 --reason "NAS replaced"
```
Covered detections are still written to the vault and the SIEM export, marked `[excepted by EXC-… until …]`; they are only kept out of the queue and the notifications. Every exception needs a reason and ends within 90 days (default 30); adding or removing one is recorded in the vault with the SHA-256 of `/etc/cybershield/exceptions.json`, and `--doctor` fails if the file was edited by hand and warns 7 days before an exception expires. Closing an alert as a false positive suggests the command.

A SOC works cases, not loose alerts. Each alert moves **new → acknowledged → closed** (verdict: true positive, false positive or benign) and can be reopened. Every action is a **chained entry in the audit vault** (who, when, verdict, note), so a case's history cannot be rewritten; `cybershield-triage.jsonl` is the readable index for the `cybershield` group. Triage records carry no `rule_id` in the SIEM export, so closing an alert never re-triggers its rule in Wazuh (they match rule 100202).

* **Console:** *Acknowledge* and *Close case…* (verdict + note), through `pkexec`.
* **`--cases`:** alerts on the same host and subject (source IP, else target account) with less than 30 minutes between them form one incident, with its state.
* **`--metrics`:** per rule — alerts, open/closed, TP/FP/benign, **false-positive rate**, **MTTA** and **MTTR** (median minutes to acknowledge / close) and **SLA breaches** against each rule's SLA. The FP rate is what tells you which rule to tune next.
* **`--list`** says which threshold fills the queue; `--list --all` shows every detection, also below it.

---

## 📄 Forensic reports (Linux)

Every report (incident, volatile state, chain of custody) is written for a case file, following SWGDE 18-Q-002 (report writing), ISO/IEC 27037/27042, RFC 3227 and the ACPO principles. Page 1 is a summary for the SOC; the annexes are the forensic record:

| | Annex | What it states |
| :- | :--- | :--- |
| A | Request, scope and legal basis | who asked, when, why, what was in scope, under which authority (consent, policy, warrant) |
| B | System examined | host, OS, kernel, machine-id, hardware and serial, IP and MAC addresses, time zone, **NTP sync**, last boot |
| C | Tool and method | CyberShield version and **SHA-256 of the engine and rules**, the exact commands, most volatile first (ISO/IEC 27037 6.8, RFC 3227 §2.1, NIST SP 800-86 §5.2.1), the deviations from procedure, the impact of live acquisition, deviations |
| D | Exhibits and acquisition log | for **each exhibit** (EX-01, EX-02…): collected at (UTC, ms), file and description, bytes, SHA-256 (plus MD5/SHA-1 if enabled), command — also in `ACQUISITION.log` and `ACQUISITION.sha256` in the evidence folder |
| E | Observed facts | the log line verbatim (never cut), indicators, excerpts of each evidence file |
| F | Interpretation | "consistent with", alternative explanations (the rule's known false positives), recommended actions *not performed*, limitations |
| G | Timeline (UTC) | alert → acquisition (per file) → sealing → report → vault seal |
| H | Custody and disposition | who held the evidence, when and why, rows to fill in by hand, retention and final disposition |
| I–K | Integrity, glossary, data protection, declaration and signatures | how to verify the report (digest, vault seal, RFC 3161 token, signature), GDPR note, examiner / reviewer / authoriser |
| L | References | every provision cited, with document, edition and source |

All program text and reports are in international English (since v4.17; an old `lang` setting is ignored). Set the report fields once at install (they are kept across reinstalls):

```bash
sudo bash linux/install-linux.sh --yes --org "Org name" --legal-basis "Owner's consent" \
     --examiner-role "Incident responder" --requester "Name" --retention "2 years"
```
Without them the report says what is true for a personal lab (owner's consent, examination of one's own system). For a real case, the legal basis must be confirmed by a lawyer; a report documents a process, it does not make evidence admissible on its own. The Windows reports keep the earlier format for now.

### Protecting and reviewing a report (v4.19)

Reports are kept in `<evidence>/SOC-Reports/` (older reports in `Relatorios-SOC/` are still listed). Next to each report:

| File | What it is | Made by |
| :--- | :--- | :--- |
| `.sha256` | the report's digest; also sealed in the audit vault when exported as root | always |
| `.json` | the data the report states, used to write a supplementary report | always |
| `.case.jsonld` | the same exhibits, hashes and actions in [CASE/UCO](https://caseontology.org/) JSON-LD, for forensic tools that import it | always |
| `.tsr` | an **RFC 3161 timestamp token**: an independent authority signs that this exact file existed at that time | `--tsa URL` at install, or `--timestamp-report` |
| `.p7s` | a detached **CMS signature** with the examiner's certificate | `--sign-report` |

```bash
sudo bash linux/install-linux.sh --yes --tsa https://freetsa.org/tsr --extra-hashes md5,sha1   # opt-in; kept across reinstalls
cybershield --reports                                   # every report and what protects it
cybershield --report-guide                              # what each section is for and how to check it (also tab 5 of the console)
cybershield --timestamp-report REPORT.pdf               # ask the TSA again later (e.g. it was offline at export)
cybershield --sign-report REPORT.pdf --cert examiner.crt --key examiner.key
sudo cybershield --review-report REPORT.pdf --outcome agreed-with-comments --note "Timeline checked against auth.log"
sudo cybershield --supplement REPORT.pdf --reason "Adds the sudo log requested by the peer reviewer"
sudo cybershield --verify-report REPORT.pdf             # digest, vault seal, timestamp, signature and reviews
```

- **Exhibits.** Every acquired file has a number (EX-01…) used in sections D, E, G and in `ACQUISITION.log`, so a reader can cite "EX-02, line 14".
- **MD5 / SHA-1** are off by default. They exist only to compare with tools and case files that still use them; SHA-256 stays the reference digest, and the report says so.
- **Timestamps.** The request sends only the report's SHA-256 to the authority, never the report. Free public TSAs (FreeTSA `https://freetsa.org/tsr`, DigiCert `http://timestamp.digicert.com`) come with no guarantee and can be down or refuse requests (FreeTSA answered "Rejected: Error during serial number generation" on 2026-12-08); an organisation should use its own or a qualified trust service provider (eIDAS). The token is signed, so plain HTTP is fine. `--verify-report` checks the token's signature against the system trust store (enough for DigiCert or Sectigo) or the CA given with `--tsa-ca FILE` (needed for FreeTSA).
- **Signatures.** `--sign-report` uses any X.509 certificate and key (openssl). A qualified signature with the Portuguese Citizen Card is a PAdES signature made inside the PDF with the official Autenticação.gov application; it does not need this option.
- **Peer review** is recorded in the audit vault with the exact SHA-256 of the file reviewed, the reviewer and the outcome (`agreed`, `agreed-with-comments`, `disagreed`). A review by the examiner is flagged as a self-check.
- **Corrections** never edit a report: `--supplement` writes `REPORT-S1.pdf`, which names the original and its digest, the reason and the reviews recorded, and leaves the original valid.

---

## 📡 SIEM integration (Wazuh)

CyberShield's SIEM export can be shipped to **Wazuh 4.14** with its agent; the Wazuh rules are generated from the same Sigma rules (`tools/wazuh_rules.py`, checked in CI), each alert keeps its MITRE technique and a level from 8 to 13, and Wazuh's own rules run on the same logs for comparison. Step-by-step guide, including a Docker lab bound to localhost and a `wazuh-logtest` check of every rule: [integrations/wazuh/README.md](integrations/wazuh/README.md).

---

## 🧪 Development

```bash
python3 -m pip install -r requirements-dev.txt
python3 -m pytest -q tests/
pwsh -File tests/test_windows.ps1     # on Windows
```
Sigma tooling: `python3 -m pip install -r requirements-sigma.txt && sigma check rules/sigma/`.
After changing code, regenerate the checksums: `sh tools/update_checksums.sh` (tracked files only; CI checks the list).

---

## 🤝 Transparency Note

This project was built **with substantial help from an AI coding assistant** (Claude, by Anthropic), used as a learning aid: the intent was to understand how SOC/DFIR tools work and what the day-to-day work is really like, not to claim the implementation as solely the author's own. In detail:

* **Author (João Fernandes):** the project idea and goals, the original SOC/DFIR triage workflow and console concept (v1–v4.0), the choice of standards (ISO/IEC 27037, RFC 3227, NIST SP 800-61), every request and decision about what to build next, reviewing and applying each change, installing and testing it on his own Linux Mint machine, choosing the alert thresholds, and publishing.
* **AI assistant (Claude):** since v4.1, most of the implementation — the security review and fixes, the HMAC audit vault, the notifier, the Sigma rules and their ATT&CK mapping (v19, now v20), the Sigma compiler, the detection corpus, the Atomic Red Team harness, the ATT&CK coverage layer, the single-file installer, the tests, the CI and most of this documentation. The emulation results in `emulation/results/` were produced by the assistant in its own disposable sandbox, as stated in that file.
* **Verification:** nothing is accepted on the assistant's word alone. Every change is checked by the automated tests and CI in this repository (pytest, PowerShell 5.1 and 7 tests, shellcheck, PSScriptAnalyzer, the official `sigma check`) and by the author's own testing. Mistakes made along the way, including by the AI, are recorded in the [CHANGELOG](CHANGELOG.md).

## ⚠️ Educational Purpose & Disclaimer
See also [DISCLAIMER.md](DISCLAIMER.md) (`cybershield --disclaimer`).

1. **Educational & lab use only.** Test in a virtual machine before using it anywhere else.
2. **Provided "as is"**, without warranties, under the [MIT License](LICENSE), at your own risk. The author accepts no responsibility or liability for any use or misuse of the tool, of its reports or of the evidence they describe, for any failure or missed detection, nor for damage, data loss, downtime or decisions based on them.
3. **Only on systems you own or are authorised to test.** Its legal references are not legal advice.
4. **Reports document a process; they are not certified legal evidence.** They follow ISO/IEC 27037 / 27042, RFC 3227, NIST SP 800-61 and SWGDE 18-Q-002, but real proceedings need a validated method, a qualified examiner and a legal basis confirmed by a lawyer. Everything runs locally; there is no telemetry.
5. **Emulation** (Atomic Red Team) only on systems you own or are authorised to test.
6. The installer shows these terms every time (also with `--yes`) and records who accepted them, when, and the SHA-256 of the DISCLAIMER.md accepted, in the audit vault.

### ⚠️ Aviso legal (PT)
Ver também [DISCLAIMER.md](DISCLAIMER.md).

1. **Uso exclusivamente educativo e de laboratório.** Teste primeiro numa máquina virtual.
2. **Fornecido "tal como está"**, sem garantias, sob a [Licença MIT](LICENSE), por conta e risco de quem o usa. O autor não assume qualquer responsabilidade pelo uso ou mau uso da ferramenta, dos relatórios ou da prova que descrevem, por falhas ou deteções em falta, nem por danos, perda de dados, indisponibilidade ou decisões neles baseadas.
3. **Apenas em sistemas próprios ou com autorização.** As referências legais não constituem aconselhamento jurídico.
4. **Os relatórios documentam um processo; não são prova legal certificada.** Seguem a ISO/IEC 27037 / 27042, o RFC 3227, o NIST SP 800-61 e a SWGDE 18-Q-002, mas o uso em processos reais exige um método validado, um examinador qualificado e a base legal confirmada por um jurista. Tudo corre localmente; não há telemetria.
5. **Emulação** (Atomic Red Team) apenas em sistemas próprios ou com autorização.

### Trademarks & third parties
MITRE ATT&CK® and ATT&CK® are registered trademarks of The MITRE Corporation, used under the [ATT&CK Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/); this project is not affiliated with or endorsed by MITRE. Third-party software and licences are listed in [NOTICE](NOTICE).

**Author:** João Fernandes (`jpg.fernandes@gmail.com`) | **License:** MIT
