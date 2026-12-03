# 🛡️ CyberShield DFIR v4.3 — Educational Endpoint Detection & DFIR Triage Console

![License: MIT](https://img.shields.io/badge/license-MIT-blue)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows-lightgrey)
![Purpose](https://img.shields.io/badge/purpose-education%20%26%20lab-orange)

**CyberShield DFIR** is an open-source, educational endpoint detection and Digital Forensics & Incident Response (**DFIR**) triage toolkit for **Linux** and **Windows** (English and Portuguese). It is built to teach and demonstrate a SOC/DFIR workflow in a lab — not to replace an EDR or a forensic suite.

---

## 🖼️ Visual Preview

| Triage console (3 tabs) | Exported report |
| :---: | :---: |
| ![SOC Triage Console](docs/console-preview.png) | ![Forensic PDF Report](docs/forensic-report.png) |

> Screenshots are from v4.0; labels changed slightly since then (for example "RAM Dump" is now "Volatile State").

---

## ✅ What it actually does

| Component | Linux | Windows |
| :--- | :--- | :--- |
| **Detection** | Daemon (systemd, sandboxed) tails `auth.log` and Suricata `fast.log` | Monitor (scheduled task as SYSTEM) reads the Security event log by record ID |
| **Rules** | Keyword/regex rules in `rules/sigma_rules.json` (Sigma-*inspired*, not the Sigma format) with per-log-source scoping, `keywords_all/any/none`, `pattern`, thresholds (e.g. 5 SSH failures from one IP in 60 s) and suppression | Same file: rules by `event_id` plus optional keyword filters (4625 brute force, 4672, 4720, 1102 log cleared) |
| **Audit vault** | Append-only (`chattr +a`) log, each entry chained with **HMAC-SHA256** (root-only key), a head file that detects removal of the newest entries, optional off-host mirror cross-checked by `--verify` | Same design with a SYSTEM/Administrators-only ACL and a named mutex |
| **Triage console** | Tkinter, run **as the analyst** (`cybershield --triage`), never as root | WPF, run elevated by the analyst (`-Triage`) |
| **Notifications** | Desktop notification per alert with an "Open triage" button; bursts summarised; the console opens by itself for scores ≥ 7.5 (one at a time, configurable) | — |
| **Containment** | `--block IP` / console button → `ufw prepend deny` (placed before existing allow rules), through `pkexec` | `-Block IP` / console button → inbound + outbound Windows Firewall rules |
| **Evidence** | Collects sockets, processes and sessions (RFC 3227 order), SHA-256 manifest in `sha256sum -c` format, working copy re-hashed, master set read-only (`chattr +i` when run as root) | Same collection and manifest; read-only attribute |
| **Reports** | PDF (ReportLab) or text fallback | HTML |

**Not included (manual steps shown in the console):** full-RAM or process memory acquisition (use AVML/LiME, `gcore`, ProcDump or WinPmem), disk imaging, legal-grade chain of custody.

**About the scores:** each rule assigns a 0–10 severity on the CVSS scale and an illustrative vector. These are *rule-level risk scores*, not CVSS assessments of a vulnerability, and alerts no longer cite unrelated CVEs.

---

## 📂 Layout

```text
cybershield-dfir/
├── linux/
│   ├── cybershield_linux.py   # daemon, vault, rules engine, triage console, reports
│   ├── install-linux.sh       # installer (interactive or --yes), systemd unit, group & key
│   └── uninstall-linux.sh     # removes the service; keeps the vault unless you say otherwise
├── windows/
│   ├── cybershield_win.ps1    # monitor, vault, rules, WPF console, HTML reports
│   ├── install-windows.bat    # elevates and runs install-windows.ps1
│   ├── install-windows.ps1    # installer: files, ACLs, key, SYSTEM scheduled task
│   └── uninstall-windows.ps1
├── rules/sigma_rules.json     # detection rules (both platforms)
├── tests/                     # pytest suite (Linux) + PowerShell tests (Windows)
├── docs/ARCHITECTURE.md       # threat model, data flow, limitations
├── .github/workflows/ci.yml   # shellcheck, pyflakes, pytest, PSScriptAnalyzer, PS 5.1 + 7 tests, checksums
├── CHANGELOG.md  SECURITY.md  LICENSE
└── SHA256SUMS.txt             # integrity of the code files (checked in CI)
```

---

## 🚀 Installation

**Linux (Ubuntu / Debian / Mint, systemd):**
```bash
git clone https://github.com/FernandesCyberSec/cybershield-dfir.git && cd cybershield-dfir
sha256sum -c SHA256SUMS.txt
sudo bash linux/install-linux.sh          # or: --yes --lang PT --profile PROD --net-dir /mnt/nas/cs
```
Optional: `sudo apt install python3-tk python3-reportlab` for the console and PDF reports.

Daily use:
```bash
sudo cybershield --verify        # verify the audit vault
cybershield --list               # recent alerts (members of the 'cybershield' group)
cybershield --triage             # open the console for the latest alert
cybershield --demo               # open the console with a sample alert
sudo cybershield --block 1.2.3.4 # contain a public IP with UFW
cybershield --notify             # desktop notifications (autostarted at login)
```
After installing, log out and back in (or reboot) so the `cybershield` group and notifications take effect.

**Windows 10 / 11 / Server (run as Administrator):**
```cmd
windows\install-windows.bat
```
Then, from an elevated PowerShell: `& "$env:ProgramFiles\CyberShield\cybershield_win.ps1" -Verify | -List | -Triage | -Demo | -Block <IP>`.

**Profiles:** `LAB` queues every alert for triage; `PROD` queues only scores ≥ 7.0. Every alert is still written to the audit vault.

---

## 🧪 Development

```bash
python3 -m pip install -r requirements-dev.txt
python3 -m pytest -q tests/
pwsh -File tests/test_windows.ps1     # on Windows
```
After changing code, regenerate the checksums: `sha256sum linux/* windows/* rules/* tests/* > SHA256SUMS.txt`.

---

## 🤝 Transparency Note
* **Human-led design:** the SOC triage workflow, rule content, MITRE ATT&CK mapping and the forensic workflow (ISO/IEC 27037, RFC 3227, NIST SP 800-61) were designed by the author.
* **AI-assisted implementation:** the code was written with an AI coding assistant and is checked by the automated tests and CI in this repository.

## ⚠️ Educational Purpose & Disclaimer
1. **Educational & lab use only.** Test in a virtual machine before using it anywhere else.
2. **Provided "as is"**, without warranties. The author accepts no liability for damage, data loss or downtime.
3. **Reports are templates.** They help practise ISO/IEC 27037 / RFC 3227 / NIST SP 800-61 workflows but are not legal evidence on their own. Everything runs locally; there is no telemetry.

**Author:** João Fernandes (`jpg.fernandes@gmail.com`) | **License:** MIT
