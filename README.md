# 🛡️ CyberShield DFIR v2.0 — Enterprise Endpoint Defense & SOC/DFIR Triage Console

![License: MIT](https://shields.io)
![Platform](https://shields.io)
![Standards](https://shields.io)
![Development](https://shields.io)

**CyberShield DFIR v2.0** is an open-source, double-click endpoint security orchestration and Digital Forensics & Incident Response (**DFIR**) triage console for **Linux** and **Windows** (available in **English** and **Portuguese**).

---

## 🧠 How This Project Was Built (Transparency Note)

* **Human-Led Architecture & Domain Vision:** The entire concept, SOC triage workflow, risk scoring logic (**CVSS v3.1**), **MITRE ATT&CK** mapping, forensic chain-of-custody requirements (**ISO/IEC 27037**, **RFC 3227**, **NIST SP 800-61**), and user experience were designed by me from scratch.
* **AI-Assisted Implementation:** As my core focus is cybersecurity operations, risk management, and GRC rather than software engineering, I used **Artificial Intelligence as a coding co-pilot** to translate my architectural specifications into cross-platform Bash, Python, and PowerShell scripts—testing, validating, and refining every feature iteratively in real lab environments.

---

## 📦 Available Installers (Double-Click Ready)

| Language | Linux *(Ubuntu / Linux Mint / Debian)* | Windows *(Windows 10 / 11)* |
| :--- | :--- | :--- |
| **English** | `cybershield-dfir-Linux_EN.sh` | `cybershield-dfir-Windows_EN.bat` |
| **Português** | `cybershield-dfir-Linux_PT.sh` | `cybershield-dfir-Windows_PT.bat` |

### Quick Start
* **Linux:** Double-click the `.sh` file -> select **Run in Terminal** -> accept the MIT License & Disclaimer -> choose **Operation Profile** (`Lab` or `Production`) & **Log Vault Destination** (`Local` or `Network Share`).
* **Windows:** Double-click the `.bat` file -> approve **UAC Administrator** prompt -> accept the MIT License & Disclaimer -> choose **Operation Profile** & **Log Vault Destination**.

---

## 🚀 Key Capabilities (v2.0 Enterprise Hardening)

* **Operation Profiles (Alert Fatigue Control):**
  * **Lab / Learning Mode (`CVSS >= 0.0`):** Displays interactive triage popups for all security events.
  * **Enterprise / Production Mode (`CVSS >= 7.0`):** Silently logs routine activity to the tamper-evident vault and triggers active popups **only** for High and Critical threats.
* **Flexible Log Vault Destination (Local + Network Dual-Write):**
  * During installation, choose between storing logs in the **Local Hardened Vault** (`/var/lib/cybershield-vault` on Linux / `C:\ProgramData\CyberShield-Vault` on Windows) or **Dual-Write Mirroring** to a **Network Share (NAS / SMB / NFS / UNC path)** to prevent local log deletion by attackers.
* **Tamper-Evident Cryptographic Hash-Chaining (`PREV_HASH` SHA-256):**
  * Every audit entry embeds the `SHA-256` digest of the preceding entry, protected by kernel **Append-Only (`chattr +a`)** attributes on Linux and restricted **NTFS ACLs (`icacls`)** on Windows.
* **Structured 3-Tab SOC/DFIR Console & Local PDF Reporting:**
  * **Tab 1 — Summary & Containment:** Real-time **CVSS v3.1**, **CVE**, **MITRE ATT&CK**, and copyable remediation playbooks.
  * **Tab 2 — RAM & Volatile State (`RFC 3227`):** Live sockets, process trees, and full process RAM dumps (`gcore` / `MiniDump`).
  * **Tab 3 — Chain of Custody (`ISO/IEC 27037`):** Dual-folder forensic vault (`01_IMMUTABLE_MASTER` + `02_WORKING_COPY`), UTC `SHA-256` sealing, and write-protection locking.

---

## ⚠️ Educational Purpose & Liability Disclaimer

1. **Educational & Self-Learning Only:** Developed exclusively for cybersecurity study, lab testing, and Blue Team / DFIR self-learning, with no commercial or profit-making purpose.
2. **As-Is Warranty:** Provided **"AS IS"**, without warranties of any kind. Always test in a controlled environment before applying to production systems. The author assumes no liability for damages, data loss, or downtime.
3. **Sample Templates & Privacy:** Generated PDF reports, CVSS scores, and custody records are illustrative triage templates and do not constitute legal proof on their own. 100% local execution with zero external telemetry.
4. **Trademarks:** Independent project with no official affiliation with Linux, Microsoft, Wazuh, Suricata, ClamAV, or MITRE.

**Author:** João Fernandes (`jpg.fernandes@gmail.com`) | **License:** MIT
