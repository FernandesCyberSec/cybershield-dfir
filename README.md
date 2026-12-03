# 🛡️ CyberShield DFIR — Endpoint Defense & SOC/DFIR Triage Console

![License: MIT](https://shields.io)
![Platform](https://shields.io)
![Standards](https://shields.io)
![Purpose](https://shields.io)

**CyberShield DFIR** is an open-source, double-click endpoint security orchestration and Digital Forensics & Incident Response (**DFIR**) triage console for **Linux** and **Windows** (available in **English** and **Portuguese**).

---

## 📦 Available Installers (Double-Click Ready)

| Language | Linux *(Ubuntu / Linux Mint / Debian)* | Windows *(Windows 10 / 11)* |
| :--- | :--- | :--- |
| **English** | `install-cybershield-dfir-linux.sh` | `install-cybershield-dfir-windows.bat` |
| **Português** | `instalar-defesa-soc.sh` | `instalar-defesa-soc-windows.bat` |

### Quick Start
* **Linux:** Double-click the `.sh` file -> select **Run in Terminal** -> accept the MIT License & Disclaimer -> enter `sudo` password.
* **Windows:** Double-click the `.bat` file -> approve **UAC Administrator** prompt -> accept the MIT License & Disclaimer.

---

## 🚀 Key Capabilities

* **Multi-Layer Defense Orchestration:** Automatically configures and monitors **Suricata IDS**, **ClamAV**, **AIDE**, **Rkhunter**, and **UFW** on Linux; and **Microsoft Defender**, **Windows Firewall**, and **Windows Security Event Logs (`4625`, `1116`, `4688`)** on Windows.
* **Structured SOC Triage (3-Tab Console):**
  1. **Summary & Containment:** Real-time **CVSS v3.1** scoring, **CVE** extraction, **MITRE ATT&CK** mapping, and one-click copyable remediation commands.
  2. **RAM & Volatile State (`RFC 3227`):** Captures active sockets, running processes, live kernel binaries, and full process RAM dumps (`gcore` / `MiniDump`).
  3. **Chain of Custody (`ISO/IEC 27037`):** Dual-folder forensic vault (`01_IMMUTABLE_MASTER` + `02_WORKING_COPY`), UTC `SHA-256` cryptographic sealing, and filesystem immutability (`chattr +i` / `ReadOnly`).
* **Local Forensic PDF Reporting:** Generates structured Incident Reports, RAM Acquisition Reports, and Chain of Custody Records saved locally to `Documents/Relatorios-SOC` with zero external telemetry.

---

## ⚠️ Educational Purpose & Liability Disclaimer

1. **Educational & Self-Learning Only:** Developed exclusively for cybersecurity study, lab testing, and Blue Team / DFIR self-learning, with no commercial or profit-making purpose.
2. **As-Is Warranty:** Provided **"AS IS"**, without warranties of any kind. Always test in a controlled environment before applying to production systems. The author assumes no liability for damages, data loss, or downtime.
3. **Sample Templates & Privacy:** Generated PDF reports, CVSS scores, and custody records are illustrative triage templates and do not constitute legal proof on their own. 100% local execution with zero external data transmission.
4. **Trademarks:** Independent project with no official affiliation with Linux, Microsoft, Wazuh, Suricata, ClamAV, or MITRE.

**Author:** João Fernandes (`jpg.fernandes@gmail.com`) | **License:** MIT
