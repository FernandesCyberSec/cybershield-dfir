# 🛡️ CyberShield DFIR v4.0 — Cross-Platform Endpoint Defense & SOC/DFIR Triage Console

![License: MIT](https://shields.io)
![Platform](https://shields.io)
![Standards](https://shields.io)
![Architecture](https://shields.io)
![Development](https://shields.io)

**CyberShield DFIR v4.0** is an open-source, modular endpoint security orchestration and Digital Forensics & Incident Response (**DFIR**) triage console for **Linux** and **Windows** (supporting **English** and **Portuguese**).

---

## 🖼️ Visual Preview (Console & Forensic Reporting)

| Interactive 3-Tab SOC/DFIR Console | Automated 1-Page Forensic Brief (`ISO/IEC 27037`) |
| :---: | :---: |
| ![SOC Triage Console](docs/console-preview.png) | ![Forensic PDF Report](docs/forensic-report.png) |

---

## 🤝 Transparency Note (How This Project Was Built)
* **Human-Led Architecture & Domain Vision:** The entire architecture, SOC triage workflow, risk scoring logic (**CVSS v3.1**), **MITRE ATT&CK** mapping, forensic chain-of-custody requirements (**ISO/IEC 27037**, **RFC 3227**, **NIST SP 800-61**), and tamper-evident vault design were conceived and specified by me.
* **AI-Assisted Implementation:** Because my core focus is cybersecurity operations, cyber risk, and GRC rather than software engineering, I partnered with **Artificial Intelligence as a coding co-pilot** to modularize and harden the codebase—validating every feature through automated security tests (`tests/test_security.py`) and cross-platform CI.

---

## 📂 Clean Cross-Platform Architecture

```text
cybershield-dfir/
├── linux/
│   ├── cybershield_linux.py      # Hardened Linux engine (Sigma rules, 3-Tab GUI, 1-Page PDF, SHA-256 Chain)
│   ├── install-linux.sh          # Linux systemd sandboxed installer (EN/PT, Lab/Prod, Local/NAS Vault)
│   └── uninstall-linux.sh        # Clean Linux uninstaller preserving forensic audit logs
├── windows/
│   ├── cybershield_win.ps1       # Hardened Windows engine (Sigma rules, WPF XAML GUI, DFIR Brief, SHA-256)
│   └── install-windows.bat       # Lightweight Windows UAC installer
├── rules/
│   └── sigma_rules.json          # Declarative external detection rules (CVSS, MITRE ATT&CK, CVE/CWE, GRC)
├── tests/
│   └── test_security.py          # Automated Red Team, tamper-detection & anti-Self-DoS security suite
├── docs/
│   ├── ARCHITECTURE.md           # Threat model, defense-in-depth & data flow specification
│   ├── console-preview.png       # Visual preview of the 3-tab SOC & Forensics console
│   └── forensic-report.png       # Sample exported 1-page ISO/IEC 27037 Chain of Custody PDF report
├── .github/workflows/ci.yml      # Cross-platform GitHub Actions CI (Ubuntu + Windows Server)
├── CHANGELOG.md                  # Version history & security hardening log
├── LICENSE                       # MIT License
├── SECURITY.md                   # Educational disclaimer, threat model & responsible disclosure policy
└── SHA256SUMS.txt                # Cryptographic hashes for supply-chain verification
```

---

## 🚀 Quick Installation

* **Linux (Ubuntu / Debian / Mint):**
  ```bash
  sudo bash linux/install-linux.sh
  ```
* **Windows 10 / 11 / Server (Run as Administrator):**
  ```cmd
  windows\install-windows.bat
  ```

---

## ⚠️ Educational Purpose & Liability Disclaimer
1. **Educational & Self-Learning Only:** Developed exclusively for cybersecurity study, lab testing, and Blue Team / DFIR self-learning, with no commercial or profit-making purpose.
2. **As-Is Warranty:** Provided **"AS IS"**, without warranties of any kind. Always test in a controlled environment before applying to production systems. The author assumes no liability for damages, data loss, or downtime.
3. **Sample Templates & Privacy:** Generated PDF/HTML reports, CVSS scores, and custody records are illustrative triage templates and do not constitute legal proof on their own. 100% local execution with zero external telemetry.

**Author:** João Fernandes (`jpg.fernandes@gmail.com`) | **License:** MIT
