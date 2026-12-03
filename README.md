# 🛡️ CyberShield DFIR v3.0 — Modular Endpoint Defense & SOC/DFIR Triage Console

![License: MIT](https://shields.io)
![Platform](https://shields.io)
![Standards](https://shields.io)
![Architecture](https://shields.io)
![Development](https://shields.io)
![CI Status](https://github.com)

**CyberShield DFIR v3.0** is an open-source, modular endpoint security orchestration and Digital Forensics & Incident Response (**DFIR**) triage console for **Linux** and **Windows** (supporting **English** and **Portuguese**).

---

## 🖼️ Visual Preview (Console & Forensic Reporting)

| Interactive 3-Tab SOC/DFIR Console | Automated Chain of Custody Report (`ISO/IEC 27037`) |
| :---: | :---: |
| ![SOC Triage Console](docs/console-preview.png) | ![Forensic PDF Report](docs/forensic-report.png) |

---

## 🧠 Transparency Note (How This Project Was Built)
* **Human-Led Architecture & Domain Vision:** The entire architecture, SOC triage workflow, risk scoring logic (**CVSS v3.1**), **MITRE ATT&CK** mapping, forensic chain-of-custody requirements (**ISO/IEC 27037**, **RFC 3227**, **NIST SP 800-61**), and tamper-evident vault design were conceived and specified by me.
* **AI-Assisted Implementation:** Because my core focus is cybersecurity operations, cyber risk, and GRC rather than software engineering, I partnered with **Artificial Intelligence as a coding co-pilot** to modularize and harden the codebase—validating every feature through automated security tests (`tests/test_security.py`).

---

## 📂 Clean Modular Architecture
```text
cybershield-dfir/
├── core/
│   ├── cybershield_linux.py   # Unified Linux engine (Detection, 3-Tab GUI, PDF Reports, SHA-256 Chain)
│   └── cybershield_win.ps1    # Unified Windows engine (Detection, 3-Tab GUI, DFIR, NTFS ACLs)
├── docs/
│   ├── console-preview.png    # Visual preview of the 3-tab SOC & Forensics console
│   └── forensic-report.png    # Sample exported ISO/IEC 27037 Chain of Custody PDF report
├── tests/
│   └── test_security.py       # Automated security & tamper-detection tests
├── install-linux.sh           # Lightweight Linux installer (EN/PT, Lab/Prod, Local/NAS Vault)
├── install-windows.bat        # Lightweight Windows UAC installer
├── LICENSE                    # MIT License
├── SECURITY.md                # Educational disclaimer & local-only privacy policy
└── SHA256SUMS.txt             # Cryptographic hashes for supply-chain verification
```

---

## ⚠️ Educational Purpose & Liability Disclaimer
1. **Educational & Self-Learning Only:** Developed exclusively for cybersecurity study, lab testing, and Blue Team / DFIR self-learning, with no commercial or profit-making purpose.
2. **As-Is Warranty:** Provided **"AS IS"**, without warranties of any kind. Always test in a controlled environment before applying to production systems. The author assumes no liability for damages, data loss, or downtime.
3. **Sample Templates & Privacy:** Generated PDF reports, CVSS scores, and custody records are illustrative triage templates and do not constitute legal proof on their own. 100% local execution with zero external telemetry.

**Author:** João Fernandes (`jpg.fernandes@gmail.com`) | **License:** MIT
