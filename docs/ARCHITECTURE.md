# CyberShield DFIR v4.0 Pro — Threat Model & Technical Architecture

## 1. Defense-in-Depth & Tamper-Resistance Design
* **Privilege Separation:** Core engines reside in root-owned system directories (`/usr/local/lib/cybershield` on Linux; `C:\ProgramData\CyberShield-Vault` on Windows) isolated from standard user profiles.
* **Kernel Append-Only Protection (`chattr +a`):** Audit logs cannot be truncated or modified in-place even by privileged processes without kernel attribute revocation.
* **Cryptographic Hash-Chaining (`PREV_HASH`):** Each entry embeds the `SHA-256` digest of its predecessor (`--verify` detects any single-bit alteration).
* **Parameterized Execution & IoC Guardrails:** System commands execute via argument arrays (`shell=False`) with strict `ipaddress` validation (blocking loopback/unspecified targets), eliminating Command Injection vectors.

## 2. Standards Alignment Matrix

| Standard / Framework | Implementation in CyberShield DFIR |
| :--- | :--- |
| **CVSS v3.1** | Dynamic severity scoring (`0.0–10.0`) driving Lab vs. Production alert thresholds |
| **MITRE ATT&CK** | Technique tagging (`T1110`, `T1548.003`, `T1190`, `T1046`) on alerts & reports |
| **NIST SP 800-61** | Structured Incident Triage, IoC extraction & Active Containment playbooks |
| **RFC 3227** | Order of Volatility capture (live network sockets before disk artifacts) |
| **ISO/IEC 27037** | Dual-folder evidence vault (`01_IMMUTABLE_MASTER` + `02_WORKING_COPY`) & UTC `SHA-256` sealing |
