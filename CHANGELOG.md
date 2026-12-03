# Changelog

All notable architectural and security enhancements to **CyberShield DFIR** are documented in this file.

## - 2026-12-03
### Added
- **Unified SOC/DFIR Triage Console:** Aligned 3-tab carbon/graphite UI covering Incident Containment (`NIST SP 800-61`), Volatile State Acquisition (`RFC 3227`), and Chain of Custody (`ISO/IEC 27037`).
- **Automated IoC Extraction & Safe Containment:** Parameterized extraction of source IPs, target users, and commands with validated firewall blocking (`ufw` / Windows Firewall).
- **GRC & Vulnerability Enrichment:** Added `CVSS v3.1` vectors, `SLA` targets, `CVE / CWE` references, and `NIS2 / GDPR / ISO 27001` compliance mapping across UI and PDF exports.

## - 2026-12-03
### Added
- **GitHub Actions CI Pipeline (`.github/workflows/ci.yml`):** Automated security unit testing (`tests/test_security.py`) and cryptographic checksum verification (`SHA256SUMS.txt`) on every push.
- **SIEM Structured Logging:** Simultaneous export to `cybershield-siem.jsonl` for Wazuh/Elastic/Splunk ingestion.
- **Clean Uninstaller (`uninstall-linux.sh`):** Safe service removal with optional audit vault preservation.

## - 2026-12-03
### Changed
- **Modular DRY Architecture:** Refactored monolithic installers into unified parameterized engines (`core/cybershield_linux.py` and `core/cybershield_win.ps1`) supporting English and Portuguese.
- **Hardened Execution:** Eliminated `shell=True` command injection vectors and enforced `systemd` sandboxing (`ProtectSystem=strict`).

## - 2026-12-02
### Added
- **Tamper-Evident Audit Vault:** Kernel append-only protection (`chattr +a` on Linux; restricted `icacls` NTFS ACLs on Windows) combined with `PREV_HASH` SHA-256 chaining (`--verify`).
- **Operation Profiles & Dual-Write Storage:** Lab (`CVSS >= 0.0`) vs. Production (`CVSS >= 7.0`) modes and optional mirroring to network shares (NAS/SMB/UNC).
