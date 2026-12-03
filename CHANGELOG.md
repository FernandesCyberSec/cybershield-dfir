# Changelog

All notable changes to **CyberShield DFIR** are documented here.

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
