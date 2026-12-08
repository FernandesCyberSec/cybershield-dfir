# Security Policy & Educational Disclaimer

> 🤖 Written with AI assistance (Claude, by Anthropic) under the author's direction; see the [Transparency Note](README.md#-transparency-note).

## Educational & Non-Commercial Purpose
**CyberShield DFIR** is an open-source project developed strictly for **educational, self-learning, and controlled lab simulation purposes**. It is not a commercial product and carries no service-level agreements (SLA), warranties, or legal liability. The full terms of use are in [DISCLAIMER.md](DISCLAIMER.md).

## Privacy & Local-Only Execution
* **Zero Telemetry:** All detection rules, cryptographic hashes, and PDF reports execute and remain 100% locally on the host system (or on an administrator-configured local network share).
* **No External Data Collection:** No user data, logs, or system metrics are transmitted to the author. The heartbeat (v4.12) is written only to the local SIEM export; it leaves the machine only if you forward that file to your own SIEM. If you configure a timestamp authority (`--tsa`, v4.19), only the SHA-256 of each report is sent to it, never the report.

## Command-line Recording (v4.13)
When auditd is installed, CyberShield asks it to record the command line of every program started by a logged-in user (rules `cs-lin-025`/`026`). The records stay in `/var/log/audit` (root only) and are rotated by auditd; remove `/etc/audit/rules.d/cybershield.rules` and run `sudo augenrules --load` to stop it.

## Downloads Scanning (v4.14)
Files up to 20 MB that appear in `~/Downloads` are read locally to look for AI API keys and endpoints. Nothing is sent anywhere; the log records only the provider name and whether the file is executable, never the key.

## Verifying a Release
From v4.12.0 every release installer is built by the release workflow and signed through Sigstore: `gh attestation verify cybershield-dfir-linux-<version>.run -R FernandesCyberSec/cybershield-dfir`. Its CycloneDX SBOM (`.cdx.json`) lists every bundled file with its SHA-256. A file that fails verification must not be installed.

## Safe Usage Guidelines
* Always test installers in a **virtual machine or isolated lab environment** before running them on a primary workstation.
* Generated PDF reports, CVSS scores, and Chain of Custody logs are **educational templates** designed to demonstrate `ISO/IEC 27037`, `RFC 3227`, and `NIST SP 800-61` workflows and do not constitute certified legal evidence on their own.

## Reporting Issues
For educational feedback or bug reports, please open an Issue on this GitHub repository or contact `jpg.fernandes@gmail.com`.

## Aviso legal (PT)
O **CyberShield DFIR** é um projeto de código aberto para fins **educativos, de autoaprendizagem e de laboratório**, distribuído sob a Licença MIT, **sem garantias** e **sem responsabilidade do autor** pelo seu uso, pelos relatórios que produz ou por quaisquer danos, perda de dados ou decisões neles baseadas. Os relatórios documentam um processo e não constituem prova legal certificada. Não há telemetria: tudo corre localmente.
