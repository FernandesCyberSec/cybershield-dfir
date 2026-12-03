# CyberShield DFIR emulation results (linux)

> 🤖 This run was performed by the AI assistant (Claude, by Anthropic) in its own disposable sandbox, at the author's request, and this report was written by it. It has not yet been repeated by the author in his own VM.

- Environment: disposable Ubuntu 24.04.5 LTS container (same base as Linux Mint 22), rsyslog writing `/var/log/auth.log`, OpenSSH server, CyberShield DFIR 4.5.0 daemon with a temporary HMAC vault.
- Method: the commands of each Atomic Red Team test were executed **verbatim with their default inputs** directly in bash (PowerShell / Invoke-AtomicRedTeam could not be installed in that environment), followed by each test's cleanup. Detections were read from CyberShield's SIEM export (`rule_id`). `/etc/sudoers` was restored from a copy after the two sudo tests.
- Date (UTC): 2026-12-03
- Summary: **DETECTED 7**, not run 1 (Suricata not installed)

| Test | ATT&CK | Expected | Fired | Outcome | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| lin-T1136.001-1 — Create a user account on a Linux system | T1136.001 | cs-lin-005 | cs-lin-005 | **DETECTED** | |
| lin-T1136.001-6 — Create a new user with root GID | T1136.001 | cs-lin-006 | cs-lin-001, cs-lin-006 | **DETECTED** | cs-lin-001: the test's own `sudo chpasswd` |
| lin-T1078.003-8 — Create local account and su to it | T1078.003 | cs-lin-005 | cs-lin-002, cs-lin-005 | **DETECTED** | cs-lin-002: the test's `su art` |
| lin-T1078.003-11 — Login as nobody | T1078.003 | cs-lin-008 | cs-lin-008 | **DETECTED** | The cleanup (restoring nologin) also alerts: any change to a service account does |
| lin-T1548.003-3 — Unlimited sudo cache timeout | T1548.003 | cs-lin-007 | cs-lin-001, cs-lin-007 | **DETECTED** | cs-lin-001: `visudo -c` syntax check |
| lin-T1548.003-5 — Disable tty_tickets | T1548.003 | cs-lin-007 | cs-lin-001, cs-lin-007 | **DETECTED** | sudo logs the `sh -c` argument in quotes |
| lin-ssh-bruteforce — Six wrong SSH passwords (custom) | T1110.001 | cs-lin-003 | cs-lin-003 | **DETECTED** | 6 failures → exactly one alert; from 127.0.0.1 the group shows `-` (loopback is not an IoC) |
| lin-suricata-testmynids (custom) | T1190 | cs-lin-004 | - | not run | Suricata not available in the container |

Real log lines captured during this run were added to `tests/samples/linux_logs.jsonl`. The audit vault verified intact afterwards (HMAC-SHA256).

Not yet run: the Windows tests in `emulation/plan.json` (run them in a Windows VM with `run_emulation.py`).
