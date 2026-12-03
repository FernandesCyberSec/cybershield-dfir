# Adversary emulation with Atomic Red Team

> 🤖 Written with AI assistance (Claude, by Anthropic) under the author's direction; see the [Transparency Note](../README.md#-transparency-note).

CyberShield's detections are measured, not assumed: `emulation/run_emulation.py` runs the [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) tests listed in `emulation/plan.json` and reads, from CyberShield's own SIEM export, which rule fired for each one.

> ⚠️ These tests really create accounts (one with GID 0), give `nobody` a shell and password, weaken `/etc/sudoers` and clear Windows logs. Run them **only in a disposable VM with a snapshot**. The harness refuses to run without `--i-am-in-a-disposable-vm` and on hardware it does not recognise as virtual.

## What is tested

| Test id | ATT&CK | Expected rule | Why it is in the plan |
| :--- | :--- | :--- | :--- |
| lin-T1136.001-1 / -6 | T1136.001 | cs-lin-005 / cs-lin-006 | Local accounts, including one in root's group |
| lin-T1078.003-8 / -11 | T1078.003 | cs-lin-005 / cs-lin-008 | New account + su; `nobody` turned into a login |
| lin-T1548.003-3 / -5 | T1548.003 | cs-lin-007 | Sudoers weakened (these atomics have **no cleanup**: the harness restores the file) |
| lin-ssh-bruteforce | T1110.001 | cs-lin-003 | Six wrong SSH passwords (needs `openssh-server`, `sshpass`) |
| lin-suricata-testmynids | T1190 | cs-lin-004 | Suricata's classic test page (needs Suricata) |
| win-T1136.001-4 / -5 | T1136.001 | cs-win-4720 | `net user /add`, `New-LocalUser` |
| win-T1078.003-1 | T1078.003 | cs-win-4720 + cs-win-4732 | New account added to Administrators |
| win-T1685.005-1-system | T1685.005 | none (**known gap**) | The atomic's default clears *System* (event 104), which is not monitored |
| win-T1685.005-1-security | T1685.005 | cs-win-1102 | Same atomic on the Security log |
| win-logon-bruteforce | T1110.001 | cs-win-4625 | Six failed network logons |

Atomics that download and execute code from the internet (e.g. *SUDO Brute Force – Debian*) or need interactive input (`sudo vim`) are deliberately left out; a test checks that the plan never pipes downloads into a shell.

## Running it (Linux VM)

```bash
# 1. CyberShield installed and running in the VM
sudo bash linux/install-linux.sh
# 2. PowerShell and Invoke-AtomicRedTeam (official installer, run inside the VM)
#    (Microsoft's package repository for Ubuntu 24.04, also used by Linux Mint 22, where snap is disabled)
wget -q https://packages.microsoft.com/config/ubuntu/24.04/packages-microsoft-prod.deb
sudo dpkg -i packages-microsoft-prod.deb && sudo apt update && sudo apt install -y powershell
pwsh -c "IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing); Install-AtomicRedTeam -getAtomics"
# 3. Optional, for the custom tests
sudo apt install openssh-server sshpass
# 4. See what will run, then run it
python3 emulation/run_emulation.py --list
python3 emulation/run_emulation.py --dry-run
sudo python3 emulation/run_emulation.py --i-am-in-a-disposable-vm --module ~/AtomicRedTeam/invoke-atomicredteam/Invoke-AtomicRedTeam.psd1 --atomics ~/AtomicRedTeam/atomics
```

When run with `sudo`, pass `--module` and `--atomics` explicitly (otherwise `~` is root's home).

## Running it (Windows VM, elevated)

```powershell
& "$env:ProgramFiles\CyberShield\cybershield_win.ps1" -Verify     # CyberShield installed
auditpol /set /subcategory:"Logon" /failure:enable
auditpol /set /subcategory:"User Account Management" /success:enable
auditpol /set /subcategory:"Security Group Management" /success:enable
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing); Install-AtomicRedTeam -getAtomics
python emulation\run_emulation.py --i-am-in-a-disposable-vm
```

## Reading the results

Each run writes `emulation/results/<host>-<platform>-<UTC>.md` and `.json`:

| Outcome | Meaning |
| :--- | :--- |
| DETECTED | Every expected rule fired (other rules that fired are listed too) |
| PARTIAL / MISSED | Some / none of the expected rules fired: a detection gap to fix |
| GAP-CONFIRMED | A documented gap behaved as documented |
| UNEXPECTED-DETECTION | A documented gap was detected after all: update the plan |
| SKIPPED | A prerequisite (sshpass, Suricata, ...) is missing |

The first results, from a disposable Ubuntu 24.04 environment, are in `emulation/results/`.
