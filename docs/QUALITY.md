# Quality gates

> 🤖 Written with AI assistance (Claude, by Anthropic) under the author's direction.

CyberShield is written by one person with an AI assistant. A second reviewer is replaced, as far as it can be, by gates that run on every change; anything a gate cannot judge is listed for human review.

## Gates on every change (CI and before each release)

| Gate | What it proves |
| :--- | :--- |
| `pytest` as root and as an unprivileged user, Python 3.11 and 3.12; GUI tests on a virtual display | Behaviour, including permissions and the graphical console |
| Coverage of `linux/` and `tools/` must stay at or above the baseline below | New code comes with tests |
| `pyflakes`, `py_compile`, `shellcheck` | No dead names, syntax errors or shell pitfalls |
| `sigma check` and the compiled-rules, Wazuh-rules and ATT&CK-layer checks | Rules, conversions and coverage views never drift |
| `tools/gen_docs.py --check` | The command-line reference and the capability matrix match the code |
| Reference and citation tests | Every provision is in the verified table, every citation has applicability, why and how, and nothing claims compliance |
| Licence tests | MITRE's copyright designation and licence travel with every copy of ATT&CK data |
| Reproducible build | The same commit gives the same installer, byte for byte |
| CodeQL | Static analysis of the Python and PowerShell code |

## Coverage baseline

Measured on 2026-12-14 (v5.5.2), tests without the GUI: **75 %** of `linux/` and `tools/` (engine 75 %). CI fails below 74 %.

## Critical zones: human review and higher coverage

These parts protect evidence, privileges or the supply chain. A change to them needs a line-by-line human review recorded in the commit message and tests for the new lines; the target is 90 % coverage each.

| Zone | Functions | Coverage now |
| :--- | :--- | :--- |
| Vault | `chain_digest`, `check_vault`, `load_vault_key`, `write_seal`, `verify_vault` (CLI wrapper) | 100 %, 85 %, 78 %, 82 %, 14 % |
| Containment | `blockable_ip`, `block_ip_safely`, `request_block` (pkexec wrapper) | 100 %, 79 %, 9 % |
| Content updates | `verify_signature`, `verify_pack_signature`, `validate_content`, `update_content`, `rollback_content` | 100 %, 83 %, 92 %, 80 %, 74 % |
| Reports | `seal_report`, `verify_report`, `sign_report`, `timestamp_report` | 80 %, 85 %, 86 %, 93 % |
| Assistant | `_loopback`, `sanitize_answer`, `sanitize_references` | 71 %, 100 %, 100 % |

The wrappers at low coverage (`verify_vault`, `request_block`) only call `pkexec` or print; the logic they call is covered.

## Still to do (tracked in the roadmap)

* Fuzzing of the log parsers (auth.log, auditd, Suricata, OpenSnitch): the surface an attacker writes to.
* Mutation testing of the critical zones.
* OpenSSF Scorecard and Best Practices badge.
* A yearly independent review of the threat model (docs/ARCHITECTURE.md, section 3) and of the critical zones.
