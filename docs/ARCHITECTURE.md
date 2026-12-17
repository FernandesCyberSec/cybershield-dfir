# CyberShield DFIR v6.0 — Architecture, threat model and decisions

> 🤖 Written with AI assistance (Claude, by Anthropic) under the author's direction; see the [Transparency Note](../README.md#-transparency-note).

What each platform does is in [CAPABILITIES.md](CAPABILITIES.md) and every command-line option in [CLI.md](CLI.md); both are generated from the code (`tools/gen_docs.py`) and the tests fail if they drift.

## 1. Context

```text
                 ┌──────────────── this computer (Linux Mint / Ubuntu) ────────────────┐
 you (analyst) ──┤ dashboard · triage console · risk centre · terminal (cybershield …)   │
                 │        │ reads the queue (cybershield group)   ▲ pkexec for actions   │
                 │        ▼                                        │                      │
                 │  detection service (systemd, sandboxed) ── vault (root only) ──► mirror │──► off-host share / SIEM (Wazuh)
                 │        ▲ auth.log · auditd · Suricata · OpenSnitch · FIM · drift        │
                 │  local assistant (llama-server, your user, 127.0.0.1 only)             │
                 └─────────────────────────────────────────────────────────────────────────┘
 GitHub releases ──► signed content packs (rules, lessons, references, citations) · reproducible .run installer
```

Nothing leaves the computer unless you configure it: the mirror and the SIEM are yours, the assistant listens on 127.0.0.1 and is never given a download option, and there is no telemetry.

## 2. Components and data flow

```text
 log files ── rules engine (Sigma-compiled: keywords, fields, correlation, suppression)
                 │            explanations (updates, maintenance, lab) mark expected activity instead of queueing it
                 ▼
 audit vault  (root only)
   ├── cybershield-audit.log        append-only, HMAC-SHA256 chained entries
   ├── cybershield-audit.log.head   entry count + last digest (detects tail removal)
   ├── cybershield-siem.jsonl       the same events as JSON lines for Wazuh / Elastic / Splunk
   ├── cybershield-alerts.jsonl     triage queue (alerts at or above the profile's minimum score)
   └── off-host mirror (optional)
                 ▼
 triage (analyst, unprivileged) ── verdicts and notes (vault) ── cases, metrics, playbooks, reports with chain of custody
                 ▼
 risk register (5 x 5, ISO/IEC 27005) ◄── controls (checked or declared) · alerts not closed as benign raise likelihood
                 ├── euros per year (FAIR Monte Carlo) · BIA · insurance readiness · third parties
                 └── citation cards: provision · what it means for you (framing) · why · how
                 ▼
 host analysis (quick): pending security updates, exposed services, SSH, Secure Boot, firmware, software outside APT
                 └── each finding: evidence · fix step by step · check · undo · citations · euros (rules/learn/host.json)
 review of scripts and configuration files: fixed patterns + the model's proposals that quote a real line → AI leads
                 ▼
 findings (schema cybershield.finding/1): one shape for alerts, controls and host findings (anomalies from v5.6.1)
                 ▼
 local assistant: answers only from numbered sources built from the above; drafts, never verdicts or actions
```

The detection service never opens windows: it runs as a sandboxed systemd service (`ProtectSystem=strict`, `ProtectHome=yes`, `NoNewPrivileges`, no network address families, only `CAP_DAC_READ_SEARCH`). The console refuses to run as root and reads only the alert queue; containment and other privileged actions go through `pkexec`. On Windows (preview) the monitor is a SYSTEM scheduled task in session 0.

## 3. Threat model of CyberShield itself (STRIDE)

| Component | Threat | Control | Residual risk |
| :--- | :--- | :--- | :--- |
| Log input (all parsers) | **T**ampering / injection: an attacker writes text that becomes a log line | Lines reduced to one line without `|` or control characters before the vault; rules match fields, not free text; the assistant receives log text only inside `<<DATA … DATA>>` with the markers defused | A crafted line can still produce a false alert (noise) |
| Detection service | **D**enial of service: stopped or starved before an attack | Self-check, heartbeat, `--doctor`, systemd restart; SIEM sees the heartbeat stop | Root can stop it; only an outside monitor notices |
| Vault | **T**ampering, **R**epudiation | HMAC chain, head file, `chattr +a`, mirror and SIEM copy cross-checked by `--verify` (table below) | Root with the key can rewrite local copies |
| Triage console | **E**levation of privilege | Refuses root; actions through `pkexec` with confirmation; commands as argument lists, never a shell | A compromised analyst account can close alerts (each closure is in the vault) |
| Content updates | **S**poofing, **T**ampering | Ed25519-signed packs, key pinned at install, `engine_min`, validation before install, backup and `--rollback-content` | A stolen signing key; mitigated by keeping it offline |
| Installer and releases | **T**ampering (supply chain) | Reproducible `.run` (same commit → same bytes), SHA-256 checked before running, GitHub build attestations, SBOM | Trust in GitHub and the build runner |
| Local assistant | **I**nformation disclosure, **E**levation (prompt injection, excessive agency) | 127.0.0.1 only, no proxy, no tools, no actions; vetted commands only (others removed); references only from the verified table (others removed); answers labelled AI DRAFT and logged apart from evidence | A wrong explanation; measured with `--assistant-eval` |
| Host analysis and review | **T**ampering / injection: a reviewed script or configuration file contains text that tries to steer the model | The file goes to the model only inside `<<DATA … DATA>>`; the model's answer is JSON only and every proposal must quote a line that the tool finds on the cited line (quote or drop); identifiers (CVE, USN) not on the computer are removed; nothing is ever changed by the analysis | A wrong but quoted proposal; you confirm or reject each lead and the precision per category is shown |
| Reports | **T**ampering, **R**epudiation | SHA-256 sealed in the vault, optional signature and RFC 3161 timestamp, `--verify-report` | A report is a documented process, not certified evidence |
| Citations | Misleading legal statements | Verified reference table, applicability per framing, controlled wording enforced by tests ("not a statement of compliance") | Law changes; the table carries its verification date and is reviewed yearly |

### What the vault protects against — and what it does not

| Scenario | Detected? |
| :--- | :--- |
| Editing, inserting or reordering entries without the key | Yes — chain breaks |
| Rewriting the whole log with recomputed plain SHA-256 links | Yes — links are HMACs |
| Deleting the newest entries | Yes — head count/digest mismatch |
| Root on the host deleting entries **and** rewriting the head with the key | Only with the off-host mirror (entries in the mirror missing locally) or the SIEM copy |
| Root stopping the daemon before an attack | No — monitor the service from outside (SIEM heartbeat) |
| Editing an exported report and rewriting its `.sha256` sidecar | Yes, once the report is sealed — `--verify-report` compares it with the digest in the HMAC chain (and in the SIEM copy) |

Root (or SYSTEM/Administrators) on the same machine can always read the key. The local vault is *tamper-evident against non-privileged and careless changes*; the off-host mirror or SIEM is the real anchor.

## 4. Safety guardrails

* External commands run as argument lists (`shell=False`), never through a shell.
* Containment only accepts globally routable unicast addresses: loopback, RFC 1918, CGNAT, link-local, documentation, multicast, ULA and IPv4-mapped private addresses are refused; UFW rules are **prepended** so an existing `allow 22` does not take precedence.
* Evidence folders are created with mode `0700`; volatile captures may contain secrets from process command lines.
* Lessons and playbooks never show commands that destroy data or run code fetched from the network (checked when content is validated).
* The assistant never decides: no verdicts, no tools, no commands or references that are not in its sources.

## 5. Standards and licences

Every legal, standard and framework reference comes from one verified table (`rules/references.json`), with the document, edition, article / clause / item and, per framing (home, business, NIS2 entity), whether it is mandatory, conditional, good practice, a method reference or context. `cybershield cite ID` shows the card for any rule, control, scenario, explanation or playbook: provision, what it means for you, why it is cited and how CyberShield applies it.

MITRE ATT&CK® data (v20.1) is used under the ATT&CK Terms of Use with MITRE's copyright designation and licence in every copy (`NOTICE`, `integrations/attack/LICENSE-ATTACK.txt`, the layers and the reports). No MITRE logo is used and the project is not endorsed by MITRE.

## 6. Architecture decisions (ADR)

| # | Decision | Why | Consequence |
| :--- | :--- | :--- | :--- |
| ADR-1 | The engine is one Python file using only the standard library | One file to read, hash, install and audit; no dependency supply chain | Large file; tests and generated docs keep it in check |
| ADR-2 | Detections are Sigma rules compiled for the engine | A standard format others can read, check (`sigma check`) and convert | Some engine features (correlation, explanations) live beside the rules |
| ADR-3 | Evidence lives in an HMAC-chained, append-only vault with an off-host mirror | Tamper evidence without a server | Root on the host remains a limit (section 3) |
| ADR-4 | Content (rules, lessons, references, citations) ships in signed packs, separate from the engine | Rules and texts improve without reinstalling the program | Packs declare the minimum engine they need |
| ADR-5 | Risk in euros with FAIR ranges and Monte Carlo, beside the 5 x 5 scale | Decisions and insurance talk in money; ranges show uncertainty | Estimates are educational, not actuarial |
| ADR-6 | The assistant is a small model on this computer, grounded, with no agency | Privacy, no cost per question, and no autonomous action on a security tool | Slower and less capable than a cloud model; measured against your verdicts |
| ADR-7 | Citations carry applicability per framing and controlled wording | A private person is not bound by NIS2 or by the GDPR's household activities; the program must not imply otherwise | Each new provision needs its applicability before it can be cited |
| ADR-8 | Findings share one schema (`cybershield.finding/1`) | Alerts, controls, anomalies and host findings get the same evidence, citations, ATT&CK and euros | Older views are adapted to it gradually |
| ADR-9 | The AI proposes, a tool confirms | Small models invent; a proposal that cannot be tied to evidence the tool can check is dropped, and only a person confirms | Fewer, trustworthy leads instead of many plausible ones; the model never detects or changes anything on its own |
| ADR-10 | An alert seals its own evidence: the event's raw records travel with it and their SHA-256 sits in the chained vault entry | auditd rotates its logs (about 40 minutes during an upgrade on a real computer), and an alert without its records cannot be explained later (RFC 3227, section 2.1) | The queue grows by up to 16 records per alert |
| ADR-11 | The model is protected by construction, not by asking it: a grammar with no word for a verdict, datamarked data, lines that address an AI withheld, verdict and echo filters, a sandboxed system service with no network and hash-checked files | Prompt injection is the first risk of an LLM application (OWASP LLM01); a model that cannot express "close" or "benign" cannot be talked into them (CaMeL, 2025) | A system service needs root once to set up; the red team measures what a given model still follows |
| ADR-12 | The model sits after the sensors, the rules and the vault, and can only raise attention | If the model stops or is fooled, detection and evidence are unchanged; tested by checking that detection and the vault never call it | The model cannot speed up or suppress anything, by design |
| ADR-13 | The source is kept in parts (linux/src), one per section, and joined byte for byte into the one file that is installed | Reviewing a 17 000-line file is hard; splitting it into importable modules would change what is installed and how it is audited (one file, one SHA-256, one signature) | The parts are fragments, not modules: a name defined in one part is used in others; CI checks the join |
