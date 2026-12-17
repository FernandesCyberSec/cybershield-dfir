# CyberShield DFIR — Roadmap

CyberShield DFIR is a detection, triage and forensics tool for **one computer**, built to **learn DFIR with real
evidence**. Every alert, action and recommendation names the standard, law or framework behind it, why it matters and
how to check it. Releases are few and grouped: a version is published when it carries many changes or one important one.

## Scope

**In scope:** one Linux computer (Windows in preview), its logs and sensors (auditd, journald, Suricata, OpenSnitch,
AppArmor, AIDE, the Wazuh agent), a tamper-evident vault, forensic reports, teaching (Academy, labs, case studies), and a
local small language model (SLM) that explains and proposes. A tool confirms, and a person decides.

**Out of scope, on purpose:**

| Not planned | Why |
| --- | --- |
| A console for many computers, user roles (RBAC), cloud/Microsoft 365, macOS | Wazuh already does this across machines; CyberShield feeds it (rules, SIEM export) |
| Qualified electronic signatures and timestamps (eIDAS) | An MIT-licensed learning project; RFC 3161 timestamps and the HMAC chain already show how custody works |
| Volatility or Plaso built in | Their licences are not MIT; CyberShield exports in formats they read instead |

## Released

- **5.6.x (December 2026):** host analysis, the local SLM with quote-or-drop leads, disk health, ransomware canaries,
  log origin from journald's trusted fields, questions about the alerts, the daily summary.

## 5.7.0 — evidence and defence in the age of AI

- Evidence that outlives the logs: an alert's raw auditd records are sealed by SHA-256 in its vault entry; the self-check
  measures how far back each log really goes (CIS Controls v8 8.10).
- The SLM protected by construction (OWASP Top 10 for LLM Applications 2025): constrained output, spotlighting, lines
  that speak to an AI withheld, verdict and echo filters, a sandboxed and hash-checked service, a red team against the
  real model.
- Detections for AI-era threats (cs-lin-044, ATT&CK T1698) and CyberShield's own YARA rules (MIT).
- The SLM in defence: it only raises attention, never lowers it.
- Interface: side bar, one WCAG 2.2 theme, an `undetermined` verdict.
- Fixes from an external review: exception cache, time-zone-independent tests, pinned llama.cpp.

## 5.8 — from one computer's monitor to a case

- **Source in modules, delivered as one file:** the engine is split into modules for maintenance, and the build joins
  them into the single file that is installed and audited, as today.
- **Unified timeline** of alerts, sealed evidence, auditd, journald, Suricata and file integrity, with export.
- **Offline import** of logs and artefacts from another computer or a public DFIR exercise, analysed without installing
  anything there.
- **Memory acquisition** with AVML (Microsoft, MIT licence), hashed and recorded in the vault.
- **Deep host analysis** from the nightly Lynis report, and maintenance windows shown as context on alerts.
- **Hardening of the parsers:** fuzzing of the log readers (an attacker writes what they read) and OpenSSF Scorecard.

## 5.9 — intelligence and cases

- **Indicators:** local feeds only, switchable off, and STIX 2.1 export. Online services (VirusTotal and similar) only
  when the person asks, because they send data out.
- **Cases:** analyst, notes, links between alerts, and export to TheHive.
- **Windows, minimal parity:** PowerShell script block logging (4104), Sysmon, the System log and file integrity.

## Later

- Logs sent to the NAS (QNAP TS-253 Pro), once an operating system with security updates is confirmed for it.
