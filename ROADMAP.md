# CyberShield DFIR — Roadmap

CyberShield DFIR is a detection, triage and forensics tool for **one computer**, built to **learn DFIR with real
evidence**. Every alert, action and recommendation names the standard, law or framework behind it, why it matters and
how to check it.

**Releases.** GitHub gets a new version only in steps of 0.5 (6.0.0, 6.5.0, 7.0.0, …) or when the author asks for one;
an urgent security fix is the only exception. In between, every change is tested on a local branch (versions such as
5.7.3 that are never published). GitHub keeps two versions, the newest and the one before: the release workflow deletes older ones once a new
version is published.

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

## 6.0.0 — from one computer's monitor to a case (released December 2026)

Tested on a real computer through seven local builds (5.7.1 to 5.7.7):

- **Black box** (until the logs go to the NAS): a copy of every log line the service reads, outside /var/log,
  append-only, with hourly checkpoints in the vault; offline copies to a disk plugged in only for the copy.
- **Each acquisition timestamped (RFC 3161, fallback authority) and sealed** the moment it ends, before any report.
- **Memory acquisition** with AVML (Microsoft, MIT licence), pinned SHA-256, onto another disk, as a sealed case.
- **Unified timeline** of the vault, auditd (process trees), the journal, file integrity, Suricata and the self-check, with
  Timesketch CSV export.
- **Offline import** of logs from another computer or a public DFIR exercise, through the same rules, copies hashed
  before and after.
- **Deep host analysis** from the nightly Lynis report (drift since the previous one), and maintenance windows shown as
  context on alerts.
- **Hardening of the parsers:** seeded mutation fuzzing of every log reader (an attacker writes what they read), more in
  CI; OpenSSF Scorecard, every GitHub Action pinned by commit SHA.
- **Source in parts, delivered as one file:** 51 parts under linux/src, one per section, joined byte for byte into the
  single file that is installed and audited, checked in CI.

## 6.5.0 — intelligence and Windows parity (released December 2026)

- **Indicators:** local feeds only (lists, STIX 2.1), switchable off, retro-hunt over the timeline, STIX 2.1 export with
  sightings; on Linux and Windows. Online services (VirusTotal and similar) only when the person asks, because they send
  data out.
- **Windows, minimal parity (preview, tested in CI):** the Security, System, PowerShell (4104) and Sysmon logs, a file
  integrity check of the Startup folders and scheduled tasks, local indicators, eight new rules.

## 7.0.0 — cases

- **Cases:** analyst, notes, links between alerts, and export to TheHive.

## Later

- Logs sent to the NAS (QNAP TS-253 Pro), once an operating system with security updates is confirmed for it.
