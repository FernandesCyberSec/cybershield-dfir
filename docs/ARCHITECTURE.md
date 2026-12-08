# CyberShield DFIR v4.14 — Architecture & Threat Model

> 🤖 Written with AI assistance (Claude, by Anthropic) under the author's direction; see the [Transparency Note](../README.md#-transparency-note).

## 1. Components and data flow

```text
 log files / Security event log
          │  (tail with rotation handling | EventRecordID bookmark)
          ▼
 rules engine ── logsource / event_id scoping, keywords_all/any/none
          │
          ▼
 correlator ── threshold {count, window_sec, group_by} and suppress_sec
          │
          ▼
 audit vault  (root / SYSTEM only)
   ├── cybershield-audit.log        append-only, HMAC-SHA256 chained entries
   ├── cybershield-audit.log.head   entry count + last digest (detects tail removal)
   ├── cybershield-siem.jsonl       same events as JSON lines for Wazuh / Elastic / Splunk
   ├── cybershield-alerts.jsonl     triage queue (alerts at or above the profile's min score)
   └── off-host mirror (optional)   copy of every entry on a network share
          │
          ▼
 triage console (analyst, unprivileged on Linux) ── reports & evidence in the analyst's home
          │
          └── containment: pkexec/elevation → --block → firewall + vault entry
 desktop notifier (analyst session, autostart) ── notify-send → "Open triage" → console
```

The detection process never opens windows: on Linux it runs as a sandboxed systemd service (`ProtectSystem=strict`, `ProtectHome=yes`, `NoNewPrivileges`, no network address families, only `CAP_DAC_READ_SEARCH`), on Windows as a SYSTEM scheduled task in session 0. The console runs as the analyst and reads only the alert queue (Linux: through the `cybershield` group).

## 2. What the vault protects against — and what it does not

| Scenario | Detected? |
| :--- | :--- |
| Editing, inserting or reordering entries without the key | Yes — chain breaks |
| Rewriting the whole log with recomputed plain SHA-256 links | Yes — links are HMACs |
| Deleting the newest entries | Yes — head count/digest mismatch |
| Root on the host deleting entries **and** rewriting the head with the key | Only with the off-host mirror (entries in the mirror missing locally) or the SIEM copy |
| Root stopping the daemon before an attack | No — monitor the service from outside (SIEM heartbeat) |
| Editing an exported report and rewriting its `.sha256` sidecar | Yes, once the report is sealed — `--verify-report` compares it with the digest in the HMAC chain (and in the SIEM copy) |

Root (or SYSTEM/Administrators) on the same machine can always read the key. The local vault is *tamper-evident against non-privileged and careless changes*; the off-host mirror or SIEM is the real anchor.

## 3. Safety guardrails

* External commands run as argument lists (`shell=False`), never through a shell.
* Log text is reduced to one line without `|` or control characters before it reaches the vault (no log forging).
* Containment only accepts globally routable unicast addresses: loopback, RFC 1918, CGNAT, link-local, documentation, multicast, ULA and IPv4-mapped private addresses are refused.
* UFW rules are **prepended** so an existing `allow 22` does not take precedence.
* Evidence folders are created with mode `0700`; volatile captures may contain secrets from process command lines.

## 4. Standards mapping (educational)

| Reference | How it is used |
| :--- | :--- |
| MITRE ATT&CK | Technique per rule, ATT&CK v20 (IDs unchanged from v19; T1110.001, T1548.003, T1078.003, T1190, T1078, T1136.001, T1685.005, T1098.007, T1595); coverage layer for the ATT&CK Navigator; containment logged as mitigation M1037 |
| NIST SP 800-61 | Incident report structure: detection, analysis, containment |
| RFC 3227 | Collection order: network sockets → processes → sessions |
| ISO/IEC 27037 | Master/working-copy split, SHA-256 manifest, read-only master, custody record with UTC time; each report's SHA-256 sealed in the vault |
| CVSS v3.1 scale | Rule-level severity score only; not a vulnerability assessment |
