#!/usr/bin/env python3
import os, sys, tempfile
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from linux import cybershield_linux as cs

tmp = tempfile.mkdtemp(prefix="cs_v3_")
vault, net = os.path.join(tmp, "audit.log"), os.path.join(tmp, "nas")
os.makedirs(net)
cfg = {"lang": "EN", "min_cvss": 0.0, "net_log_dir": net, "vault_log": vault}

marker = os.path.join(tmp, "PWNED")
cs.append_tamper_evident_log(cfg, 8.8, "CRITICAL", "T1190", f"Payload: $(touch {marker}); id")
assert not os.path.exists(marker), "Command injection failed!"

cs.append_tamper_evident_log(cfg, 6.0, "MEDIUM", "T1548", "Second event")
assert cs.verify_vault(vault) == 0 and len(os.listdir(net)) == 1

lines = open(vault, encoding="utf-8").readlines()
lines[0] = lines[0].replace("CRITICAL", "LOW")
open(vault, "w", encoding="utf-8").writelines(lines)
assert cs.verify_vault(vault) == 2

pdf_out = cs.execute_forensic_action("custody", {"title": "Unit Test", "cvss": "7.5", "mitre": "T1059"})
assert os.path.exists(pdf_out)
print("[ALL TESTS PASSED] Command Injection, SHA-256 Chain, Tamper Detection & Forensics Export verified.")

# 5. IoC Extraction & IP validation test
iocs = cs.extract_iocs("Failed password for invalid user root from 203.0.113.55 port 22 ssh2")
assert "203.0.113.55" in iocs["ips"] and "root" in iocs["users"], "IoC extraction failed!"
ok_loop, _ = cs.block_ip_safely("127.0.0.1", cfg)
assert not ok_loop, "Safety check failed: allowed blocking loopback!"
print("[PASS 5] IoC Extraction & Safe IP Containment Guardrails verified.")

# 6. Log Injection (CRLF) & Internal IP Self-DoS Guardrail tests
cfg_clean = dict(cfg, vault_log=os.path.join(tmp, "clean_audit.log"))
cs.append_tamper_evident_log(cfg_clean, 7.5, "HIGH", "T1110", "FakeUser\n[2026-01-01] [CVSS:0.0] ForgedLine | PREV_HASH:0000")
assert cs.verify_vault(cfg_clean["vault_log"]) == 0, "Log Injection broke hash chain!"
ok_priv, _ = cs.block_ip_safely("192.168.1.1", cfg)
assert not ok_priv, "Self-DoS check failed: allowed blocking private RFC1918 IP!"
print("[PASS 6] Anti-Log-Injection (CRLF) & RFC1918 Self-DoS Guardrails verified.")

# 7. External Sigma Rules Engine validation
sigma_rules = cs.load_sigma_rules("linux")
assert len(sigma_rules) >= 4, "Failed to load external Sigma rules!"
matched = cs.evaluate_sigma_line("Dec 3 11:45:00 host sshd[123]: Failed password for root from 185.220.101.42 port 22", sigma_rules)
assert matched and matched["id"] == "cs-lin-003", "Sigma rule evaluation failed!"
print("[PASS 7] External Sigma Detection Rules Engine (rules/sigma_rules.json) verified.")
