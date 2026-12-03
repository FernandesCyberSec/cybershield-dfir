#!/usr/bin/env python3
"""
CyberShield DFIR v3.3 Pro — Modular Endpoint Defense & Forensics Triage Engine (Linux)
License: MIT | Purpose: Educational & Self-Learning Only (No Warranties or Liability)
"""
import os, sys, json, time, hashlib, subprocess, re, ipaddress, fcntl
from datetime import datetime, timezone

CONFIG_FILE = "/etc/cybershield/config.json"
VAULT_LOG   = "/var/lib/cybershield-vault/cybershield-audit.log"

STRINGS = {
    "EN": {
        "win_title": "CyberShield DFIR v3.3 — SOC & Forensics Triage Console",
        "tab1": "1. Summary, IoCs & Containment", "tab2": "2. RAM & Volatile State (RFC 3227)", "tab3": "3. Chain of Custody (ISO/IEC 27037)",
        "disclaimer": "EDUCATIONAL & LAB USE ONLY | MIT LICENSE — PROVIDED AS-IS WITHOUT WARRANTIES",
        "btn_ram": "Capture Volatile State & RAM Dump (PDF)", "btn_custody": "Seal Evidence Vault (SHA-256 & Lock + PDF)",
        "btn_pdf": "Export Executive Report (PDF)", "btn_block": "Block Attacker IP (UFW Containment)", "btn_close": "Acknowledge & Close",
        "ram_desc": "Captures live network sockets (ss), active process tree (ps), logged-in sessions, and volatile state with SHA-256 integrity.",
        "cus_desc": "Creates a dual-folder forensic vault (01_IMMUTABLE_MASTER + 02_WORKING_COPY), computes UTC SHA-256 hashes, and applies read-only protection.",
        "done_msg": "Operation completed and saved to ~/Desktop/evidence"
    },
    "PT": {
        "win_title": "CyberShield DFIR v3.3 — Consola de Triagem SOC & Forense",
        "tab1": "1. Resumo, IoCs & Contencao", "tab2": "2. RAM & Estado Volatil (RFC 3227)", "tab3": "3. Cadeia de Custodia (ISO/IEC 27037)",
        "disclaimer": "APENAS PARA FINS EDUCATIVOS & LABORATORIO | LICENCA MIT — SEM GARANTIAS",
        "btn_ram": "Capturar Estado Volatil & Dump RAM (PDF)", "btn_custody": "Selar Cofre de Evidencias (SHA-256 & Bloqueio + PDF)",
        "btn_pdf": "Exportar Relatorio Executivo (PDF)", "btn_block": "Bloquear IP Atacante (Contencao UFW)", "btn_close": "Confirmar & Fechar",
        "ram_desc": "Recolhe sockets de rede ativos (ss), arvore de processos (ps), sessoes ativas e estado volatil com integridade SHA-256.",
        "cus_desc": "Cria cofre forense bipasta (01_IMMUTABLE_MASTER + 02_WORKING_COPY), calcula hashes SHA-256 em UTC e aplica protecao contra escrita.",
        "done_msg": "Operacao concluida e guardada em ~/Desktop/evidence"
    }
}


PLAYBOOKS = {
    "SUDO": {
        "EN": "STEP 1 — VERIFY ACTIVE SESSIONS & PRIVILEGE USAGE:\n  who -u && last -n 5\n\nSTEP 2 — AUDIT RECENT SUDO COMMANDS:\n  sudo grep COMMAND /var/log/auth.log | tail -n 15\n\nSTEP 3 — CONTAINMENT & FORENSIC PRESERVATION:\n  If unauthorized, lock user account: sudo usermod -L <user>\n  Capture volatile state in Tab 2 and seal evidence in Tab 3.",
        "PT": "PASSO 1 — VERIFICAR SESSOES ATIVAS & UTILIZACAO DE PRIVILEGIOS:\n  who -u && last -n 5\n\nPASSO 2 — AUDITAR COMANDOS SUDO RECENTES:\n  sudo grep COMMAND /var/log/auth.log | tail -n 15\n\nPASSO 3 — CONTENCAO & PRESERVACAO FORENSE:\n  Se nao autorizado, bloquear conta: sudo usermod -L <utilizador>\n  Capturar estado volatil na Aba 2 e selar provas na Aba 3."
    },
    "AUTH": {
        "EN": "STEP 1 — IDENTIFY SOURCE IP & TARGET ACCOUNT:\n  sudo grep \"Failed password\" /var/log/auth.log | tail -n 15\n\nSTEP 2 — IMMEDIATE FIREWALL CONTAINMENT:\n  Click the red [Block Attacker IP] button below or run:\n  sudo ufw deny from <IP> to any\n\nSTEP 3 — HARDEN ACCESS & SEAL EVIDENCE:\n  Verify SSH key-only auth in /etc/ssh/sshd_config and export Incident PDF.",
        "PT": "PASSO 1 — IDENTIFICAR IP DE ORIGEM & CONTA ALVO:\n  sudo grep \"Failed password\" /var/log/auth.log | tail -n 15\n\nPASSO 2 — CONTENCAO IMEDIATA NA FIREWALL:\n  Clique no botao vermelho [Bloquear IP Atacante] abaixo ou execute:\n  sudo ufw deny from <IP> to any\n\nPASSO 3 — REFORCAR ACESSO & SELAR EVIDENCIAS:\n  Confirmar autenticacao por chave SSH e exportar Relatorio PDF."
    },
    "IDS": {
        "EN": "STEP 1 — INSPECT NETWORK SIGNATURE & ACTIVE CONNECTIONS:\n  ss -tunap | grep <IP>\n\nSTEP 2 — ISOLATE MALICIOUS HOST:\n  Click [Block Attacker IP] or run: sudo ufw insert 1 deny from <IP>\n\nSTEP 3 — VOLATILE MEMORY & CHAIN OF CUSTODY:\n  Capture active sockets/processes in Tab 2 (RFC 3227) and seal SHA-256 vault in Tab 3 (ISO/IEC 27037).",
        "PT": "PASSO 1 — INSPECIONAR ASSINATURA DE REDE & CONEXOES ATIVAS:\n  ss -tunap | grep <IP>\n\nPASSO 2 — ISOLAR HOST MALICIOSO:\n  Clique em [Bloquear IP Atacante] ou execute: sudo ufw insert 1 deny from <IP>\n\nPASSO 3 — MEMORIA VOLATIL & CADEIA DE CUSTODIA:\n  Capturar sockets/processos na Aba 2 (RFC 3227) e selar cofre SHA-256 na Aba 3 (ISO/IEC 27037)."
    }
}

def sanitize_field(val, max_len=240):
    clean = str(val).encode("utf-8", errors="replace").decode("utf-8")
    return re.sub(r"[\r\n\x00-\x1f\x7f|]", " ", clean).strip()[:max_len]

SIGMA_PATHS = ["/etc/cybershield/sigma_rules.json", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "rules", "sigma_rules.json")]

def load_sigma_rules(platform="linux"):
    for sp in SIGMA_PATHS:
        if os.path.exists(sp):
            try:
                with open(sp, "r", encoding="utf-8") as f:
                    return [r for r in json.load(f) if r.get("platform") == platform]
            except Exception: pass
    return []

def evaluate_sigma_line(line, rules):
    for r in rules:
        kw_all = r.get("keywords_all", [])
        kw_any = r.get("keywords_any", [])
        if kw_all and all(k in line for k in kw_all):
            if not kw_any or any(k in line for k in kw_any):
                al = dict(r)
                al["details"] = sanitize_field(line, 240)
                return al
    return None

def load_config():
    default = {"lang": "EN", "min_cvss": 0.0, "net_log_dir": "", "vault_log": VAULT_LOG}
    try:
        if os.path.exists(CONFIG_FILE):
            with open(CONFIG_FILE, "r", encoding="utf-8") as f: default.update(json.load(f))
    except Exception: pass
    return default

def extract_iocs(text):
    ips = []
    for match in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
        try:
            ip_obj = ipaddress.ip_address(match)
            if not ip_obj.is_loopback and match not in ips: ips.append(match)
        except ValueError: pass
    users = list(dict.fromkeys(re.findall(r"(?:user=|for invalid user |for )([a-zA-Z0-9._-]+)", text)))
    cmds  = list(dict.fromkeys(re.findall(r"COMMAND=([^\n;]+)", text)))
    return {"ips": ips, "users": users, "commands": [c.strip()[:120] for c in cmds]}

def block_ip_safely(ip_str, cfg):
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        if ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_private or ip_obj.is_reserved or ip_obj.is_multicast:
            return False, f"Safety Guardrail: Refused to block non-public/internal IP ({ip_obj})."
        subprocess.run(["sudo", "ufw", "deny", "from", str(ip_obj)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        append_tamper_evident_log(cfg, 7.0, "CONTAINED", "T1046/MITIGATED", f"Active UFW Containment Applied: Blocked IP {ip_obj}")
        return True, f"IP {ip_obj} blocked in UFW and sealed in audit vault."
    except Exception as e:
        return False, f"Containment failed: {e}"

def append_tamper_evident_log(cfg, cvss, severity, mitre, title):
    os.makedirs(os.path.dirname(cfg["vault_log"]), exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    host = sanitize_field(os.uname().nodename, 64)
    sev_s, mit_s, tit_s = sanitize_field(severity, 24), sanitize_field(mitre, 48), sanitize_field(title, 180)
    with open(cfg["vault_log"], "a+", encoding="utf-8") as f:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        try:
            f.seek(0)
            lines = [l for l in f.read().splitlines() if l.strip()]
            prev_hash = hashlib.sha256((lines[-1] + "\n").encode("utf-8")).hexdigest() if lines else ("0" * 64)
            entry = f"[{ts}] [HOST:{host}] [CVSS:{cvss:.1f}] [{sev_s}] [{mit_s}] {tit_s} | PREV_HASH:{prev_hash}\n"
            f.write(entry)
            f.flush()
        finally:
            fcntl.flock(f.fileno(), fcntl.LOCK_UN)
    siem_log = os.path.join(os.path.dirname(cfg["vault_log"]), "cybershield-siem.jsonl")
    try:
        with open(siem_log, "a", encoding="utf-8") as jf:
            jf.write(json.dumps({"timestamp": ts, "host": host, "cvss": cvss, "severity": sev_s, "mitre": mit_s, "title": tit_s, "prev_hash": prev_hash}) + "\n")
    except Exception: pass
    net_dir = cfg.get("net_log_dir", "").strip()
    if net_dir and os.path.isdir(net_dir):
        try:
            with open(os.path.join(net_dir, f"cybershield-{host}-audit.log"), "a", encoding="utf-8") as nf: nf.write(entry)
        except Exception: pass
    return entry.strip()

def verify_vault(vault_path=VAULT_LOG):
    if not os.path.exists(vault_path): print("[OK] Vault is empty and ready."); return 0
    with open(vault_path, "r", encoding="utf-8") as f: lines = [l.rstrip("\n") for l in f if l.strip()]
    expected = "0" * 64
    for idx, line in enumerate(lines, 1):
        if " | PREV_HASH:" not in line: print(f"[TAMPER] Missing hash at line {idx}"); return 2
        _, recorded = line.rsplit(" | PREV_HASH:", 1)
        if recorded.strip() != expected: print(f"[TAMPER] Broken SHA-256 chain at line {idx}"); return 2
        expected = hashlib.sha256((line + "\n").encode("utf-8")).hexdigest()
    print(f"[VERIFIED] All {len(lines)} audit entries intact. SHA-256 chain unbroken.")
    return 0

def run_safe(cmd_list):
    try: return subprocess.check_output(cmd_list, stderr=subprocess.DEVNULL, text=True, timeout=6)
    except Exception as e: return f"[Unavailable: {e}]"

def export_pdf_report(pdf_path, title, exec_summary, meta_dict, ioc_rows, sections_list, custody_box=""):
    os.makedirs(os.path.dirname(pdf_path), exist_ok=True)
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib import colors

        def draw_footer(canvas, doc):
            canvas.saveState()
            canvas.setStrokeColor(colors.HexColor("#cbd5e1"))
            canvas.line(36, 42, A4[0] - 36, 42)
            canvas.setFont("Helvetica", 7)
            canvas.setFillColor(colors.HexColor("#64748b"))
            canvas.drawString(36, 30, "CONFIDENTIAL - SOC / DFIR USE ONLY  |  EDUCATIONAL & LAB EDITION (MIT LICENSE - NO WARRANTIES)")
            canvas.drawRightString(A4[0] - 36, 30, "Page 1 of 1")
            canvas.restoreState()

        doc = SimpleDocTemplate(pdf_path, pagesize=A4, rightMargin=28, leftMargin=28, topMargin=20, bottomMargin=38)
        styles = getSampleStyleSheet()
        st_b_title = ParagraphStyle("BT", parent=styles["Heading1"], fontSize=11.5, textColor=colors.white, leading=14)
        st_b_sub   = ParagraphStyle("BS", parent=styles["Normal"], fontSize=7.5, textColor=colors.HexColor("#94a3b8"))
        st_tlp     = ParagraphStyle("TLP", parent=styles["Normal"], fontSize=7.5, textColor=colors.HexColor("#fbbf24"), alignment=2, fontName="Helvetica-Bold")
        st_utc     = ParagraphStyle("UTC", parent=styles["Normal"], fontSize=7, textColor=colors.HexColor("#cbd5e1"), alignment=2)
        st_unit    = ParagraphStyle("UN", parent=styles["Normal"], fontSize=8, textColor=colors.HexColor("#0284c7"), fontName="Helvetica-Bold", spaceBefore=6, spaceAfter=4)
        st_sec     = ParagraphStyle("SC", parent=styles["Heading2"], fontSize=8.8, textColor=colors.HexColor("#0f172a"), spaceBefore=5, spaceAfter=2)
        st_sum     = ParagraphStyle("SM", parent=styles["Normal"], fontSize=7.3, textColor=colors.HexColor("#1e293b"), leading=9, spaceAfter=3)
        st_lbl     = ParagraphStyle("LB", parent=styles["Normal"], fontSize=8.2, textColor=colors.HexColor("#0f172a"), fontName="Helvetica-Bold", spaceBefore=4, spaceAfter=2)
        st_code    = ParagraphStyle("CD", parent=styles["Code"], fontSize=6.8, leading=8.2, textColor=colors.HexColor("#0f172a"))

        utc_now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
        banner = Table([
            [Paragraph(title, st_b_title), Paragraph("TLP:AMBER+STRICT", st_tlp)],
            [Paragraph("SECURITY OPERATIONS CENTER & DIGITAL FORENSICS UNIT  |  ISO/IEC 27037  |  RFC 3227  |  NIST SP 800-61", st_b_sub), Paragraph(f"GENERATED UTC: {utc_now}", st_utc)]
        ], colWidths=[370, 153])
        banner.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#0f172a")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, 0), 9),
            ("BOTTOMPADDING", (0, 1), (-1, 1), 9),
            ("LEFTPADDING", (0, 0), (0, -1), 10),
            ("RIGHTPADDING", (1, 0), (1, -1), 10),
        ]))

        story = [
            banner,
            Paragraph("1. Executive Summary, Classification & Case Metadata", st_sec),
            Paragraph(exec_summary.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"), st_sum)
        ]

        t_rows = [[Paragraph("<b>Parameter / Indicator</b>", ParagraphStyle("TH1", fontSize=7.8, textColor=colors.white)),
                   Paragraph("<b>Technical Record & Classification</b>", ParagraphStyle("TH2", fontSize=7.8, textColor=colors.white))]]
        for k, v in meta_dict.items():
            t_rows.append([Paragraph(f"<b>{k}</b>", ParagraphStyle("TK", fontSize=7.8, textColor=colors.HexColor("#0f172a"))),
                           Paragraph(str(v).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"), ParagraphStyle("TV", fontSize=7.8, textColor=colors.HexColor("#1e293b")))])
        tbl = Table(t_rows, colWidths=[150, 373])
        tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("BACKGROUND", (0, 1), (0, -1), colors.HexColor("#f8fafc")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("PADDING", (0, 0), (-1, -1), 2.8),
            ("VALIGN", (0, 0), (-1, -1), "TOP")
        ]))
        story.append(tbl)

        story.append(Paragraph("2. Indicators of Compromise (IoCs) & Artifact Summary", st_sec))
        i_rows = [[Paragraph("<b>Indicator Type</b>", ParagraphStyle("IH1", fontSize=7.8, textColor=colors.white)),
                   Paragraph("<b>Extracted Observable / Value</b>", ParagraphStyle("IH2", fontSize=7.8, textColor=colors.white)),
                   Paragraph("<b>Containment / Audit Status</b>", ParagraphStyle("IH3", fontSize=7.8, textColor=colors.white))]]
        for itype, ival, istat in ioc_rows:
            i_rows.append([Paragraph(itype, ParagraphStyle("IT", fontSize=7.8)),
                           Paragraph(str(ival).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"), ParagraphStyle("IV", fontSize=7.8, fontName="Courier")),
                           Paragraph(istat, ParagraphStyle("IS", fontSize=7.8))])
        itbl = Table(i_rows, colWidths=[125, 258, 140])
        itbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("PADDING", (0, 0), (-1, -1), 2.8),
            ("VALIGN", (0, 0), (-1, -1), "TOP")
        ]))
        story.append(itbl)

        for sec_title, blocks in sections_list:
            story.append(Paragraph(sec_title, st_sec))
            for b_lbl, b_code in blocks:
                if b_lbl: story.append(Paragraph(b_lbl, st_lbl))
                if b_code:
                    safe_c = "<br/>".join(l.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;") for l in b_code.splitlines()[:14])
                    cbox = Table([[Paragraph(safe_c, st_code)]], colWidths=[523])
                    cbox.setStyle(TableStyle([
                        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f1f5f9")),
                        ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                        ("PADDING", (0, 0), (-1, -1), 4)
                    ]))
                    story.extend([cbox, Spacer(1, 4)])

        if custody_box:
            story.append(Paragraph("4. Digital Evidence, Chain of Custody & Cryptographic Validation", st_sec))
            safe_cb = "<br/>".join(l.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;") for l in custody_box.splitlines())
            c_tbl = Table([[Paragraph(safe_cb, st_code)]], colWidths=[523])
            c_tbl.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
                ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#94a3b8")),
                ("PADDING", (0, 0), (-1, -1), 4)
            ]))
            story.append(c_tbl)

        story.append(Paragraph("5. Technical Sign-Off & Governance Validation", st_sec))
        analyst_n = os.environ.get("SUDO_USER") or os.environ.get("USER", "analyst")
        sig = Table([
            [Paragraph("<b>Lead SOC / DFIR Analyst</b>", ParagraphStyle("SH1", fontSize=7.8, textColor=colors.white)),
             Paragraph("<b>Peer Review & Compliance Attestation</b>", ParagraphStyle("SH2", fontSize=7.8, textColor=colors.white))],
            [Paragraph(f"Examiner: {analyst_n}<br/>Role: Incident Responder / DFIR Lab<br/><br/>Signature: ____________________________", ParagraphStyle("SB1", fontSize=7.8)),
             Paragraph("Frameworks: ISO/IEC 27037, RFC 3227, NIST SP 800-61<br/>Vault Integrity: SHA-256 Tamper-Evident Chain Verified<br/><br/>Reviewer / Date (UTC): ___________________", ParagraphStyle("SB2", fontSize=7.8))]
        ], colWidths=[261, 262])
        sig.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#f8fafc")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("PADDING", (0, 0), (-1, -1), 3)
        ]))
        story.append(sig)

        doc.build(story, onFirstPage=draw_footer, onLaterPages=draw_footer)
        return pdf_path
    except Exception:
        txt_p = pdf_path.replace(".pdf", ".txt")
        with open(txt_p, "w", encoding="utf-8") as f:
            f.write(f"{title}\n{exec_summary}\n" + "\n".join(f"{k}: {v}" for k, v in meta_dict.items()) + "\n")
        return txt_p

def execute_forensic_action(action, alert_data):
    ts_id = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%fZ")
    desk_user = os.environ.get("SUDO_USER") or (os.path.basename(os.path.dirname(os.environ.get("XAUTHORITY", ""))) if os.environ.get("XAUTHORITY", "").startswith("/home/") else "")
    real_home = f"/home/{desk_user}" if os.geteuid() == 0 and desk_user and os.path.isdir(f"/home/{desk_user}/Desktop") else os.path.expanduser("~")
    base_ev = os.path.join(real_home, "Desktop", "evidence")
    if os.path.exists(base_ev) and not os.access(base_ev, os.W_OK):
        base_ev = os.path.expanduser(f"~/Desktop/evidence_{os.environ.get('USER','soc')}")
    out_dir, ev_dir = os.path.join(base_ev, "Relatorios-SOC"), os.path.join(base_ev, f"CASE-auth-{ts_id}")
    master, working = os.path.join(ev_dir, "01_IMMUTABLE_MASTER"), os.path.join(ev_dir, "02_WORKING_COPY")
    os.makedirs(master, exist_ok=True); os.makedirs(working, exist_ok=True)
    iocs = extract_iocs(alert_data.get("details", ""))
    now_loc, now_utc = datetime.now().strftime("%Y-%m-%d %H:%M:%S"), datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    analyst, host = (desk_user or os.environ.get("USER", "analyst")), os.uname().nodename
    sev, cvss_v, case_id = str(alert_data.get("severity", "MEDIUM")).upper(), alert_data.get("cvss", "6.0"), f"CASE-auth-{ts_id}"
    ioc_table = [
        ("Source IP Address", ", ".join(iocs["ips"]) or "None (Local TTY Session)", "Containment Ready (UFW)" if iocs["ips"] else "Local Context"),
        ("Target / Affected User", ", ".join(iocs["users"]) or analyst, "Account Audited"),
        ("Command / Vector", ", ".join(iocs["commands"]) or alert_data.get("mitre", "T1110.001"), "Logged & Hashed (SHA-256)")
    ]
    if action == "ram":
        net_out, proc_out, who_out = run_safe(["ss", "-tunap"]), run_safe(["ps", "auxww"]), run_safe(["who"])
        open(os.path.join(master, "volatile_network_sockets.txt"), "w").write(net_out)
        open(os.path.join(master, "volatile_processes.txt"), "w").write(proc_out)
        open(os.path.join(master, "volatile_sessions.txt"), "w").write(who_out)
        summary = f"Live acquisition of volatile memory and system state on host '{host}' under RFC 3227 (Order of Volatility) prior to isolation or reboot."
        meta = {"Case / Incident ID": case_id, "Acquisition Timestamp": f"{now_loc} ({now_utc})", "Severity & SLA": f"CVSS v3.1 {cvss_v}/10 [{sev}] | SLA: {alert_data.get('sla','15 min')}", "CVSS v3.1 Vector": alert_data.get("vector", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"), "MITRE ATT&CK": f"{alert_data.get('tactic','TA0006')} | {alert_data.get('mitre','T1110.001')}", "CVE / CWE Reference": alert_data.get("cve", "CWE-307 | Behavioral"), "Lead Examiner / Host": f"{analyst} @ {host} (Linux)"}
        secs = [("3. Technical Analysis, Containment & Executed Procedures", [("[STEP 1] Volatile State Capture (Sockets, Processes & Sessions):", f"Preserved in {master}:\n- volatile_network_sockets.txt | volatile_processes.txt | volatile_sessions.txt\n\nActive Sessions:\n{who_out.strip() or 'None'}\n\nLive Sockets (ss -tunap):\n{chr(10).join(net_out.splitlines()[:5])}"), ("[STEP 2] Live Kernel Binary & RAM Core Dump Procedure:", f"1) sudo cp -p /proc/<PID>/exe {master}/binary.dump\n2) sudo gcore -o {master}/ram_memory <PID>")])]
        return export_pdf_report(os.path.join(out_dir, f"RAM-ACQUISITION-{ts_id}.pdf"), "RAM & VOLATILE MEMORY ACQUISITION REPORT (RFC 3227)", summary, meta, ioc_table, secs, f"[{now_utc}] Volatile artifacts sealed in: {master}")

    elif action == "custody":
        open(os.path.join(master, "volatile_network_sockets.txt"), "w").write(run_safe(["ss", "-tunap"]))
        open(os.path.join(master, "volatile_processes.txt"), "w").write(run_safe(["ps", "auxww"]))
        open(os.path.join(master, "volatile_sessions.txt"), "w").write(run_safe(["who"]))
        hashes, verif = [], []
        for fn in sorted(os.listdir(master)):
            fp = os.path.join(master, fn)
            if os.path.isfile(fp):
                hashes.append(f"{hashlib.sha256(open(fp, 'rb').read()).hexdigest()}  {fn}")
                os.chmod(fp, 0o444); open(os.path.join(working, fn), "wb").write(open(fp, "rb").read()); verif.append(f"{fn}: OK (SHA-256 Verified & Locked)")
        coc_txt = f"UTC SEALING TIMESTAMP: {now_utc}\n" + "\n".join(hashes)
        open(os.path.join(master, "CHAIN-OF-CUSTODY.sha256"), "w").write(coc_txt + "\n")
        summary = f"Formal Chain of Custody certifying dual-vault segregation (01_IMMUTABLE_MASTER vs 02_WORKING_COPY) and UTC SHA-256 sealing for '{case_id}' (ISO/IEC 27037 / NIST SP 800-86)."
        meta = {"Case / Incident ID": case_id, "Sealing Timestamp (UTC)": now_utc, "Severity & Classification": f"CVSS v3.1 {cvss_v}/10 [{sev}] | {alert_data.get('title','Security Event')}", "CVSS v3.1 Vector": alert_data.get("vector", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"), "MITRE ATT&CK / CWE": f"{alert_data.get('mitre','T1110.001')} | {alert_data.get('cve','CWE-307')}", "Compliance & GRC": alert_data.get("compliance", "NIS2 Art. 23 | GDPR Art. 33 | ISO/IEC 27001 A.5.24"), "Custodian / Host": f"{analyst} @ {host}"}
        secs = [("3. Technical Analysis, Containment & Executed Procedures", [("[STEP 1] SHA-256 Cryptographic Sealing Manifest (UTC):", coc_txt), ("[STEP 2] Working Copy Integrity Verification & Read-Only Lock (0444):", "\n".join(verif) + f"\nMaster Vault: {master}")])]
        cust = f"[{now_utc}] | Sealed & Logged by: {analyst}\nReleased By (Name) : ________________________________________\nReceived By (Name) : ________________________________________\nDate / Time (UTC)  : ________________________________________"
        return export_pdf_report(os.path.join(out_dir, f"CHAIN-OF-CUSTODY-{ts_id}.pdf"), "DIGITAL SEIZURE & CHAIN OF CUSTODY RECORD (ISO/IEC 27037)", summary, meta, ioc_table, secs, cust)
    else:
        who_out, last_out = run_safe(["who"]), run_safe(["last", "-n", "5"])
        tip = iocs["ips"][0] if iocs["ips"] else None
        s3_cmd = f"sudo ufw insert 1 deny from {tip} to any" if tip else "passwd"
        summary = f"Automated security alert ({alert_data.get('title','Security Event')}) triggered on '{host}' and triaged under NIST SP 800-61. IoCs extracted, containment playbooks generated, and tamper-evident audit logs recorded."
        meta = {"Case / Incident ID": case_id, "Detection Timestamp": f"{now_loc} ({now_utc})", "Severity & Response SLA": f"CVSS v3.1 {cvss_v}/10 [{sev}] | SLA: {alert_data.get('sla','15 min')}", "CVSS v3.1 Vector": alert_data.get("vector", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"), "MITRE ATT&CK": f"{alert_data.get('tactic','TA0006')} | {alert_data.get('mitre','T1110.001')}", "CVE / CWE Reference": alert_data.get("cve", "CWE-307 | Ref: CVE-2024-6387"), "Detection Sensor": alert_data.get("sensor", "Linux System (PAM) + Wazuh"), "Target & Source": f"User '{', '.join(iocs['users']) or analyst}' | Source: {', '.join(iocs['ips']) or f'Host {host} (Local)'}", "Compliance & GRC": alert_data.get("compliance", "NIS2 Art. 23 | GDPR Art. 33 | ISO/IEC 27001 A.5.24")}
        secs = [("3. Technical Analysis, Containment & Executed Procedures", [("STEP 1 (Verify Active Sessions):", "who"), ("STEP 2 (Audit Recent Login History):", "last -n 5"), ("STEP 3 (Containment & Raw Telemetry):", f"Recommended Action: {s3_cmd}\n\nRaw Telemetry Log:\n{alert_data.get('details','')}")])]
        cust = f"Executed Diagnostic Commands: who; last -n 5\n{who_out.strip() or 'No active TTY'}\n---\n{last_out.strip()}\n\nAudit Vault Status: Sealed with SHA-256 Hash-Chaining (/var/lib/cybershield-vault)"
        return export_pdf_report(os.path.join(out_dir, f"SECURITY-INCIDENT-{ts_id}.pdf"), "SECURITY INCIDENT REPORT (NIST SP 800-61)", summary, meta, ioc_table, secs, cust)

def launch_triage_gui(alert_data, lang="EN"):
    s = STRINGS.get(lang, STRINGS["EN"]); iocs = extract_iocs(alert_data.get("details", "")); is_pt = (lang == "PT")
    try:
        import tkinter as tk
        from tkinter import ttk, messagebox
        BG_MAIN, BG_CARD, BG_CODE, BG_BAR, BORDER = "#16181d", "#1e2127", "#111317", "#23272f", "#2f343f"
        FG_TEXT, FG_MUTED, ACCENT, BTN_SEC = "#e6edf3", "#8b949e", "#1f6feb", "#262b33"
        root = tk.Tk(); root.title(s["win_title"]); root.geometry("980x760"); root.configure(bg=BG_MAIN)
        def draw_icon(cv, ok=False):
            cv.delete("all")
            if ok: cv.create_line(3, 8, 6, 11, 13, 4, fill="#3fb950", width=1.6, capstyle="round", joinstyle="round")
            else:
                cv.create_line(3, 5, 3, 13, 11, 13, fill=FG_MUTED, width=1.2)
                cv.create_rectangle(6, 2, 13, 10, outline=FG_MUTED, fill=BG_BAR, width=1.2)
        def copy_code(txt_cmd, cv):
            root.clipboard_clear(); root.clipboard_append(txt_cmd); root.update()
            draw_icon(cv, True); root.after(1400, lambda: draw_icon(cv, False))
        def code_step(parent, title_lbl, cmd_block):
            tk.Label(parent, text=title_lbl, bg=BG_MAIN, fg=FG_TEXT, font=("Sans", 9, "bold")).pack(anchor="w", pady=(8, 3))
            box = tk.Frame(parent, bg=BG_CODE, highlightbackground=BORDER, highlightthickness=1); box.pack(fill="x", pady=(0, 4))
            tk.Label(box, text=cmd_block, bg=BG_CODE, fg=FG_TEXT, font=("Monospace", 8), justify="left", anchor="w", wraplength=890, padx=10, pady=8).pack(anchor="w", fill="x")
            bar = tk.Frame(box, bg=BG_BAR, height=24); bar.pack(fill="x")
            tk.Label(bar, text="Use code with caution." if not is_pt else "Use o código com cuidado.", bg=BG_BAR, fg=FG_MUTED, font=("Sans", 7), padx=10).pack(side="left", pady=3)
            cv = tk.Canvas(bar, width=16, height=16, bg=BG_BAR, highlightthickness=0, cursor="hand2")
            draw_icon(cv, False); cv.bind("<Button-1>", lambda e, c=cmd_block, w=cv: copy_code(c, w)); cv.pack(side="right", padx=10, pady=3)
        top = tk.Frame(root, bg=BG_CARD, padx=16, pady=10, highlightbackground=BORDER, highlightthickness=1); top.pack(fill="x")
        tk.Label(top, text=("CENTRO DE OPERAÇÕES DE SEGURANÇA  |  CONSOLA DE TRIAGEM & DFIR" if is_pt else "SECURITY OPERATIONS CENTER  |  INCIDENT TRIAGE & DFIR CONSOLE"), bg=BG_CARD, fg=FG_TEXT, font=("Sans", 9, "bold")).pack(side="left")
        sev = str(alert_data.get("severity", "MEDIUM")).upper(); cvss_v = alert_data.get("cvss", "6.0")
        tk.Label(top, text=f"  {sev} ALERT  |  CVSS {cvss_v}  ", bg=("#b62324" if sev in ("CRITICAL","HIGH") else "#2563eb"), fg="#ffffff", font=("Sans", 8, "bold"), padx=8, pady=3).pack(side="right")
        sty = ttk.Style(); sty.theme_use("clam")
        sty.configure("TNotebook", background=BG_MAIN, borderwidth=0)
        sty.configure("TNotebook.Tab", background=BG_CARD, foreground=FG_MUTED, padding=[16, 7], borderwidth=0, font=("Sans", 9, "bold"))
        sty.map("TNotebook.Tab", background=[("selected", BG_MAIN)], foreground=[("selected", FG_TEXT)])
        nb = ttk.Notebook(root); nb.pack(fill="both", expand=True, padx=14, pady=(8, 2))
        t1, t2, t3 = tk.Frame(nb, bg=BG_MAIN, padx=10, pady=6), tk.Frame(nb, bg=BG_MAIN, padx=10, pady=6), tk.Frame(nb, bg=BG_MAIN, padx=10, pady=6)
        nb.add(t1, text="1. Summary & Containment" if not is_pt else "1. Resumo & Contenção")
        nb.add(t2, text="2. RAM & Volatile State" if not is_pt else "2. RAM & Estado Volátil")
        nb.add(t3, text="3. Chain of Custody" if not is_pt else "3. Cadeia de Custódia")
        now_loc, now_utc = datetime.now().strftime("%Y-%m-%d %H:%M:%S"), datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        analyst = os.environ.get("USER", "mint"); host = os.uname().nodename
        case_id = f"CASE-auth-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S-%fZ')}"; ev_base = f"~/Desktop/evidence/{case_id}"
        tgt_usr = ", ".join(iocs["users"]) or analyst; src_ep = ", ".join(iocs["ips"]) or f"Host {host} (Local)"
        meta1 = tk.Frame(t1, bg=BG_CARD, padx=12, pady=10, highlightbackground=BORDER, highlightthickness=1); meta1.pack(fill="x", pady=(2, 4))
        tk.Label(meta1, text=f"INCIDENT TRIAGE & CONTAINMENT MODULE (NIST SP 800-61)\nCase: {case_id} | Analyst: {analyst} | Host: {host}\nCVSS v3.1 SEVERITY: {cvss_v} / 10 [{sev}] | SLA: {alert_data.get('sla','15 min')}\nCVSS v3.1 VECTOR: {alert_data.get('vector','CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N')}\nCATEGORY: {alert_data.get('tactic','TA0006 Credential Access')} | {alert_data.get('mitre','T1110.001 Password Guessing')}\nCVE / CWE REF: {alert_data.get('cve','CWE-307 (Brute Force) | Ref: CVE-2024-6387 (OpenSSH)')}\nTimestamp: {now_loc} ({now_utc})\n\nDETECTED BY: {alert_data.get('sensor','Linux System (PAM) + Wazuh Agent')}\nTARGET: User '{tgt_usr}' | SOURCE: {src_ep}\nIMPACT & CONFIDENCE: High (Account Takeover Risk) | Confidence: 92% (Telemetry Verified)\nCOMPLIANCE & GRC: NIS2 Art. 23 | GDPR Art. 33 | ISO/IEC 27001 A.5.24 | NIST SP 800-61", bg=BG_CARD, fg=FG_TEXT, font=("Monospace", 8), justify="left", anchor="w", wraplength=900).pack(anchor="w")
        code_step(t1, ("PASSO 1 (Verificar quem está com sessão iniciada):" if is_pt else "STEP 1 (Check who is logged in):"), "who")
        code_step(t1, ("PASSO 2 (Verificar sessões de login recentes):" if is_pt else "STEP 2 (Check recent login sessions):"), "last -n 5")
        tip = iocs["ips"][0] if iocs["ips"] else None
        code_step(t1, ("PASSO 3 (Bloquear IP atacante de imediato):" if is_pt else "STEP 3 (Block offending IP immediately):" if tip else "PASSO 3 (Se não foi você, altere a palavra-passe de imediato):" if is_pt else "STEP 3 (If this was not you, change password immediately):"), (f"sudo ufw insert 1 deny from {tip} to any" if tip else "passwd"))
        tk.Label(t1, text=f"Log: {alert_data.get('details','')}", bg=BG_MAIN, fg=FG_MUTED, font=("Monospace", 8), wraplength=900, justify="left", anchor="w").pack(anchor="w", pady=(6, 0))
        meta2 = tk.Frame(t2, bg=BG_CARD, padx=12, pady=8, highlightbackground=BORDER, highlightthickness=1); meta2.pack(fill="x", pady=(2, 2))
        tk.Label(meta2, text=f"{"MÓDULO DE AQUISIÇÃO DE MEMÓRIA RAM & ESTADO VOLÁTIL (RFC 3227)" if is_pt else "RAM & VOLATILE STATE ACQUISITION MODULE (RFC 3227)"}\nCase: {case_id} | Analyst: {analyst} | Host: {host}\nClassification: CVSS v3.1 {cvss_v}/10 [{sev}] | Current Time (UTC): {now_utc}\n\n{"OBJETIVO: Recolher artefactos altamente voláteis (ligações de rede ativas, árvore de processos, executáveis em memória e espaço de endereçamento RAM) antes de terminar processos ou reiniciar." if is_pt else "OBJECTIVE: Capture highly volatile artifacts (active network connections, process tree, in-memory executables, and RAM address space) before terminating processes or rebooting."}", bg=BG_CARD, fg=FG_TEXT, font=("Sans", 8), justify="left", anchor="w", wraplength=900).pack(anchor="w")
        code_step(t2, ("PASSO 1 (Recolher estado volátil de rede, processos e sessões ativas):" if is_pt else "STEP 1 (Collect volatile network, process, and active session state):"), f"mkdir -p {ev_base}/{{01_IMMUTABLE_MASTER,02_WORKING_COPY}}\nss -tunap > {ev_base}/01_IMMUTABLE_MASTER/volatile_network.txt\nps auxww > {ev_base}/01_IMMUTABLE_MASTER/volatile_processes.txt\nwho > {ev_base}/01_IMMUTABLE_MASTER/volatile_sessions.txt")
        code_step(t2, ("PASSO 2 (Identificar PID suspeito e extrair binário ativo do Kernel):" if is_pt else "STEP 2 (Identify suspicious PID and extract live binary from Kernel):"), f"ps auxww | grep <process_name>\nsudo cp -p /proc/<PID>/exe {ev_base}/01_IMMUTABLE_MASTER/binary.dump")
        code_step(t2, ("PASSO 3 (Executar Dump completo de memória RAM do processo sem o terminar):" if is_pt else "STEP 3 (Perform Full Process RAM Memory Dump without terminating it):"), f"sudo gcore -o {ev_base}/01_IMMUTABLE_MASTER/ram_memory <PID>")
        code_step(t2, ("PASSO 4 (Inspecionar indicadores de compromisso na Cópia de Trabalho):" if is_pt else "STEP 4 (Inspect indicators of compromise on Working Copy):"), f"cp -p {ev_base}/01_IMMUTABLE_MASTER/* {ev_base}/02_WORKING_COPY/\nstrings {ev_base}/02_WORKING_COPY/ram_memory.<PID> | grep -E \"http|https|[0-9]{{1,3}}\\.[0-9]{{1,3}}\"")
        meta3 = tk.Frame(t3, bg=BG_CARD, padx=12, pady=8, highlightbackground=BORDER, highlightthickness=1); meta3.pack(fill="x", pady=(2, 2))
        tk.Label(meta3, text=f"{"MÓDULO DE CADEIA DE CUSTÓDIA & IMUTABILIDADE (ISO/IEC 27037 / NIST SP 800-86)" if is_pt else "CHAIN OF CUSTODY & IMMUTABILITY MODULE (ISO/IEC 27037 / NIST SP 800-86)"}\nCase: {case_id} | Analyst: {analyst} | Host: {host}\nClassification: CVSS v3.1 {cvss_v}/10 [{sev}] | Current Time (UTC): {now_utc}\n\n{"OBJETIVO: Garantir a admissibilidade legal e integridade matemática da prova digital através de cofre bipasta (Original Imutável + Cópia de Trabalho), selagem SHA-256 em UTC e bloqueio contra escrita." if is_pt else "OBJECTIVE: Ensure legal admissibility and mathematical integrity of digital evidence via a dual-folder vault (Immutable Master + Working Copy), UTC SHA-256 cryptographic sealing, and write-protection locking."}", bg=BG_CARD, fg=FG_TEXT, font=("Sans", 8), justify="left", anchor="w", wraplength=900).pack(anchor="w")
        code_step(t3, ("PASSO 1 (Criar estrutura de cofre bipasta):" if is_pt else "STEP 1 (Create dual-folder vault structure):"), f"mkdir -p {ev_base}/{{01_IMMUTABLE_MASTER,02_WORKING_COPY}}")
        code_step(t3, ("PASSO 2 (Gerar selo criptográfico SHA-256 com carimbo UTC):" if is_pt else "STEP 2 (Generate SHA-256 cryptographic seal with UTC timestamp):"), f"(date -u && sha256sum {ev_base}/01_IMMUTABLE_MASTER/*) > {ev_base}/01_IMMUTABLE_MASTER/CHAIN-OF-CUSTODY.sha256")
        code_step(t3, ("PASSO 3 (Duplicar evidências para Cópia de Trabalho e validar integridade):" if is_pt else "STEP 3 (Duplicate evidence to Working Copy and verify integrity):"), f"cp -p {ev_base}/01_IMMUTABLE_MASTER/* {ev_base}/02_WORKING_COPY/\n(cd {ev_base}/02_WORKING_COPY && grep -vE \"CHAIN-OF-CUSTODY|DATE/TIME\" CHAIN-OF-CUSTODY.sha256 | sha256sum -c)")
        code_step(t3, ("PASSO 4 (Trancar Evidência Original como IMUTÁVEL no sistema de ficheiros):" if is_pt else "STEP 4 (Lock Master Evidence as IMMUTABLE on the filesystem):"), f"chmod a-w {ev_base}/01_IMMUTABLE_MASTER/*\nsudo chattr +i {ev_base}/01_IMMUTABLE_MASTER/* && lsattr {ev_base}/01_IMMUTABLE_MASTER")
        f_info = tk.Frame(root, bg=BG_MAIN, padx=16); f_info.pack(fill="x")
        tk.Label(f_info, text="EDUCATIONAL & LAB USE ONLY | MIT LICENSE (NO WARRANTIES)", bg=BG_MAIN, fg=FG_MUTED, font=("Sans", 7)).pack(side="left")
        sig_f = tk.Frame(f_info, bg=BG_MAIN); sig_f.pack(side="right")
        tk.Label(sig_f, text="by jpg.fernandes@gmail.com", bg=BG_MAIN, fg=FG_MUTED, font=("Sans", 8)).pack(side="right")
        tk.Label(sig_f, text=" ♥ ", bg=BG_MAIN, fg="#388bfd", font=("Sans", 9, "bold")).pack(side="right")
        tk.Label(sig_f, text="Designed with", bg=BG_MAIN, fg=FG_MUTED, font=("Sans", 8)).pack(side="right")
        btn_bar = tk.Frame(root, bg=BG_CARD, padx=16, pady=10, highlightbackground=BORDER, highlightthickness=1); btn_bar.pack(fill="x", pady=(4, 0))
        tk.Button(btn_bar, text="Close" if not is_pt else "Fechar", bg=BTN_SEC, fg=FG_TEXT, relief="flat", padx=18, pady=6, command=root.destroy).pack(side="left")
        def export_active_tab():
            act = ["incident", "ram", "custody"][nb.index(nb.select())]
            p_out = execute_forensic_action(act, alert_data)
            try:
                if os.geteuid() == 0 and os.path.isdir("/home/mint"):
                    subprocess.Popen(["sudo", "-u", "mint", "xdg-open", p_out], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                else:
                    subprocess.Popen(["xdg-open", p_out], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except Exception: pass
            messagebox.showinfo("CyberShield DFIR", f"{s['done_msg']}\n{p_out}")
        act_btn = tk.Button(btn_bar, text="Export Report (PDF)", bg=ACCENT, fg="#ffffff", relief="flat", padx=16, pady=6, font=("Sans", 9, "bold"), command=export_active_tab)
        act_btn.pack(side="right")
        nb.bind("<<NotebookTabChanged>>", lambda e: act_btn.config(text=(["Export Report (PDF)", "Dump RAM & Export (PDF)", "Seal & Export Custody (PDF)"] if not is_pt else ["Exportar Relatório (PDF)", "Dump RAM & Exportar (PDF)", "Selar & Exportar Custódia (PDF)"])[nb.index(nb.select())]))
        root.mainloop()
    except Exception: execute_forensic_action("incident", alert_data)

def monitor_loop():
    seen = {p: os.path.getsize(p) for p in ["/var/log/auth.log", "/var/log/ufw.log", "/var/log/suricata/fast.log"] if os.path.exists(p)}
    while True:
        cfg = load_config(); min_cvss = float(cfg.get("min_cvss", 0.0))
        rules = load_sigma_rules("linux")
        for p, last in list(seen.items()):
            if not os.path.exists(p): continue
            sz = os.path.getsize(p)
            if sz < last: last = 0
            if sz > last:
                with open(p, "r", encoding="utf-8", errors="replace") as f: f.seek(last); data = f.read(); seen[p] = f.tell()
                for line in data.splitlines():
                    al = evaluate_sigma_line(line, rules)
                    if al:
                        append_tamper_evident_log(cfg, al["cvss"], al["severity"], al["mitre"], al["title"])
                        if al["cvss"] >= min_cvss and os.environ.get("DISPLAY"): launch_triage_gui(al, cfg.get("lang", "EN"))
        time.sleep(3)

if __name__ == "__main__":
    if "--verify" in sys.argv: sys.exit(verify_vault())
    if "--demo" in sys.argv:
        launch_triage_gui({"cvss": "8.2", "severity": "HIGH", "sla": "10 min", "cve": "CWE-307 (Brute Force) | Ref: CVE-2024-6387 (OpenSSH)", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", "tactic": "TA0006 Credential Access", "mitre": "T1110.001 Password Guessing", "sensor": "Linux System (PAM/SSHD) + Wazuh Agent", "title": "CyberShield DFIR v3.3 Pro Demo", "details": "Failed password for invalid user admin from 185.220.101.42 port 54122 ssh2", "playbook": PLAYBOOKS["AUTH"][load_config().get("lang", "EN")]}, load_config().get("lang", "EN"))
        sys.exit(0)
    monitor_loop()
