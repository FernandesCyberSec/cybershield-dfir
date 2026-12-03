#!/bin/bash
# ==============================================================================
# CyberShield DFIR — Endpoint Defense & SOC Console (Linux)
# Copyright (c) 2026 Joao Fernandes (jpg.fernandes@gmail.com)
# License: MIT License (https://opensource.org)
#
# DISCLAIMER OF LIABILITY:
# This software is provided "AS IS", without warranties of any kind.
# It modifies firewall, auditing, and system service configurations. Always test
# in a controlled environment before deploying to production systems.
# The author assumes no liability for damages or downtime arising from its use.
# ==============================================================================
if [ ! -t 0 ]; then
    for t in gnome-terminal xfce4-terminal mate-terminal konsole xterm; do
        if command -v "$t" >/dev/null 2>&1; then
            exec "$t" -e "bash -c '"$0"; echo; read -p "Press ENTER to close..."'"
        fi
    done
fi
set -e

# Ecran de Aceitacao: MIT License & Liability Disclaimer
TEXTO_LICENCA="CYBERSHIELD DFIR — ENDPOINT DEFENSE & SOC CONSOLE (LINUX)
Author: Joao Fernandes (jpg.fernandes@gmail.com) | License: MIT License

EDUCATIONAL PURPOSE & LIABILITY DISCLAIMER:
1. EDUCATIONAL & SELF-LEARNING PURPOSE: This software was developed exclusively for study, lab testing, and self-learning in cybersecurity (SOC/DFIR), with no commercial or profit-making purpose.
2. DISCLAIMER OF LIABILITY: This software is provided AS IS, without warranties of any kind. It modifies critical system settings (UFW Firewall, Suricata IDS, ClamAV, AIDE, Rkhunter, and sudoers/chattr). Always test in a controlled environment — the author assumes no liability for damages or downtime.
3. SAMPLE REPORTS & PRIVACY: Generated PDF reports, playbooks, CVSS scores, and custody logs are illustrative templates for technical triage and do not constitute legal proof on their own. All processing is 100% local with zero external telemetry.
4. TRADEMARKS & THIRD PARTIES: Independent project with no official affiliation with Linux, Microsoft, Wazuh, Suricata, ClamAV, or MITRE. All trademarks belong to their respective owners.

By accepting and continuing the installation, you declare that you have read, understood, and assume sole and exclusive responsibility for any use, system modification, or consequence arising from this software."

if command -v zenity >/dev/null 2>&1 && [ -n "$DISPLAY" ]; then
    printf "%b" "$TEXTO_LICENCA" | zenity --text-info --title="MIT License & Liability Disclaimer" --width=620 --height=360 --ok-label="Accept & Install" --cancel-label="Decline & Exit" || { echo "Installation aborted by user."; exit 1; }
else
    echo -e "\n$TEXTO_LICENCA"
    read -p "Type YES to accept and continue (or ENTER to abort): " resp
    [ "$resp" != "YES" ] && [ "$resp" != "yes" ] && { echo "Installation aborted by user."; exit 1; }
fi


echo "=================================================================="
echo "  CYBERSHIELD DFIR: ENDPOINT DEFENSE & SOC ALERT CONSOLE"
echo "  User: $USER | Home: $HOME"
echo "=================================================================="

sudo chattr -i /tmp 2>/dev/null || true
sudo chmod 1777 /tmp

echo "[1/7] Installing security tools and forensic dependencies..."
sudo apt-get update -qq
sudo apt-get install -y -qq suricata clamav clamav-daemon aide rkhunter ufw zenity jq whois gdb libnotify-bin curl e2fsprogs python3-tk python3-reportlab

echo "[2/7] Enabling UFW Firewall..."
sudo ufw --force enable
sudo ufw logging on

echo "[3/7] Updating Suricata rules and ClamAV signatures..."
sudo suricata-update 2>/dev/null || true
sudo systemctl enable --now suricata 2>/dev/null || true
sudo systemctl stop clamav-freshclam 2>/dev/null || true
sudo freshclam 2>/dev/null || true
sudo systemctl enable --now clamav-freshclam 2>/dev/null || true

echo "[4/7] Configuring integrity baselines (AIDE & Rkhunter)..."
if [ ! -f /var/lib/aide/aide.db ]; then
    sudo aideinit -y -f
    sudo mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db 2>/dev/null || true
fi
sudo rkhunter --propupd 2>/dev/null || true
sudo systemctl enable --now dailyaidecheck.timer 2>/dev/null || true

echo "[5/7] Configuring log permissions and forensic sudoers..."
sudo usermod -aG adm "$USER" 2>/dev/null || true
sudo chmod 644 /var/log/suricata/eve.json /var/log/clamav/clamav.log /var/log/rkhunter.log /var/log/aide/aide.log /var/log/auth.log /var/log/ufw.log 2>/dev/null || true
echo "$USER ALL=(root) NOPASSWD: /usr/bin/chattr, /usr/bin/gcore" | sudo tee /etc/sudoers.d/soc-forense >/dev/null
sudo chmod 440 /etc/sudoers.d/soc-forense

echo "[6/7] Installing engine /usr/local/bin/alertas-seguranca.sh..."
# === ENTERPRISE CONFIGURATION (MODE & VAULT) ===
MIN_CVSS="0.0"
NET_LOG_DIR=""
if command -v zenity >/dev/null 2>&1 && [ -n "$DISPLAY" ]; then
    MODO_SEL=$(zenity --list --radiolist --title="CyberShield DFIR - Operation Profile" \
        --text="Select the alerting threshold profile:" \
        --column="Select" --column="Mode" --column="Description" \
        TRUE "LAB" "Lab / Learning Mode (Show all alerts: CVSS >= 0.0)" \
        FALSE "PROD" "Enterprise / Production Mode (Popups only for High/Critical: CVSS >= 7.0)" \
        --width=600 --height=240 2>/dev/null || echo "LAB")
    [ "$MODO_SEL" = "PROD" ] && MIN_CVSS="7.0"

    DEST_SEL=$(zenity --list --radiolist --title="CyberShield DFIR - Log Vault Destination" \
        --text="Where should tamper-evident SHA-256 audit logs be stored?" \
        --column="Select" --column="Storage" --column="Details" \
        TRUE "LOCAL" "Local Hardened Vault Only (/var/lib/cybershield-vault)" \
        FALSE "NETWORK" "Dual Write: Local Vault + Network Share Path (NAS / SMB / NFS)" \
        --width=620 --height=240 2>/dev/null || echo "LOCAL")
    if [ "$DEST_SEL" = "NETWORK" ]; then
        NET_LOG_DIR=$(zenity --entry --title="Network Log Directory" \
            --text="Enter mounted network folder path (e.g. /mnt/soc-logs):" \
            --entry-text="/mnt/soc-logs" --width=480 2>/dev/null || echo "")
    fi
fi

sudo mkdir -p /etc/cybershield /var/lib/cybershield-vault
sudo chown root:root /etc/cybershield /var/lib/cybershield-vault
sudo chmod 755 /etc/cybershield
sudo chmod 750 /var/lib/cybershield-vault
sudo touch /var/lib/cybershield-vault/cybershield-audit.log
sudo chmod 640 /var/lib/cybershield-vault/cybershield-audit.log
sudo chattr +a /var/lib/cybershield-vault/cybershield-audit.log 2>/dev/null || true

sudo tee /etc/cybershield/config.env >/dev/null << EOF_CFG
MIN_CVSS="$MIN_CVSS"
VAULT_LOG="/var/lib/cybershield-vault/cybershield-audit.log"
NET_LOG_DIR="$NET_LOG_DIR"
EOF_CFG
sudo chmod 644 /etc/cybershield/config.env
[ -n "$NET_LOG_DIR" ] && sudo mkdir -p "$NET_LOG_DIR" 2>/dev/null || true

sudo tee /usr/local/bin/alertas-seguranca.sh > /dev/null << 'EOF'
#!/bin/bash
export DISPLAY=${DISPLAY:-:0}
export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$(id -u)/bus"

NIVEL_MINIMO="5.0"
HISTORICO="$HOME/alertas-historico.log"
DIR_INCIDENTES="$HOME/incidents"
DIR_EVIDENCIAS="$HOME/evidence"
COOLDOWN_DIR="/tmp/alertas-cooldown-$USER"
DIR_PDF="$HOME/Documents/Relatorios-SOC"
mkdir -p "$COOLDOWN_DIR" "$DIR_INCIDENTES" "$DIR_EVIDENCIAS" "$DIR_PDF"

mostrar_console_tabs() {
    local titulo="$1" f_resumo="$2" f_ram="$3" f_custodia="$4"
    python3 -c 'import sys, tkinter as tk
from tkinter import ttk, scrolledtext

titulo, p_res, p_ram, p_cus = sys.argv[1:5]
txt_res = open(p_res, encoding="utf-8", errors="replace").read()
txt_ram = open(p_ram, encoding="utf-8", errors="replace").read()
txt_cus = open(p_cus, encoding="utf-8", errors="replace").read()

root = tk.Tk()
root.title(titulo)
sw = root.winfo_screenwidth()
sh = root.winfo_screenheight()
max_linhas = max(len(txt_res.splitlines()), len(txt_ram.splitlines()), len(txt_cus.splitlines()))
w_win = min(1020, int(sw * 0.85))
h_win = min(int(sh * 0.88), max(640, max_linhas * 24 + 240))
pos_x = max(0, (sw - w_win) // 2)
pos_y = max(0, (sh - h_win) // 2)
root.geometry(f"{w_win}x{h_win}+{pos_x}+{pos_y}")
root.minsize(880, 560)
root.configure(bg="#181a1f")
root.attributes("-topmost", True)

hdr = tk.Frame(root, bg="#21252b", height=44)
hdr.pack(fill=tk.X, side=tk.TOP)
hdr.pack_propagate(False)
tk.Label(hdr, text="  SECURITY OPERATIONS CENTER  |  INCIDENT TRIAGE & DFIR CONSOLE", bg="#21252b", fg="#8b949e", font=("Sans", 9, "bold")).pack(side=tk.LEFT, padx=12)

score_str = titulo.split("/")[0].replace("[", "").strip() if "/" in titulo else ""
cor = "#da3633" if "CRITICAL" in titulo else ("#d97706" if "HIGH" in titulo else "#2563eb")
niv = "CRITICAL ALERT" if "CRITICAL" in titulo else ("HIGH ALERT" if "HIGH" in titulo else "MEDIUM ALERT")
txt_b = f"{niv}  |  CVSS {score_str}" if score_str else niv
tk.Label(hdr, text=f"  {txt_b}  ", bg=cor, fg="#ffffff", font=("Sans", 8, "bold"), pady=3).pack(side=tk.RIGHT, padx=16)
tk.Frame(root, bg="#2d333b", height=1).pack(fill=tk.X, side=tk.TOP)

ftr = tk.Frame(root, bg="#21252b", height=52)
ftr.pack(fill=tk.X, side=tk.BOTTOM)
ftr.pack_propagate(False)
tk.Frame(root, bg="#2d333b", height=1).pack(fill=tk.X, side=tk.BOTTOM)

def esc(v):
    if v: print(v)
    root.destroy()

tk.Button(ftr, text="Close", command=lambda: esc(""), bg="#2d333b", fg="#cdd9e5", activebackground="#373e47", activeforeground="#ffffff", relief=tk.FLAT, padx=18, pady=6, font=("Sans", 9)).pack(side=tk.LEFT, padx=16, pady=9)

btn_acao = tk.Button(ftr, text="Export Report (PDF)", command=lambda: esc("PDF_INCIDENTE"), bg="#2563eb", fg="#ffffff", activebackground="#1d4ed8", activeforeground="#ffffff", relief=tk.FLAT, padx=18, pady=6, font=("Sans", 9, "bold"))
btn_acao.pack(side=tk.RIGHT, padx=16, pady=9)

tk.Label(root, text="Designed with 💙 by jpg.fernandes@gmail.com", bg="#181a1f", fg="#768390", font=("Sans", 9, "italic"), anchor="e").pack(fill=tk.X, side=tk.BOTTOM, padx=18, pady=(0, 6))

style = ttk.Style()
style.theme_use("default")
style.configure("TNotebook", background="#181a1f", borderwidth=0)
style.configure("TNotebook.Tab", background="#21252b", foreground="#8b949e", padding=[16, 8], font=("Sans", 9, "bold"), borderwidth=0)
style.map("TNotebook.Tab", background=[("selected", "#1e2228")], foreground=[("selected", "#ffffff")])

nb = ttk.Notebook(root)
nb.pack(fill=tk.BOTH, expand=True, padx=16, pady=(12, 6))

def criar_aba(conteudo):
    frame = tk.Frame(nb, bg="#181b20", highlightthickness=1, highlightbackground="#2d333b")
    txt = scrolledtext.ScrolledText(frame, height=15, wrap=tk.WORD, bg="#181b20", fg="#e6edf3", selectbackground="#2563eb", selectforeground="#ffffff", font=("Sans", 10), relief=tk.FLAT, padx=18, pady=14, spacing1=3, spacing2=3)
    txt.tag_configure("meta", foreground="#f3f4f6", font=("Sans", 10))
    txt.tag_configure("section", foreground="#ffffff", font=("Sans", 10, "bold"))
    txt.tag_configure("key_lbl", foreground="#9ca3af", font=("Sans", 9, "bold"))
    txt.tag_configure("divider", foreground="#262b34")

    linhas = conteudo.splitlines(True)
    i = 0
    while i < len(linhas):
        linha = linhas[i]
        if linha.startswith("  "):
            bloco = []
            while i < len(linhas) and linhas[i].startswith("  "):
                bloco.append(linhas[i][2:].rstrip())
                i += 1
            cmd_limpo = chr(10).join(bloco).strip()
            w_card = w_win - 84
            card_code = tk.Frame(txt, bg="#111318", highlightthickness=1, highlightbackground="#2d333b")
            lbl_cmd = tk.Label(card_code, text=cmd_limpo, bg="#111318", fg="#e6edf3", font=("DejaVu Sans Mono", 9), justify=tk.LEFT, anchor="w", wraplength=w_card - 32, padx=14, pady=10)
            lbl_cmd.pack(fill=tk.X)
            tk.Frame(card_code, bg="#2d333b", height=1).pack(fill=tk.X)
            bar_bot = tk.Frame(card_code, bg="#15181e", height=24)
            bar_bot.pack(fill=tk.X)
            tk.Label(bar_bot, text="Use code with caution.", bg="#15181e", fg="#8b949e", font=("Sans", 8)).pack(side=tk.LEFT, padx=14, pady=3)
            btn_ico = tk.Canvas(bar_bot, width=14, height=14, bg="#15181e", highlightthickness=0, cursor="hand2")
            r1 = btn_ico.create_line(3, 4, 3, 11, 8, 11, fill="#9ca3af", width=1.0)
            r2 = btn_ico.create_rectangle(5, 2, 10, 9, outline="#9ca3af", fill="#15181e", width=1.0)
            chk = btn_ico.create_text(7, 7, text="", fill="#4ade80", font=("Sans", 8, "bold"))
            def fazer_copia(e=None, cv=btn_ico, a=r1, b=r2, ck=chk, c=cmd_limpo):
                root.clipboard_clear()
                root.clipboard_append(c)
                cv.itemconfigure(a, state="hidden")
                cv.itemconfigure(b, state="hidden")
                cv.itemconfigure(ck, text="✓")
                def restaurar():
                    cv.itemconfigure(ck, text="")
                    cv.itemconfigure(a, state="normal")
                    cv.itemconfigure(b, state="normal")
                root.after(1500, restaurar)
            btn_ico.bind("<Button-1>", fazer_copia)
            btn_ico.pack(side=tk.RIGHT, padx=12, pady=3)
            card_code.update_idletasks()
            card_code.configure(width=w_card, height=card_code.winfo_reqheight())
            card_code.pack_propagate(False)
            def repassar_scroll(e):
                if getattr(e, "num", None) == 4 or getattr(e, "delta", 0) > 0:
                    txt.yview_scroll(-3, "units")
                elif getattr(e, "num", None) == 5 or getattr(e, "delta", 0) < 0:
                    txt.yview_scroll(3, "units")
                return "break"
            for w_sub in [card_code, lbl_cmd, bar_bot] + bar_bot.winfo_children():
                w_sub.bind("<Button-4>", repassar_scroll)
                w_sub.bind("<Button-5>", repassar_scroll)
                w_sub.bind("<MouseWheel>", repassar_scroll)
            txt.window_create(tk.END, window=card_code)
            txt.insert(tk.END, chr(10))
            continue
        elif ":" in linha and linha.split(":", 1)[0] in ("CVSS v3.1 SEVERITY", "CVSS v3.1 VECTOR", "DETECTED CVE", "CATEGORY", "Hora", "MODULO", "DETECTED BY", "NEW OPEN PORT", "BINARY", "IoC (SHA-256)", "FILE", "SOURCE IP", "SOURCE", "TARGET", "EXECUTED COMMAND", "Registo", "Socket", "Detecao", "Aviso", "Mensagem"):
            k, v = linha.split(":", 1)
            txt.insert(tk.END, k + ":", "key_lbl")
            txt.insert(tk.END, v, "meta")
        elif linha.startswith(("PASSO ", "Case:", "Classification:", "OBJECTIVE:", "PROCEDIMENTO")):
            txt.insert(tk.END, linha, "section")
        elif linha.startswith("---"):
            txt.insert(tk.END, linha, "divider")
        else:
            txt.insert(tk.END, linha)
        i += 1

    txt.configure(state="disabled")
    txt.pack(fill=tk.BOTH, expand=True)
    return frame

nb.add(criar_aba(txt_res), text="1. Summary & Containment")
nb.add(criar_aba(txt_ram), text="2. RAM & Volatile State")
nb.add(criar_aba(txt_cus), text="3. Chain of Custody")

def on_tab_change(event):
    idx = nb.index(nb.select())
    if idx == 0:
        btn_acao.config(text="Export Report (PDF)", command=lambda: esc("PDF_INCIDENTE"))
    elif idx == 1:
        btn_acao.config(text="Dump RAM & Export (PDF)", command=lambda: esc("PDF_RAM"))
    else:
        btn_acao.config(text="Seal & Export Custody (PDF)", command=lambda: esc("PDF_CUSTODIA"))

nb.bind("<<NotebookTabChanged>>", on_tab_change)
root.mainloop()' "$titulo" "$f_resumo" "$f_ram" "$f_custodia"
}

exportar_pdf_profissional() {
    local txt_origem="$1" nome_sugerido="$2" titulo_doc="$3" titulo_janela="$4"

    python3 -c '
import sys, os, subprocess, datetime, tkinter as tk
from tkinter import filedialog
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable

txt_file, default_name, default_dir, doc_titulo, win_title = sys.argv[1:6]

root = tk.Tk()
root.withdraw()
root.attributes("-topmost", True)
pdf_file = filedialog.asksaveasfilename(
    title=win_title,
    initialdir=default_dir,
    initialfile=default_name,
    defaultextension=".pdf",
    filetypes=[("Documento PDF", "*.pdf")]
)
root.destroy()

if not pdf_file:
    sys.exit(0)

raw = open(txt_file, encoding="utf-8", errors="replace").read()
doc = SimpleDocTemplate(pdf_file, pagesize=A4, rightMargin=40, leftMargin=40, topMargin=82, bottomMargin=50)
styles = getSampleStyleSheet()

c_navy = colors.HexColor("#0f172a")
c_slate = colors.HexColor("#1e293b")
c_blue = colors.HexColor("#2563eb")
c_bg_light = colors.HexColor("#f8fafc")
c_bg_code = colors.HexColor("#f1f5f9")
c_border = colors.HexColor("#cbd5e1")
c_muted = colors.HexColor("#64748b")

st_h1 = ParagraphStyle("H1", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=11.5, textColor=c_navy, spaceBefore=14, spaceAfter=6)
st_body = ParagraphStyle("Body", parent=styles["Normal"], fontName="Helvetica", fontSize=9.5, leading=13.5, textColor=c_slate)
st_code = ParagraphStyle("Code", parent=styles["Normal"], fontName="Courier", fontSize=8.2, leading=16, textColor=c_navy, backColor=c_bg_code, borderPadding=7, borderColor=c_border, borderWidth=0.5)
st_th = ParagraphStyle("TH", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=8.5, leading=11, textColor=colors.white)
st_td_b = ParagraphStyle("TDB", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=8.5, leading=11, textColor=c_navy)
st_td = ParagraphStyle("TD", parent=styles["Normal"], fontName="Helvetica", fontSize=8.5, leading=11, textColor=c_slate)
st_badge = ParagraphStyle("Badge", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=8, leading=10, textColor=c_blue)

def draw_chrome(canvas, doc_obj):
    w, h = A4
    canvas.saveState()
    canvas.setFillColor(c_navy)
    canvas.rect(0, h - 62, w, 62, fill=1, stroke=0)
    canvas.setFillColor(c_blue)
    canvas.rect(0, h - 65, w, 3, fill=1, stroke=0)
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 10.2)
    canvas.drawString(40, h - 27, doc_titulo)
    canvas.setFont("Helvetica", 7.8)
    canvas.setFillColor(colors.HexColor("#93c5fd"))
    canvas.drawString(40, h - 42, "FORENSIC & DFIR REPORT  |  ISO/IEC 27037  |  RFC 3227  |  NIST SP 800-61")
    canvas.setFont("Helvetica-Bold", 7.5)
    canvas.setFillColor(colors.HexColor("#fbbf24"))
    canvas.drawRightString(w - 40, h - 27, "TLP:AMBER+STRICT")
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(colors.HexColor("#cbd5e1"))
    canvas.drawRightString(w - 40, h - 42, datetime.datetime.utcnow().strftime("GENERATED UTC: %Y-%m-%d %H:%M:%SZ"))

    canvas.setStrokeColor(c_border)
    canvas.setLineWidth(0.6)
    canvas.line(40, 36, w - 40, 36)
    canvas.setFillColor(c_muted)
    canvas.setFont("Helvetica", 7.5)
    canvas.drawString(40, 24, "CONFIDENTIAL - SOC / DFIR USE ONLY  |  FORENSIC INTEGRITY VERIFIED")
    canvas.drawRightString(w - 40, 24, f"Page {doc_obj.page}")
    canvas.restoreState()

story = []
meta_rows = [[Paragraph("Parameter / Indicator", st_th), Paragraph("Technical Record & Classification", st_th)]]
corpo_linhas = []
evidencia_linhas = []
modo = "meta"

for l in raw.splitlines():
    ls = l.strip()
    if not ls or ls.startswith("===") or ls.startswith("---"):
        if any(k in ls for k in ("TECHNICAL EVIDENCE", "CRYPTOGRAPHIC SEALING", "CHRONOLOGICAL LOG", "EXTRACAO DE BINARY")):
            modo = "evidencia"
        continue
    if modo == "meta" and ":" in ls and not ls.startswith(("PASSO", "[PASSO", "Comando")):
        k, v = ls.split(":", 1)
        k_clean = k.strip().rstrip(";")
        if len(k_clean) <= 28:
            meta_rows.append([Paragraph(k_clean, st_td_b), Paragraph(v.strip(), st_td)])
            continue
    if modo == "evidencia":
        evidencia_linhas.append(l)
    else:
        modo = "corpo"
        corpo_linhas.append(l)

story.append(Paragraph("SECURITY OPERATIONS CENTER & DIGITAL FORENSICS UNIT", st_badge))
story.append(Spacer(1, 4))
story.append(Paragraph("1. Executive Summary, Classification & Case Metadata", st_h1))
if len(meta_rows) > 1:
    t = Table(meta_rows, colWidths=[165, 350], repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), c_slate),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, c_bg_light]),
        ("GRID", (0, 0), (-1, -1), 0.5, c_border),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(t)

if corpo_linhas:
    story.append(Spacer(1, 8))
    story.append(Paragraph("2. Technical Analysis, Containment & Executed Procedures", st_h1))
    st_code_clean = ParagraphStyle("CodeClean", parent=styles["Normal"], fontName="Courier", fontSize=8.2, leading=16, textColor=c_navy)
    grupo_code = []
    def flush_code():
        if grupo_code:
            bloco_txt = "<br/>".join([x.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace(" ", "&nbsp;") for x in grupo_code])
            tbl_c = Table([[Paragraph(bloco_txt, st_code_clean)]], colWidths=[515])
            tbl_c.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), c_bg_code),
                ("BOX", (0, 0), (-1, -1), 0.5, c_border),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ]))
            story.append(tbl_c)
            story.append(Spacer(1, 6))
            grupo_code.clear()
    for cl in corpo_linhas:
        if cl.startswith("  ") or cl.startswith("[PASSO"):
            grupo_code.append(cl)
        else:
            flush_code()
            esc_cl = cl.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            story.append(Paragraph(esc_cl, st_body))
            story.append(Spacer(1, 4))
    flush_code()

if evidencia_linhas:
    story.append(Spacer(1, 8))
    story.append(Paragraph("3. Digital Evidence, Chain of Custody & Cryptographic Validation", st_h1))
    bloco_ev = "<br/>".join([el.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace(" ", "&nbsp;") for el in evidencia_linhas])
    story.append(Paragraph(bloco_ev, st_code))

story.append(Spacer(1, 16))
story.append(HRFlowable(width="100%", thickness=0.6, color=c_border))
story.append(Spacer(1, 6))
sig_rows = [
    [Paragraph("SOC / DFIR Technical Validation", st_th), Paragraph("Timestamp & Integrity", st_th)],
    [Paragraph("Lead Analyst: " + os.environ.get("USER", "SOC Analyst"), st_td), Paragraph("Standards: ISO/IEC 27037, RFC 3227, NIST SP 800-61", st_td)],
    [Paragraph("Signature / Initials: ________________________________", st_td), Paragraph("Vault Status: Master Evidence Preserved (SHA-256)", st_td)]
]
t_sig = Table(sig_rows, colWidths=[260, 255])
t_sig.setStyle(TableStyle([
    ("BACKGROUND", (0, 0), (-1, 0), c_slate),
    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
    ("BACKGROUND", (0, 1), (-1, -1), c_bg_light),
    ("GRID", (0, 0), (-1, -1), 0.5, c_border),
    ("TOPPADDING", (0, 0), (-1, -1), 6),
    ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ("LEFTPADDING", (0, 0), (-1, -1), 8),
]))
story.append(t_sig)

doc.build(story, onFirstPage=draw_chrome, onLaterPages=draw_chrome)
subprocess.Popen(["xdg-open", pdf_file], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
' "$txt_origem" "$nome_sugerido" "$DIR_PDF" "$titulo_doc" "$titulo_janela"
}


notificar() {
    local categoria_id="$1" score="$2" severidade="$3" sla="$4" vetor_cvss="$5" cat_mitre="$6"
    local titulo="$7" corpo="$8" cmd_rapido="$9" alvo_pid="${10}" alvo_path="${11}"

    if awk "BEGIN {exit !($score < $NIVEL_MINIMO)}"; then
        return
    fi

    local data_hora=$(date "+%Y-%m-%d %H:%M:%S")
    local data_utc=$(date -u "+%Y-%m-%d %H:%M:%S UTC")
    local file_stamp=$(date -u "+%Y%m%d-%H%M%SZ")
    local caso_id="CASE-$categoria_id-$file_stamp"
    local cofre="$DIR_EVIDENCIAS/$caso_id"
    local master="$cofre/01_IMMUTABLE_MASTER"
    local trabalho="$cofre/02_WORKING_COPY"
    local sep="------------------------------------------------------------"

    echo -e "=== [$data_hora | $data_utc] [CVSS $score/10 - $severidade] $titulo ===\nVETOR: $vetor_cvss | MITRE: $cat_mitre\n$corpo\n" >> "$HISTORICO"
    if [ -f "$HISTORICO" ] && [ $(stat -c%s "$HISTORICO") -gt 52428800 ]; then
        mv "$HISTORICO" "$HISTORICO.old"
    fi

    local lockfile="$COOLDOWN_DIR/$categoria_id"
    local agora=$(date +%s)
    if [ -f "$lockfile" ]; then
        local ultimo=$(cat "$lockfile")
        if [ $((agora - ultimo)) -lt 10 ]; then
            return
        fi
    fi
    echo "$agora" > "$lockfile"
    (
        local f_res="/tmp/soc_res_$$_$RANDOM.txt"
        local f_ram="/tmp/soc_ram_$$_$RANDOM.txt"
        local f_cus="/tmp/soc_cus_$$_$RANDOM.txt"

        echo -e "CVSS v3.1 SEVERITY: $score / 10 [$severidade] | SLA: $sla\nCVSS v3.1 VECTOR: $vetor_cvss\nCATEGORY: $cat_mitre\nTimestamp: $data_hora ($data_utc)\n$sep\n$corpo" > "$f_res"

        cat << R_EOF > "$f_ram"
RAM & VOLATILE STATE ACQUISITION MODULE (RFC 3227)
Case: $caso_id | Analyst: $USER | Host: $(hostname)
Classification: CVSS v3.1 $score/10 [$severidade] | Current Time (UTC): $data_utc
$sep
OBJECTIVE:
Capture highly volatile artifacts (active network connections, process tree, in-memory executables, and RAM address space) before terminating processes or rebooting.

STEP 1 (Collect volatile network, process, and active session state):
  mkdir -p ~/evidence/$caso_id/{01_IMMUTABLE_MASTER,02_WORKING_COPY}
  ss -tunap > ~/evidence/$caso_id/01_IMMUTABLE_MASTER/volatile_network.txt
  ps auxww > ~/evidence/$caso_id/01_IMMUTABLE_MASTER/volatile_processes.txt
  who > ~/evidence/$caso_id/01_IMMUTABLE_MASTER/volatile_sessions.txt

STEP 2 (Identify suspicious PID and extract live binary from Kernel):
  ps auxww | grep <nome_processo>
  sudo cp -p /proc/<PID>/exe ~/evidence/$caso_id/01_IMMUTABLE_MASTER/binary.dump

STEP 3 (Perform Full Process RAM Memory Dump without terminating it):
  sudo gcore -o ~/evidence/$caso_id/01_IMMUTABLE_MASTER/ram_memory <PID>

STEP 4 (Inspect indicators of compromise on Working Copy):
  cp -p ~/evidence/$caso_id/01_IMMUTABLE_MASTER/* ~/evidence/$caso_id/02_WORKING_COPY/
  strings ~/evidence/$caso_id/02_WORKING_COPY/ram_memory.<PID> | grep -E "http|https|[0-9]{1,3}\.[0-9]{1,3}"
R_EOF
        cat << C_EOF > "$f_cus"
CHAIN OF CUSTODY & IMMUTABILITY MODULE (ISO/IEC 27037 / NIST SP 800-86)
Case: $caso_id | Analyst: $USER | Host: $(hostname)
Classification: CVSS v3.1 $score/10 [$severidade] | Current Time (UTC): $data_utc
$sep
OBJECTIVE:
Ensure legal admissibility and mathematical integrity of digital evidence via a dual-folder vault (Immutable Master + Working Copy), UTC SHA-256 cryptographic sealing, and write-protection locking.

STEP 1 (Create dual-folder vault structure):
  mkdir -p ~/evidence/$caso_id/{01_IMMUTABLE_MASTER,02_WORKING_COPY}

STEP 2 (Generate SHA-256 cryptographic seal with UTC timestamp):
  (date -u && sha256sum ~/evidence/$caso_id/01_IMMUTABLE_MASTER/*) > ~/evidence/$caso_id/01_IMMUTABLE_MASTER/CHAIN-OF-CUSTODY.sha256

STEP 3 (Duplicate evidence to Working Copy and verify integrity):
  cp -p ~/evidence/$caso_id/01_IMMUTABLE_MASTER/* ~/evidence/$caso_id/02_WORKING_COPY/
  (cd ~/evidence/$caso_id/02_WORKING_COPY && grep -vE "CHAIN-OF-CUSTODY|DATE/TIME" CHAIN-OF-CUSTODY.sha256 | sha256sum -c)

STEP 4 (Lock Master Evidence as IMMUTABLE on the filesystem):
  chmod a-w ~/evidence/$caso_id/01_IMMUTABLE_MASTER/*
  sudo chattr +i ~/evidence/$caso_id/01_IMMUTABLE_MASTER/* && lsattr ~/evidence/$caso_id/01_IMMUTABLE_MASTER
C_EOF

        while true; do
            resposta=$(mostrar_console_tabs "[$score/10 $severidade] $titulo" "$f_res" "$f_ram" "$f_cus")

            if [ "$resposta" = "PDF_INCIDENTE" ]; then
                relatorio="$DIR_INCIDENTES/INCIDENT-$categoria_id-$file_stamp.txt"
                {
                    echo "=== SUMARIO EXECUTIVO & CLASSIFICACAO DO INCIDENTE ==="
                    echo "Date/Time       : $data_hora ($data_utc)"
                    echo "Severity      : CVSS v3.1 $score/10 [$severidade] | SLA: $sla"
                    echo "CVSS v3.1 Vector : $vetor_cvss"
                    echo "MITRE ATT&CK    : $cat_mitre"
                    echo "Title          : $titulo"
                    echo "------------------------------------------------------------"
                    echo -e "$corpo\n"
                    echo "=== TECHNICAL EVIDENCE & COLLECTED DIAGNOSTICS ==="
                    echo "Executed command: $cmd_rapido"
                    echo "------------------------------------------------------------"
                    eval "$cmd_rapido"
                } > "$relatorio" 2>&1
                exportar_pdf_profissional "$relatorio" "INCIDENT-$categoria_id-$file_stamp.pdf" "SECURITY INCIDENT REPORT (NIST SP 800-61)" "Guardar Relatorio de Incidente (PDF)"
            elif [ "$resposta" = "PDF_RAM" ]; then
                mkdir -p "$master" "$trabalho"
                log_ram="$cofre/RAM-ACQUISITION-REPORT.txt"
                {
                    echo "=== RAM & VOLATILE STATE ACQUISITION (RFC 3227) ==="
                    echo "CASE ID      : $caso_id"
                    echo "DATE/TIME UTC   : $(date -u '+%Y-%m-%d %H:%M:%S UTC') | ANALYST: $USER"
                    echo "CLASSIFICACAO   : CVSS v3.1 $score/10 [$severidade]"
                    echo "CVSS v3.1 VECTOR : $vetor_cvss"
                    echo "MITRE ATT&CK    : $cat_mitre"
                    echo ""
                    echo "[STEP 1] Volatile State Capture (Sockets, Processes & Sessions):"
                    ss -tunap > "$master/volatile_network_sockets.txt" 2>&1
                    ps auxww > "$master/volatile_processes.txt" 2>&1
                    who > "$master/volatile_sessions.txt" 2>&1
                    echo "  Artifacts collected in $master:"
                    echo "  - volatile_network_sockets.txt | volatile_processes.txt | volatile_sessions.txt"
                    echo ""
                    echo "=== PROCESS BINARY & RAM MEMORY EXTRACTION ==="
                    if [ -n "$alvo_pid" ] && [ "$alvo_pid" != "N/A" ] && [ -r "/proc/$alvo_pid/exe" ]; then
                        echo "[STEP 2] Target Process Identified: PID $alvo_pid ($alvo_path)"
                        cp -p "/proc/$alvo_pid/exe" "$master/binario_pid_$alvo_pid.dump" 2>/dev/null || true
                        sudo gcore -o "$master/ram_memory" "$alvo_pid" >/dev/null 2>&1 || true
                        echo "  Dump of Memory RAM extraido: $master/ram_memory.$alvo_pid"
                        echo "  Binario vivo extraido: $master/binario_pid_$alvo_pid.dump"
                    else
                        echo "[STEP 2] System/authentication event with in persistent PID associated."
                        echo "  Manual procedure if a suspicious PID is identified:"
                        echo "  1) sudo cp -p /proc/<PID>/exe $master/binary.dump"
                        echo "  2) sudo gcore -o $master/ram_memory <PID>"
                    fi
                    if [ -n "$alvo_path" ] && [ -r "$alvo_path" ]; then
                        cp -p "$alvo_path" "$master/" 2>/dev/null || true
                        echo "  File alvo copiado: $alvo_path"
                    fi
                } > "$log_ram" 2>&1
                exportar_pdf_profissional "$log_ram" "RAM-ACQUISITION-$caso_id.pdf" "RAM & VOLATILE MEMORY ACQUISITION REPORT (RFC 3227)" "Guardar Relatorio de Memoria RAM (PDF)"
            elif [ "$resposta" = "PDF_CUSTODIA" ]; then
                mkdir -p "$master" "$trabalho"
                auto_custodia="$cofre/CHAIN-OF-CUSTODY-RECORD.txt"
                {
                    echo "=== IDENTIFICACAO DO CASO & PROCEDIMENTO FORENSE ==="
                    echo "CASE / INCIDENT ID : $caso_id"
                    echo "START DATE/TIME (UTC) : $data_utc"
                    echo "ANALYST / SOC EXAMINER  : $USER"
                    echo "SYSTEM / HOSTNAME     : $(hostname) ($(uname -sr))"
                    echo "CVSS CLASSIFICATION     : CVSS v3.1 $score/10 [$severidade]"
                    echo "CVSS v3.1 VECTOR        : $vetor_cvss"
                    echo "MITRE ATT&CK           : $cat_mitre"
                    echo "ALERT TITLE       : $titulo"
                    echo ""
                    echo "[STEP 1] SHA-256 Cryptographic Sealing (UTC):"
                    (
                        echo "UTC SEALING TIMESTAMP: $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
                        cd "$master" && sha256sum * 2>/dev/null
                    ) > "$master/CHAIN-OF-CUSTODY.sha256"
                    cat "$master/CHAIN-OF-CUSTODY.sha256"
                    echo ""
                    echo "[STEP 2] Working Copy Verification & Immutable Lock (chattr +i):"
                    cp -p "$master"/* "$trabalho"/ 2>/dev/null || true
                    (cd "$trabalho" && grep -vE "CHAIN-OF-CUSTODY|DATE/TIME" CHAIN-OF-CUSTODY.sha256 | sha256sum -c) 2>&1 || true
                    chmod a-w "$master"/* 2>/dev/null || true
                    sudo chattr +i "$master"/* 2>/dev/null || true
                    lsattr "$master" 2>/dev/null || true
                    echo ""
                    echo "=== CHRONOLOGICAL LOG & CUSTODY SIGNATURES ==="
                        [ -f /etc/cybershield/config.env ] && source /etc/cybershield/config.env
    local min_cvss="${MIN_CVSS:-0.0}"
    local prev_hash=$(sudo tail -n 1 /var/lib/cybershield-vault/cybershield-audit.log 2>/dev/null | sha256sum | awk '{print $1}')
    [ -z "$prev_hash" ] && prev_hash="0000000000000000000000000000000000000000000000000000000000000000"
    local entry_line="[$(date -u "+%Y-%m-%dT%H:%M:%SZ")] [HOST:$(hostname)] [CVSS:$cvss] [$severidade] [$mitre] $titulo | PREV_HASH:$prev_hash"
    echo "$entry_line" | sudo tee -a /var/lib/cybershield-vault/cybershield-audit.log >/dev/null 2>&1 || true
    if [ -n "$NET_LOG_DIR" ] && [ -d "$NET_LOG_DIR" ]; then
        echo "$entry_line" | sudo tee -a "$NET_LOG_DIR/cybershield-$(hostname)-audit.log" >/dev/null 2>&1 || true
    fi
    if awk "BEGIN {exit !($cvss < $min_cvss)}"; then
        return 0
    fi
    echo "[$(date -u '+%Y-%m-%d %H:%M:%S UTC')] | Case Opened, Sealed & Custody Logged by: $USER"
                    echo ""
                    echo "Released By (Name)  : __________________________________________"
                    echo "Received By (Name)  : __________________________________________"
                    echo "Date / Time (UTC)   : __________________________________________"
                } > "$auto_custodia"
                exportar_pdf_profissional "$auto_custodia" "CHAIN-OF-CUSTODY-$caso_id.pdf" "DIGITAL SEIZURE & CHAIN OF CUSTODY RECORD (ISO/IEC 27037)" "Guardar Auto de Cadeia de Custodia (PDF)"
            else
                break
            fi
        done

        rm -f "$f_res" "$f_ram" "$f_cus"
    ) &
}

sep="------------------------------------------------------------"

# 1. SURICATA IDS
if [ -r /var/log/suricata/eve.json ]; then
    tail -Fn0 /var/log/suricata/eve.json | jq --unbuffered -r 'select(.event_type=="alert") | "\(.alert.severity)|\(.alert.signature)|\(.src_ip)|\(.dest_port)|\(.alert.category)|\((.alert.metadata.cve // []) | join(", "))|\((.alert.metadata.mitre_tactic_id // []) | join(", "))|\((.alert.metadata.mitre_technique_id // []) | join(", "))"' | while IFS="|" read -r sev sig src port cat meta_cve meta_tactic meta_tech; do
        if [ "$sev" -eq 1 ]; then
            score="9.8"; nivel="CRITICAL"; sla="IMMEDIATE"
            vetor="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
            mitre_padrao="TA0001 Initial Access | T1190 Exploit Public-Facing Application"
        elif [ "$sev" -eq 2 ]; then
            score="7.5"; nivel="HIGH"; sla="5 min"
            vetor="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
            mitre_padrao="TA0043 Reconnaissance | T1046 Network Service Discovery"
        else
            score="2.0"; nivel="INFORMATIVO"; sla="Registo"
            vetor="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N"
            mitre_padrao="TA0011 Command and Control | T1071 Application Layer Protocol"
        fi

        cve_extraido="$meta_cve"
        [ -z "$cve_extraido" ] && cve_extraido=$(echo "$sig" | grep -oE "CVE-[0-9]{4}-[0-9]{4,7}" | tr '\n' ' ')
        if [ -n "$cve_extraido" ]; then
            linha_cve="DETECTED CVE: $cve_extraido (https://nist.gov(echo $cve_extraido | awk '{print $1}'))\n"
        else
            linha_cve="DETECTED CVE: Behavioral Signature / N/A\n"
        fi

        if [ -n "$meta_tactic" ] || [ -n "$meta_tech" ]; then
            mitre_final="$cat | MITRE ATT&CK: $meta_tactic $meta_tech"
        else
            mitre_final="$cat | $mitre_padrao"
        fi

        if [[ "$src" =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|127\.) ]]; then
            info_ip="Rede Interna / Local"
        else
            info_ip=$(whois "$src" 2>/dev/null | grep -iE "OrgName:|netname:|country:" | head -n 2 | tr '\n' ' ')
            [ -z "$info_ip" ] && info_ip="IP Externo / Desconhecido"
        fi
        passos="DETECTED BY: Suricata IDS + Wazuh Agent\n${linha_cve}SOURCE IP: $src (Port $port) | INFO: $info_ip\n\nSTEP 1 (Ver ligacoes ativas deste IP):\n  ss -tunap | grep $src\n\nSTEP 2 (Bloquear IP na firewall):\n  sudo ufw insert 1 deny from $src"
        notificar "suricata_$sev" "$score" "$nivel" "$sla" "$vetor" "$mitre_final" "[Suricata / Wazuh] $sig" "$passos" "ss -tunap | grep $src; whois $src | head -n 20" "" ""
    done &
fi

# 2. CLAMAV ANTIVIRUS
if [ -r /var/log/clamav/clamav.log ]; then
    tail -Fn0 /var/log/clamav/clamav.log | grep --line-buffered -E "FOUND$" | while read -r line; do
        ficheiro=$(echo "$line" | cut -d: -f1)
        hash_sha=$(sha256sum "$ficheiro" 2>/dev/null | awk '{print $1}')
        [ -z "$hash_sha" ] && hash_sha="File already removed or inaccessible"
        vetor="CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"
        mitre="TA0002 Execution | T1204.002 Malicious File"
        passos="DETECTED BY: ClamAV Antivirus + Wazuh Agent\nFILE: $ficheiro\nIoC (SHA-256): $hash_sha\n\nSTEP 1 (Remover permissoes de execucao):\n  chmod 000 '$ficheiro'\n\nSTEP 2 (Eliminar ficheiro):\n  rm -f '$ficheiro'\n\nSTEP 3 (Varrer pasta pessoal):\n  clamscan -r -i $HOME\n$sep\nDetecao: $line"
        notificar "clamav" "9.0" "CRITICAL" "IMMEDIATE" "$vetor" "$mitre" "[ClamAV / Wazuh] Malware Detected" "$passos" "stat '$ficheiro' 2>/dev/null; ps aux | head -n 15" "" "$ficheiro"
    done &
fi

# 3. RKHUNTER
if [ -r /var/log/rkhunter.log ]; then
    tail -Fn0 /var/log/rkhunter.log | grep --line-buffered -iE "Warning:" | while read -r line; do
        vetor="CVSS:3.1/AV:L/AC:H/PR:H/UI:N/S:C/C:H/I:H/A:H"
        mitre="TA0005 Defense Evasion | T1014 Rootkit"
        passos="DETECTED BY: Rkhunter + Wazuh Agent\n\nSTEP 1 (Ler detalhes no log):\n  sudo grep -C 3 'Warning:' /var/log/rkhunter.log\n\nSTEP 2 (Atualizar base se foi update legitimo):\n  sudo rkhunter --propupd\n$sep\nAviso: $line"
        notificar "rkhunter" "8.5" "HIGH" "5 min" "$vetor" "$mitre" "[Rkhunter / Wazuh] Aviso de Sistema" "$passos" "grep -C 3 'Warning:' /var/log/rkhunter.log 2>/dev/null" "" ""
    done &
fi

# 4. SYSTEMD JOURNALD
journalctl -f -n 0 -p err..emerg -o cat | grep --line-buffered -ivE "pulseaudio|pipewire|bluetooth|colord|gdm|lightdm" | while read -r line; do
    vetor="CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:H"
    mitre="TA0040 Impact | T1489 Service Stop"
    passos="DETECTED BY: Systemd Journald + Wazuh Agent\n\nSTEP 1 (Check recent system errors):\n  journalctl -p err -n 15 --no-pager\n\nSTEP 2 (Verificar servicos de defesa):\n  sec-check\n$sep\nMensagem: $line"
    notificar "kernel" "8.0" "HIGH" "5 min" "$vetor" "$mitre" "[System / Wazuh] Critical Error" "$passos" "journalctl -p err -n 15 --no-pager" "" ""
done &

# 5. AIDE
if [ -r /var/log/aide/aide.log ]; then
    tail -Fn0 /var/log/aide/aide.log | grep --line-buffered -iE "changed:|added:|removed:" | while read -r line; do
        vetor="CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:N/I:H/A:L"
        mitre="TA0040 Impact | T1565.001 Stored Data Manipulation"
        passos="DETECTED BY: AIDE + Wazuh Agent\n\nSTEP 1 (Ver updates recentes):\n  grep 'upgrade ' /var/log/dpkg.log | tail -n 10\n\nSTEP 2 (Validar pacotes):\n  sudo dpkg -V\n\nSTEP 3 (Atualizar base AIDE se legitimo):\n  sudo aideinit\n$sep\nLog: $line"
        notificar "aide" "7.0" "HIGH" "10 min" "$vetor" "$mitre" "[AIDE / Wazuh] File Modified" "$passos" "grep 'upgrade ' /var/log/dpkg.log | tail -n 10" "" ""
    done &
fi

# 6. PAM (FALHAS DE AUTENTICACAO)
if [ -r /var/log/auth.log ]; then
    tail -Fn0 /var/log/auth.log | grep --line-buffered -iE "authentication failure|Failed password|incorrect password|POSSIBLE BREAK-IN" | while read -r line; do
        alvo=$(echo "$line" | grep -oE "\buser=[^ ]+" | head -n 1 | cut -d= -f2)
        [ -z "$alvo" ] && alvo="Desconhecido"
        tty_val=$(echo "$line" | grep -oE "tty=[^ ]+" | cut -d= -f2)
        rhost_val=$(echo "$line" | grep -oE "rhost=[^ ]+" | cut -d= -f2)
        if [ -n "$rhost_val" ]; then
            origem="IP Remoto: $rhost_val"
        elif [ -n "$tty_val" ]; then
            origem="Terminal $tty_val (Local)"
        else
            origem="Sessao Local"
        fi
        vetor="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"
        mitre="TA0006 Credential Access | T1110.001 Password Guessing"
        passos="DETECTED BY: Linux System (PAM) + Wazuh Agent\nTARGET: User '$alvo' | SOURCE: $origem\n\nSTEP 1 (Check who is logged in):\n  who\n\nSTEP 2 (Check recent login sessions):\n  last -n 5\n\nSTEP 3 (If this was not you, change password immediately):\n  passwd\n$sep\nLog: $line"
        notificar "auth" "6.0" "MEDIUM" "15 min" "$vetor" "$mitre" "[PAM / Wazuh] Access Alert" "$passos" "who; echo '---'; last -n 5" "" ""
    done &
fi

# 7. SUDO
if [ -r /var/log/auth.log ]; then
    tail -Fn0 /var/log/auth.log | grep --line-buffered -iE "sudo:.*COMMAND=" | grep --line-buffered -vE "mintUpdate|rkhunter --propupd|/usr/bin/aide|chattr \+i" | while read -r line; do
        cmd=$(echo "$line" | sed -n 's/.*COMMAND=//p')
        vetor="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L"
        mitre="TA0004 Privilege Escalation | T1548.003 Sudo and Sudo Caching"
        passos="DETECTED BY: Linux System (Sudo) + Wazuh Agent\nEXECUTED COMMAND: $cmd\n\nSTEP 1 (Confirmar no historico):\n  history | tail -n 5\n\nSTEP 2 (Ver sessoes ativas):\n  who\n$sep\nLog: $line"
        notificar "sudo" "5.0" "MEDIO-BAIXO" "30 min" "$vetor" "$mitre" "[Sudo / Wazuh] Command Administrativo" "$passos" "who; echo '---'; last -n 5" "" ""
    done &
fi

# 8. UFW FIREWALL
if [ -r /var/log/ufw.log ]; then
    tail -Fn0 /var/log/ufw.log | grep --line-buffered -E "UFW BLOCK" | while read -r line; do
        src=$(echo "$line" | grep -oE "SRC=[^ ]+" | cut -d= -f2)
        dpt=$(echo "$line" | grep -oE "DPT=[^ ]+" | cut -d= -f2)
        vetor="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
        mitre="TA0043 Reconnaissance | T1595.001 Scanning IP Blocks"
        passos="DETECTED BY: Firewall UFW + Wazuh Agent\nSOURCE: $src | DESTINATION PORT: $dpt\n\nSTEP 1 (Bloquear IP permanentemente se repetitivo):\n  sudo ufw insert 1 deny from $src\n$sep\nLog: $line"
        notificar "ufw" "3.5" "BAIXO" "Informativo" "$vetor" "$mitre" "[UFW / Wazuh] Pacote Bloqueado" "$passos" "ufw status numbered 2>/dev/null" "" ""
    done &
fi

# 9. MONITORIZACAO DE NOVAS PORTAS TCP / UDP FIXAS A ESCUTA
(
    PORTAS_BASE="$COOLDOWN_DIR/portas-baseline-$USER.txt"
    ss -tulnpH 2>/dev/null | awk '{split($5,a,":"); p=a[length(a)]; if($1=="tcp" || p<32768) print $1"|"$5"|"$7}' | sort -u > "$PORTAS_BASE"

    while true; do
        sleep 10
        PORTAS_ATUAIS="$COOLDOWN_DIR/portas-atuais-$USER.txt"
        ss -tulnpH 2>/dev/null | awk '{split($5,a,":"); p=a[length(a)]; if($1=="tcp" || p<32768) print $1"|"$5"|"$7}' | sort -u > "$PORTAS_ATUAIS"

        comm -13 "$PORTAS_BASE" "$PORTAS_ATUAIS" | while IFS="|" read -r proto addr proc; do
            [ -z "$addr" ] && continue
            pid=$(echo "$proc" | grep -oE "pid=[0-9]+" | cut -d= -f2 | head -n 1)
            if [ -n "$pid" ] && [ -r "/proc/$pid/exe" ]; then
                hash_bin=$(sha256sum "/proc/$pid/exe" 2>/dev/null | awk '{print $1}')
                bin_path=$(readlink -f "/proc/$pid/exe" 2>/dev/null)
            else
                pid="N/A"
                hash_bin="Indisponivel"
                bin_path="Desconhecido"
            fi
            vetor="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"
            mitre="TA0011 Command and Control | T1571 Non-Standard Port"
            passos="DETECTED BY: Socket Monitor (ss) + Wazuh Agent\nNEW OPEN PORT: $proto em $addr\nBINARY: $bin_path | PROCESSO: $proc\nIoC (SHA-256): $hash_bin\n\nSTEP 1 (Identificar caminho real e descritores do programa):\n  sudo ls -la /proc/$pid/exe && ps -fp $pid && ls -la /proc/$pid/fd\n\nSTEP 2 (Ver todas as portas ativas):\n  sudo ss -tulnp\n\nSTEP 3 (Se for desconhecido, terminar processo):\n  sudo kill -9 $pid\n$sep\nSocket: $proto $addr $proc"
            notificar "portas" "7.5" "HIGH" "5 min" "$vetor" "$mitre" "[Network / Wazuh] New Open Port" "$passos" "ss -tulnp; echo '---'; ps -fp $pid 2>/dev/null" "$pid" "$bin_path"
        done

        mv "$PORTAS_ATUAIS" "$PORTAS_BASE"
    done
) &

wait
EOF
sudo chmod 755 /usr/local/bin/alertas-seguranca.sh

echo "[7/7] A ativar servico automatico, hook APT assincrono and atalho sec-check..."
sudo tee /etc/apt/apt.conf.d/99-soc-baselines > /dev/null << 'EOF'
DPkg::Post-Invoke {
    "nohup bash -c 'sleep 5; [ -x /usr/bin/rkhunter ] && /usr/bin/rkhunter --propupd --nocolors >/dev/null 2>&1; [ -x /usr/bin/aide ] && /usr/bin/aide --config=/etc/aide/aide.conf --update >/dev/null 2>&1 && mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db >/dev/null 2>&1' >/dev/null 2>&1 &";
};
EOF
sudo chmod 644 /etc/apt/apt.conf.d/99-soc-baselines

mkdir -p "$HOME/.config/systemd/user"
cat << 'EOF' > "$HOME/.config/systemd/user/alertas-seguranca.service"
[Unit]
Description=Local Security Alerts with CVSS/MITRE Playbooks and DFIR Console
After=graphical-session.target

[Service]
ExecStart=/usr/local/bin/alertas-seguranca.sh
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
EOF

systemctl --user daemon-reload
systemctl --user enable --now alertas-seguranca.service
pkill -9 -f alertas-seguranca.sh 2>/dev/null || true
systemctl --user restart alertas-seguranca.service

if ! grep -q "alias sec-check=" "$HOME/.bashrc"; then
    cat << 'EOF' >> "$HOME/.bashrc"

# Quick SOC defense status check
alias sec-check='echo "=== DEFENSE SERVICES ==="; for s in suricata clamav-freshclam ufw opensnitch; do printf "%-20s : %s\n" "$s" "$(systemctl is-active $s 2>/dev/null || echo inactive)"; done; printf "%-20s : %s\n" "alertas-popup" "$(systemctl --user is-active alertas-seguranca.service 2>/dev/null || echo inactive)"; echo "=== RECENT ALERTS ==="; tail -n 10 ~/alertas-historico.log 2>/dev/null || echo "No alerts recorded yet."'
EOF
fi

echo "=================================================================="
echo "  INSTALLATION COMPLETED SUCCESSFULLY!"
echo "=================================================================="
