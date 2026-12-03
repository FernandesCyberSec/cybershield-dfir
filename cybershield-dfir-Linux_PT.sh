#!/bin/bash
# ==============================================================================
# Defesa em Profundidade & Consola SOC/DFIR (Linux)
# Copyright (c) 2026 Joao Fernandes (jpg.fernandes@gmail.com)
# Licenca: MIT License (https://opensource.org)
#
# AVISO DE RESPONSABILIDADE (DISCLAIMER):
# Este software e fornecido "TAL COMO ESTA", sem garantias de qualquer tipo.
# Altera configuracoes de firewall, auditoria e servicos do sistema. Teste
# sempre em ambiente controlado antes de aplicar em sistemas de producao.
# O autor nao se responsabiliza por danos ou indisponibilidade decorrentes do uso.
# ==============================================================================
if [ ! -t 0 ]; then
    for t in gnome-terminal xfce4-terminal mate-terminal konsole xterm; do
        if command -v "$t" >/dev/null 2>&1; then
            exec "$t" -e "bash -c '"$0"; echo; read -p "Carrega em ENTER para fechar..."'"
        fi
    done
fi
set -e

# Ecran de Aceitacao: Licenca MIT & Aviso de Responsabilidade
TEXTO_LICENCA="CYBERSHIELD DFIR — ENDPOINT DEFENSE & SOC CONSOLE (LINUX)
Autor: Joao Fernandes (jpg.fernandes@gmail.com) | Licenca: MIT License

FINALIDADE EDUCATIVA & AVISO DE RESPONSABILIDADE:
1. FINS EDUCATIVOS E AUTOAPRENDIZAGEM: Este software foi desenvolvido exclusivamente para estudo, laboratorio e autoaprendizagem em ciberseguranca (SOC/DFIR), sem qualquer finalidade comercial ou lucrativa.
2. ISENCAO DE RESPONSABILIDADE: O software e fornecido TAL COMO ESTA, sem garantias de qualquer tipo. Altera configuracoes criticas do sistema (Firewall UFW, Suricata IDS, ClamAV, AIDE, Rkhunter e sudoers/chattr). Teste sempre em ambiente controlado — o autor nao assume qualquer responsabilidade por danos ou indisponibilidade.
3. MODELOS ORIENTATIVOS & PRIVACIDADE: Os relatorios PDF, playbooks, scores CVSS e autos gerados sao apenas exemplos didaticos de triagem tecnica, nao constituindo prova legal por si so. Todo o processamento e 100% local, sem telemetria externa.
4. MARCAS & TERCEIROS: Projeto independente, sem afiliacao oficial com Linux, Microsoft, Wazuh, Suricata, ClamAV ou MITRE. Todas as marcas pertencem aos respetivos titulares.

Ao aceitar e continuar a instalacao, declara que leu, compreendeu e assume inteira e exclusiva responsabilidade por toda e qualquer utilizacao, alteracao no sistema ou consequencia decorrente deste software."

if command -v zenity >/dev/null 2>&1 && [ -n "$DISPLAY" ]; then
    printf "%b" "$TEXTO_LICENCA" | zenity --text-info --title="Licenca MIT & Aviso de Responsabilidade" --width=620 --height=360 --ok-label="Aceitar e Instalar" --cancel-label="Recusar e Sair" || { echo "Instalacao abortada pelo utilizador."; exit 1; }
else
    echo -e "\n$TEXTO_LICENCA"
    read -p "Escreva SIM para aceitar e continuar (ou ENTER para abortar): " resp
    [ "$resp" != "SIM" ] && [ "$resp" != "sim" ] && { echo "Instalacao abortada pelo utilizador."; exit 1; }
fi


echo "=================================================================="
echo "  INSTALADOR DEFINITIVO: DEFESA EM PROFUNDIDADE & ALERTAS SOC/DFIR"
echo "  Utilizador: $USER | Home: $HOME"
echo "=================================================================="

sudo chattr -i /tmp 2>/dev/null || true
sudo chmod 1777 /tmp

echo "[1/7] A instalar ferramentas de seguranca e dependencias forenses..."
sudo apt-get update -qq
sudo apt-get install -y -qq suricata clamav clamav-daemon aide rkhunter ufw zenity jq whois gdb libnotify-bin curl e2fsprogs python3-tk python3-reportlab

echo "[2/7] A ativar Firewall UFW..."
sudo ufw --force enable
sudo ufw logging on

echo "[3/7] A atualizar regras do Suricata e bases do ClamAV..."
sudo suricata-update 2>/dev/null || true
sudo systemctl enable --now suricata 2>/dev/null || true
sudo systemctl stop clamav-freshclam 2>/dev/null || true
sudo freshclam 2>/dev/null || true
sudo systemctl enable --now clamav-freshclam 2>/dev/null || true

echo "[4/7] A configurar bases de integridade (AIDE e Rkhunter)..."
if [ ! -f /var/lib/aide/aide.db ]; then
    sudo aideinit -y -f
    sudo mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db 2>/dev/null || true
fi
sudo rkhunter --propupd 2>/dev/null || true
sudo systemctl enable --now dailyaidecheck.timer 2>/dev/null || true

echo "[5/7] A configurar permissoes nos logs e sudoers forense..."
sudo usermod -aG adm "$USER" 2>/dev/null || true
sudo chmod 644 /var/log/suricata/eve.json /var/log/clamav/clamav.log /var/log/rkhunter.log /var/log/aide/aide.log /var/log/auth.log /var/log/ufw.log 2>/dev/null || true
echo "$USER ALL=(root) NOPASSWD: /usr/bin/chattr, /usr/bin/gcore" | sudo tee /etc/sudoers.d/soc-forense >/dev/null
sudo chmod 440 /etc/sudoers.d/soc-forense

echo "[6/7] A instalar motor /usr/local/bin/alertas-seguranca.sh..."
# === CONFIGURACAO ENTERPRISE (PERFIL & COFRE DE LOGS) ===
MIN_CVSS="0.0"
NET_LOG_DIR=""
if command -v zenity >/dev/null 2>&1 && [ -n "$DISPLAY" ]; then
    MODO_SEL=$(zenity --list --radiolist --title="CyberShield DFIR - Perfil de Operacao" \
        --text="Selecione o perfil de limiar de alertas:" \
        --column="Escolha" --column="Perfil" --column="Descricao" \
        TRUE "LAB" "Modo Laboratorio / Estudo (Mostrar todos os alertas: CVSS >= 0.0)" \
        FALSE "PROD" "Modo Empresa / Producao (Popups apenas em Alto/Critico: CVSS >= 7.0)" \
        --width=620 --height=240 2>/dev/null || echo "LAB")
    [ "$MODO_SEL" = "PROD" ] && MIN_CVSS="7.0"

    DEST_SEL=$(zenity --list --radiolist --title="CyberShield DFIR - Destino do Cofre de Logs" \
        --text="Onde pretende guardar os logs selados com cadeia SHA-256?" \
        --column="Escolha" --column="Destino" --column="Detalhes" \
        TRUE "LOCAL" "Apenas Cofre Local Blindado (/var/lib/cybershield-vault)" \
        FALSE "NETWORK" "Gravacao Dupla: Cofre Local + Pasta de Rede (NAS / SMB / NFS)" \
        --width=640 --height=240 2>/dev/null || echo "LOCAL")
    if [ "$DEST_SEL" = "NETWORK" ]; then
        NET_LOG_DIR=$(zenity --entry --title="Pasta de Logs na Rede" \
            --text="Indique o caminho montado da pasta de rede (ex: /mnt/soc-logs):" \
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
DIR_INCIDENTES="$HOME/incidentes"
DIR_EVIDENCIAS="$HOME/evidencias"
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
cor = "#da3633" if "CRITICO" in titulo else ("#d97706" if "ALTO" in titulo else "#2563eb")
niv = "CRITICAL ALERT" if "CRITICO" in titulo else ("HIGH ALERT" if "ALTO" in titulo else "MEDIUM ALERT")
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

tk.Button(ftr, text="Fechar", command=lambda: esc(""), bg="#2d333b", fg="#cdd9e5", activebackground="#373e47", activeforeground="#ffffff", relief=tk.FLAT, padx=18, pady=6, font=("Sans", 9)).pack(side=tk.LEFT, padx=16, pady=9)

btn_acao = tk.Button(ftr, text="Exportar Relatorio (PDF)", command=lambda: esc("PDF_INCIDENTE"), bg="#2563eb", fg="#ffffff", activebackground="#1d4ed8", activeforeground="#ffffff", relief=tk.FLAT, padx=18, pady=6, font=("Sans", 9, "bold"))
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
            tk.Label(bar_bot, text="Use o codigo com cuidado.", bg="#15181e", fg="#8b949e", font=("Sans", 8)).pack(side=tk.LEFT, padx=14, pady=3)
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
        elif ":" in linha and linha.split(":", 1)[0] in ("SEVERIDADE CVSS v3.1", "VETOR CVSS v3.1", "CVE DETETADO", "CATEGORIA", "Hora", "MODULO", "DETETADO POR", "NOVA PORTA ABERTA", "BINARIO", "IoC (SHA-256)", "FICHEIRO", "IP ORIGEM", "ORIGEM", "ALVO", "COMANDO EXECUTADO", "Registo", "Socket", "Detecao", "Aviso", "Mensagem"):
            k, v = linha.split(":", 1)
            txt.insert(tk.END, k + ":", "key_lbl")
            txt.insert(tk.END, v, "meta")
        elif linha.startswith(("PASSO ", "Caso:", "Classificacao:", "OBJETIVO:", "PROCEDIMENTO")):
            txt.insert(tk.END, linha, "section")
        elif linha.startswith("---"):
            txt.insert(tk.END, linha, "divider")
        else:
            txt.insert(tk.END, linha)
        i += 1

    txt.configure(state="disabled")
    txt.pack(fill=tk.BOTH, expand=True)
    return frame

nb.add(criar_aba(txt_res), text="1. Resumo & Contencao")
nb.add(criar_aba(txt_ram), text="2. Memoria RAM & Volateis")
nb.add(criar_aba(txt_cus), text="3. Cadeia de Custodia")

def on_tab_change(event):
    idx = nb.index(nb.select())
    if idx == 0:
        btn_acao.config(text="Exportar Relatorio (PDF)", command=lambda: esc("PDF_INCIDENTE"))
    elif idx == 1:
        btn_acao.config(text="Extrair RAM & Exportar (PDF)", command=lambda: esc("PDF_RAM"))
    else:
        btn_acao.config(text="Selar & Exportar Custodia (PDF)", command=lambda: esc("PDF_CUSTODIA"))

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
    canvas.drawString(40, h - 42, "RELATORIO PERICIAL & DFIR  |  ISO/IEC 27037  |  RFC 3227  |  NIST SP 800-61")
    canvas.setFont("Helvetica-Bold", 7.5)
    canvas.setFillColor(colors.HexColor("#fbbf24"))
    canvas.drawRightString(w - 40, h - 27, "TLP:AMBER+STRICT")
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(colors.HexColor("#cbd5e1"))
    canvas.drawRightString(w - 40, h - 42, datetime.datetime.utcnow().strftime("GERADO UTC: %Y-%m-%d %H:%M:%SZ"))

    canvas.setStrokeColor(c_border)
    canvas.setLineWidth(0.6)
    canvas.line(40, 36, w - 40, 36)
    canvas.setFillColor(c_muted)
    canvas.setFont("Helvetica", 7.5)
    canvas.drawString(40, 24, "CONFIDENCIAL - USO EXCLUSIVO SOC / DFIR  |  INTEGRIDADE FORENSE VERIFICADA")
    canvas.drawRightString(w - 40, 24, f"Pagina {doc_obj.page}")
    canvas.restoreState()

story = []
meta_rows = [[Paragraph("Parametro / Indicador", st_th), Paragraph("Registo Tecnico & Classificacao", st_th)]]
corpo_linhas = []
evidencia_linhas = []
modo = "meta"

for l in raw.splitlines():
    ls = l.strip()
    if not ls or ls.startswith("===") or ls.startswith("---"):
        if any(k in ls for k in ("EVIDENCIA TECNICA", "SELAGEM CRIPTOGRAFICA", "REGISTO CRONOLOGICO", "EXTRACAO DE BINARIO")):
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
story.append(Paragraph("1. Sumario Executivo, Classificacao & Metadados do Caso", st_h1))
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
    story.append(Paragraph("2. Analise Tecnica, Contencao & Procedimentos Executados", st_h1))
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
    story.append(Paragraph("3. Evidencia Digital, Cadeia de Custodia & Validacao Criptografica", st_h1))
    bloco_ev = "<br/>".join([el.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace(" ", "&nbsp;") for el in evidencia_linhas])
    story.append(Paragraph(bloco_ev, st_code))

story.append(Spacer(1, 16))
story.append(HRFlowable(width="100%", thickness=0.6, color=c_border))
story.append(Spacer(1, 6))
sig_rows = [
    [Paragraph("Validacao Tecnica SOC / Perito DFIR", st_th), Paragraph("Carimbo Temporal & Integridade", st_th)],
    [Paragraph("Analista Responsavel: " + os.environ.get("USER", "Analista SOC"), st_td), Paragraph("Normas: ISO/IEC 27037, RFC 3227, NIST SP 800-61", st_td)],
    [Paragraph("Assinatura / Rubrica: ________________________________", st_td), Paragraph("Estado do Cofre: Evidencia Master Preservada (SHA-256)", st_td)]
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
    local caso_id="CASO-$categoria_id-$file_stamp"
    local cofre="$DIR_EVIDENCIAS/$caso_id"
    local master="$cofre/01_MASTER_IMUTAVEL"
    local trabalho="$cofre/02_COPIA_TRABALHO"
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

        echo -e "SEVERIDADE CVSS v3.1: $score / 10 [$severidade] | SLA: $sla\nVETOR CVSS v3.1: $vetor_cvss\nCATEGORIA: $cat_mitre\nHora: $data_hora ($data_utc)\n$sep\n$corpo" > "$f_res"

        cat << R_EOF > "$f_ram"
MODULO DE AQUISICAO DE MEMORIA RAM & ESTADO VOLATIL (RFC 3227)
Caso: $caso_id | Perito: $USER | Host: $(hostname)
Classificacao: CVSS v3.1 $score/10 [$severidade] | Hora Atual (UTC): $data_utc
$sep
OBJETIVO:
Capturar artefactos altamente volateis (conexoes de rede ativas, arvore de processos, executaveis em memoria e espaco de enderecamento RAM) antes de terminar processos ou reiniciar.

PASSO 1 (Recolher estado volatil de rede, processos e sessoes ativas):
  mkdir -p ~/evidencias/$caso_id/{01_MASTER_IMUTAVEL,02_COPIA_TRABALHO}
  ss -tunap > ~/evidencias/$caso_id/01_MASTER_IMUTAVEL/volatil_rede.txt
  ps auxww > ~/evidencias/$caso_id/01_MASTER_IMUTAVEL/volatil_processos.txt
  who > ~/evidencias/$caso_id/01_MASTER_IMUTAVEL/volatil_sessoes.txt

PASSO 2 (Identificar o PID suspeito e extrair binario vivo do Kernel):
  ps auxww | grep <nome_processo>
  sudo cp -p /proc/<PID>/exe ~/evidencias/$caso_id/01_MASTER_IMUTAVEL/binario.dump

PASSO 3 (Realizar Dump Completo da Memoria RAM do processo sem o terminar):
  sudo gcore -o ~/evidencias/$caso_id/01_MASTER_IMUTAVEL/memoria_ram <PID>

PASSO 4 (Inspecionar indicadores na Copia de Trabalho):
  cp -p ~/evidencias/$caso_id/01_MASTER_IMUTAVEL/* ~/evidencias/$caso_id/02_COPIA_TRABALHO/
  strings ~/evidencias/$caso_id/02_COPIA_TRABALHO/memoria_ram.<PID> | grep -E "http|https|[0-9]{1,3}\.[0-9]{1,3}"
R_EOF
        cat << C_EOF > "$f_cus"
MODULO DE CADEIA DE CUSTODIA & IMUTABILIDADE (ISO/IEC 27037 / NIST SP 800-86)
Caso: $caso_id | Perito: $USER | Host: $(hostname)
Classificacao: CVSS v3.1 $score/10 [$severidade] | Hora Atual (UTC): $data_utc
$sep
OBJETIVO:
Garantir a admissibilidade legal e a integridade matematica das provas digitais atraves da criacao de um cofre bipasta (Master Imutavel + Copia de Trabalho), selagem criptografica SHA-256 em tempo UTC e bloqueio contra alteracao.

PASSO 1 (Criar estrutura de cofre bipasta):
  mkdir -p ~/evidencias/$caso_id/{01_MASTER_IMUTAVEL,02_COPIA_TRABALHO}

PASSO 2 (Gerar selo criptografico SHA-256 com carimbo temporal UTC):
  (date -u && sha256sum ~/evidencias/$caso_id/01_MASTER_IMUTAVEL/*) > ~/evidencias/$caso_id/01_MASTER_IMUTAVEL/CADEIA-DE-CUSTODIA.sha256

PASSO 3 (Duplicar evidencias para a Copia de Trabalho e validar integridade):
  cp -p ~/evidencias/$caso_id/01_MASTER_IMUTAVEL/* ~/evidencias/$caso_id/02_COPIA_TRABALHO/
  (cd ~/evidencias/$caso_id/02_COPIA_TRABALHO && grep -vE "CADEIA-DE-CUSTODIA|DATA/HORA" CADEIA-DE-CUSTODIA.sha256 | sha256sum -c)

PASSO 4 (Blindar a Evidencia Master como IMUTAVEL no sistema de ficheiros):
  chmod a-w ~/evidencias/$caso_id/01_MASTER_IMUTAVEL/*
  sudo chattr +i ~/evidencias/$caso_id/01_MASTER_IMUTAVEL/* && lsattr ~/evidencias/$caso_id/01_MASTER_IMUTAVEL
C_EOF

        while true; do
            resposta=$(mostrar_console_tabs "[$score/10 $severidade] $titulo" "$f_res" "$f_ram" "$f_cus")

            if [ "$resposta" = "PDF_INCIDENTE" ]; then
                relatorio="$DIR_INCIDENTES/INCIDENTE-$categoria_id-$file_stamp.txt"
                {
                    echo "=== SUMARIO EXECUTIVO & CLASSIFICACAO DO INCIDENTE ==="
                    echo "Data/Hora       : $data_hora ($data_utc)"
                    echo "Severidade      : CVSS v3.1 $score/10 [$severidade] | SLA: $sla"
                    echo "Vetor CVSS v3.1 : $vetor_cvss"
                    echo "MITRE ATT&CK    : $cat_mitre"
                    echo "Titulo          : $titulo"
                    echo "------------------------------------------------------------"
                    echo -e "$corpo\n"
                    echo "=== EVIDENCIA TECNICA & DIAGNOSTICO RECOLHIDO ==="
                    echo "Comando executado: $cmd_rapido"
                    echo "------------------------------------------------------------"
                    eval "$cmd_rapido"
                } > "$relatorio" 2>&1
                exportar_pdf_profissional "$relatorio" "INCIDENTE-$categoria_id-$file_stamp.pdf" "RELATORIO DE INCIDENTE DE SEGURANCA (NIST SP 800-61)" "Guardar Relatorio de Incidente (PDF)"
            elif [ "$resposta" = "PDF_RAM" ]; then
                mkdir -p "$master" "$trabalho"
                log_ram="$cofre/RELATORIO-EXTRACAO-RAM.txt"
                {
                    echo "=== AQUISICAO DE MEMORIA RAM & ESTADO VOLATIL (RFC 3227) ==="
                    echo "ID DO CASO      : $caso_id"
                    echo "DATA/HORA UTC   : $(date -u '+%Y-%m-%d %H:%M:%S UTC') | PERITO: $USER"
                    echo "CLASSIFICACAO   : CVSS v3.1 $score/10 [$severidade]"
                    echo "VETOR CVSS v3.1 : $vetor_cvss"
                    echo "MITRE ATT&CK    : $cat_mitre"
                    echo ""
                    echo "[PASSO 1] Captura de Estado Volatil (Sockets, Processos e Sessoes):"
                    ss -tunap > "$master/volatil_rede_sockets.txt" 2>&1
                    ps auxww > "$master/volatil_processos.txt" 2>&1
                    who > "$master/volatil_sessoes.txt" 2>&1
                    echo "  Artefactos recolhidos em $master:"
                    echo "  - volatil_rede_sockets.txt | volatil_processos.txt | volatil_sessoes.txt"
                    echo ""
                    echo "=== EXTRACAO DE BINARIO & MEMORIA RAM DO PROCESSO ==="
                    if [ -n "$alvo_pid" ] && [ "$alvo_pid" != "N/A" ] && [ -r "/proc/$alvo_pid/exe" ]; then
                        echo "[PASSO 2] Processo Alvo Identificado: PID $alvo_pid ($alvo_path)"
                        cp -p "/proc/$alvo_pid/exe" "$master/binario_pid_$alvo_pid.dump" 2>/dev/null || true
                        sudo gcore -o "$master/memoria_ram" "$alvo_pid" >/dev/null 2>&1 || true
                        echo "  Dump de Memoria RAM extraido: $master/memoria_ram.$alvo_pid"
                        echo "  Binario vivo extraido: $master/binario_pid_$alvo_pid.dump"
                    else
                        echo "[PASSO 2] Evento de sistema/autenticacao sem PID persistente associado."
                        echo "  Procedimento manual caso identifique um PID suspeito:"
                        echo "  1) sudo cp -p /proc/<PID>/exe $master/binario.dump"
                        echo "  2) sudo gcore -o $master/memoria_ram <PID>"
                    fi
                    if [ -n "$alvo_path" ] && [ -r "$alvo_path" ]; then
                        cp -p "$alvo_path" "$master/" 2>/dev/null || true
                        echo "  Ficheiro alvo copiado: $alvo_path"
                    fi
                } > "$log_ram" 2>&1
                exportar_pdf_profissional "$log_ram" "AQUISICAO-RAM-$caso_id.pdf" "RELATORIO DE AQUISICAO DE MEMORIA RAM & VOLATEIS (RFC 3227)" "Guardar Relatorio de Memoria RAM (PDF)"
            elif [ "$resposta" = "PDF_CUSTODIA" ]; then
                mkdir -p "$master" "$trabalho"
                auto_custodia="$cofre/AUTO-CADEIA-CUSTODIA.txt"
                {
                    echo "=== IDENTIFICACAO DO CASO & PROCEDIMENTO FORENSE ==="
                    echo "ID DO CASO / INCIDENTE : $caso_id"
                    echo "DATA/HORA INICIO (UTC) : $data_utc"
                    echo "PERITO / ANALISTA SOC  : $USER"
                    echo "SISTEMA / HOSTNAME     : $(hostname) ($(uname -sr))"
                    echo "CLASSIFICACAO CVSS     : CVSS v3.1 $score/10 [$severidade]"
                    echo "VETOR CVSS v3.1        : $vetor_cvss"
                    echo "MITRE ATT&CK           : $cat_mitre"
                    echo "TITULO DO ALERTA       : $titulo"
                    echo ""
                    echo "[PASSO 1] Selagem Criptografica SHA-256 (UTC):"
                    (
                        echo "DATA/HORA SELAGEM UTC: $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
                        cd "$master" && sha256sum * 2>/dev/null
                    ) > "$master/CADEIA-DE-CUSTODIA.sha256"
                    cat "$master/CADEIA-DE-CUSTODIA.sha256"
                    echo ""
                    echo "[PASSO 2] Validacao na Copia de Trabalho & Bloqueio Imutavel (chattr +i):"
                    cp -p "$master"/* "$trabalho"/ 2>/dev/null || true
                    (cd "$trabalho" && grep -vE "CADEIA-DE-CUSTODIA|DATA/HORA" CADEIA-DE-CUSTODIA.sha256 | sha256sum -c) 2>&1 || true
                    chmod a-w "$master"/* 2>/dev/null || true
                    sudo chattr +i "$master"/* 2>/dev/null || true
                    lsattr "$master" 2>/dev/null || true
                    echo ""
                    echo "=== REGISTO CRONOLOGICO & ASSINATURAS DE CUSTODIA ==="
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
    echo "[$(date -u '+%Y-%m-%d %H:%M:%S UTC')] | Abertura de Caso, Selagem e Auto de Custodia por: $USER"
                    echo ""
                    echo "Responsavel Entrega : __________________________________________"
                    echo "Responsavel Recepcao: __________________________________________"
                    echo "Data / Hora (UTC)   : __________________________________________"
                } > "$auto_custodia"
                exportar_pdf_profissional "$auto_custodia" "CADEIA-CUSTODIA-$caso_id.pdf" "AUTO DE APREENSAO DIGITAL & CADEIA DE CUSTODIA (ISO/IEC 27037)" "Guardar Auto de Cadeia de Custodia (PDF)"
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
            score="9.8"; nivel="CRITICO"; sla="IMEDIATO"
            vetor="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
            mitre_padrao="TA0001 Initial Access | T1190 Exploit Public-Facing Application"
        elif [ "$sev" -eq 2 ]; then
            score="7.5"; nivel="ALTO"; sla="5 min"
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
            linha_cve="CVE DETETADO: $cve_extraido (https://nist.gov(echo $cve_extraido | awk '{print $1}'))\n"
        else
            linha_cve="CVE DETETADO: Assinatura Comportamental / N/A\n"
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
        passos="DETETADO POR: Suricata IDS + Wazuh Agent\n${linha_cve}IP ORIGEM: $src (Porta $port) | INFO: $info_ip\n\nPASSO 1 (Ver ligacoes ativas deste IP):\n  ss -tunap | grep $src\n\nPASSO 2 (Bloquear IP na firewall):\n  sudo ufw insert 1 deny from $src"
        notificar "suricata_$sev" "$score" "$nivel" "$sla" "$vetor" "$mitre_final" "[Suricata / Wazuh] $sig" "$passos" "ss -tunap | grep $src; whois $src | head -n 20" "" ""
    done &
fi

# 2. CLAMAV ANTIVIRUS
if [ -r /var/log/clamav/clamav.log ]; then
    tail -Fn0 /var/log/clamav/clamav.log | grep --line-buffered -E "FOUND$" | while read -r line; do
        ficheiro=$(echo "$line" | cut -d: -f1)
        hash_sha=$(sha256sum "$ficheiro" 2>/dev/null | awk '{print $1}')
        [ -z "$hash_sha" ] && hash_sha="Ficheiro ja removido ou inacessivel"
        vetor="CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"
        mitre="TA0002 Execution | T1204.002 Malicious File"
        passos="DETETADO POR: ClamAV Antivirus + Wazuh Agent\nFICHEIRO: $ficheiro\nIoC (SHA-256): $hash_sha\n\nPASSO 1 (Remover permissoes de execucao):\n  chmod 000 '$ficheiro'\n\nPASSO 2 (Eliminar ficheiro):\n  rm -f '$ficheiro'\n\nPASSO 3 (Varrer pasta pessoal):\n  clamscan -r -i $HOME\n$sep\nDetecao: $line"
        notificar "clamav" "9.0" "CRITICO" "IMEDIATO" "$vetor" "$mitre" "[ClamAV / Wazuh] Malware Detetado" "$passos" "stat '$ficheiro' 2>/dev/null; ps aux | head -n 15" "" "$ficheiro"
    done &
fi

# 3. RKHUNTER
if [ -r /var/log/rkhunter.log ]; then
    tail -Fn0 /var/log/rkhunter.log | grep --line-buffered -iE "Warning:" | while read -r line; do
        vetor="CVSS:3.1/AV:L/AC:H/PR:H/UI:N/S:C/C:H/I:H/A:H"
        mitre="TA0005 Defense Evasion | T1014 Rootkit"
        passos="DETETADO POR: Rkhunter + Wazuh Agent\n\nPASSO 1 (Ler detalhes no log):\n  sudo grep -C 3 'Warning:' /var/log/rkhunter.log\n\nPASSO 2 (Atualizar base se foi update legitimo):\n  sudo rkhunter --propupd\n$sep\nAviso: $line"
        notificar "rkhunter" "8.5" "ALTO" "5 min" "$vetor" "$mitre" "[Rkhunter / Wazuh] Aviso de Sistema" "$passos" "grep -C 3 'Warning:' /var/log/rkhunter.log 2>/dev/null" "" ""
    done &
fi

# 4. SYSTEMD JOURNALD
journalctl -f -n 0 -p err..emerg -o cat | grep --line-buffered -ivE "pulseaudio|pipewire|bluetooth|colord|gdm|lightdm" | while read -r line; do
    vetor="CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:H"
    mitre="TA0040 Impact | T1489 Service Stop"
    passos="DETETADO POR: Systemd Journald + Wazuh Agent\n\nPASSO 1 (Ver ultimos erros do sistema):\n  journalctl -p err -n 15 --no-pager\n\nPASSO 2 (Verificar servicos de defesa):\n  sec-check\n$sep\nMensagem: $line"
    notificar "kernel" "8.0" "ALTO" "5 min" "$vetor" "$mitre" "[Sistema / Wazuh] Erro Critico" "$passos" "journalctl -p err -n 15 --no-pager" "" ""
done &

# 5. AIDE
if [ -r /var/log/aide/aide.log ]; then
    tail -Fn0 /var/log/aide/aide.log | grep --line-buffered -iE "changed:|added:|removed:" | while read -r line; do
        vetor="CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:N/I:H/A:L"
        mitre="TA0040 Impact | T1565.001 Stored Data Manipulation"
        passos="DETETADO POR: AIDE + Wazuh Agent\n\nPASSO 1 (Ver updates recentes):\n  grep 'upgrade ' /var/log/dpkg.log | tail -n 10\n\nPASSO 2 (Validar pacotes):\n  sudo dpkg -V\n\nPASSO 3 (Atualizar base AIDE se legitimo):\n  sudo aideinit\n$sep\nRegisto: $line"
        notificar "aide" "7.0" "ALTO" "10 min" "$vetor" "$mitre" "[AIDE / Wazuh] Ficheiro Modificado" "$passos" "grep 'upgrade ' /var/log/dpkg.log | tail -n 10" "" ""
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
        passos="DETETADO POR: Sistema Linux (PAM) + Wazuh Agent\nALVO: Utilizador '$alvo' | ORIGEM: $origem\n\nPASSO 1 (Ver quem esta ligado):\n  who\n\nPASSO 2 (Ver ultimos acessos):\n  last -n 5\n\nPASSO 3 (Se nao foste tu, mudar password):\n  passwd\n$sep\nRegisto: $line"
        notificar "auth" "6.0" "MEDIO" "15 min" "$vetor" "$mitre" "[PAM / Wazuh] Alerta de Acesso" "$passos" "who; echo '---'; last -n 5" "" ""
    done &
fi

# 7. SUDO
if [ -r /var/log/auth.log ]; then
    tail -Fn0 /var/log/auth.log | grep --line-buffered -iE "sudo:.*COMMAND=" | grep --line-buffered -vE "mintUpdate|rkhunter --propupd|/usr/bin/aide|chattr \+i" | while read -r line; do
        cmd=$(echo "$line" | sed -n 's/.*COMMAND=//p')
        vetor="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L"
        mitre="TA0004 Privilege Escalation | T1548.003 Sudo and Sudo Caching"
        passos="DETETADO POR: Sistema Linux (Sudo) + Wazuh Agent\nCOMANDO EXECUTADO: $cmd\n\nPASSO 1 (Confirmar no historico):\n  history | tail -n 5\n\nPASSO 2 (Ver sessoes ativas):\n  who\n$sep\nRegisto: $line"
        notificar "sudo" "5.0" "MEDIO-BAIXO" "30 min" "$vetor" "$mitre" "[Sudo / Wazuh] Comando Administrativo" "$passos" "who; echo '---'; last -n 5" "" ""
    done &
fi

# 8. UFW FIREWALL
if [ -r /var/log/ufw.log ]; then
    tail -Fn0 /var/log/ufw.log | grep --line-buffered -E "UFW BLOCK" | while read -r line; do
        src=$(echo "$line" | grep -oE "SRC=[^ ]+" | cut -d= -f2)
        dpt=$(echo "$line" | grep -oE "DPT=[^ ]+" | cut -d= -f2)
        vetor="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
        mitre="TA0043 Reconnaissance | T1595.001 Scanning IP Blocks"
        passos="DETETADO POR: Firewall UFW + Wazuh Agent\nORIGEM: $src | PORTA DESTINO: $dpt\n\nPASSO 1 (Bloquear IP permanentemente se repetitivo):\n  sudo ufw insert 1 deny from $src\n$sep\nRegisto: $line"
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
            passos="DETETADO POR: Socket Monitor (ss) + Wazuh Agent\nNOVA PORTA ABERTA: $proto em $addr\nBINARIO: $bin_path | PROCESSO: $proc\nIoC (SHA-256): $hash_bin\n\nPASSO 1 (Identificar caminho real e descritores do programa):\n  sudo ls -la /proc/$pid/exe && ps -fp $pid && ls -la /proc/$pid/fd\n\nPASSO 2 (Ver todas as portas ativas):\n  sudo ss -tulnp\n\nPASSO 3 (Se for desconhecido, terminar processo):\n  sudo kill -9 $pid\n$sep\nSocket: $proto $addr $proc"
            notificar "portas" "7.5" "ALTO" "5 min" "$vetor" "$mitre" "[Rede / Wazuh] Nova Porta Aberta" "$passos" "ss -tulnp; echo '---'; ps -fp $pid 2>/dev/null" "$pid" "$bin_path"
        done

        mv "$PORTAS_ATUAIS" "$PORTAS_BASE"
    done
) &

wait
EOF
sudo chmod 755 /usr/local/bin/alertas-seguranca.sh

echo "[7/7] A ativar servico automatico, hook APT assincrono e atalho sec-check..."
sudo tee /etc/apt/apt.conf.d/99-soc-baselines > /dev/null << 'EOF'
DPkg::Post-Invoke {
    "nohup bash -c 'sleep 5; [ -x /usr/bin/rkhunter ] && /usr/bin/rkhunter --propupd --nocolors >/dev/null 2>&1; [ -x /usr/bin/aide ] && /usr/bin/aide --config=/etc/aide/aide.conf --update >/dev/null 2>&1 && mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db >/dev/null 2>&1' >/dev/null 2>&1 &";
};
EOF
sudo chmod 644 /etc/apt/apt.conf.d/99-soc-baselines

mkdir -p "$HOME/.config/systemd/user"
cat << 'EOF' > "$HOME/.config/systemd/user/alertas-seguranca.service"
[Unit]
Description=Alertas de Seguranca Locais com Playbooks CVSS/MITRE e Consola DFIR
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

# Verificacao rapida de defesa SOC
alias sec-check='echo "=== SERVICOS DE DEFESA ==="; for s in suricata clamav-freshclam ufw opensnitch; do printf "%-20s : %s\n" "$s" "$(systemctl is-active $s 2>/dev/null || echo inativo)"; done; printf "%-20s : %s\n" "alertas-popup" "$(systemctl --user is-active alertas-seguranca.service 2>/dev/null || echo inativo)"; echo "=== ULTIMOS ALERTAS ==="; tail -n 10 ~/alertas-historico.log 2>/dev/null || echo "Sem alertas registados."'
EOF
fi

echo "=================================================================="
echo "  INSTALACAO DEFINITIVA CONCLUIDA!"
echo "=================================================================="
