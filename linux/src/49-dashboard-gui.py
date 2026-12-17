

# --------------------------------------------------------------------------- dashboard (GUI)

DASH_TEXT = {
    "EN": {"title": "CyberShield DFIR — Dashboard", "refresh": "Refresh", "quick": "Integrity scan", "full": "Full integrity scan",
           "doctor": "Self-check (root)", "status": "Sensor status (click a light for details)",
           "top": "Most severe detections", "show": "Show", "last": "of the last", "hours": "h",
           "cols": ("Score", "Severity", "Time (UTC)", "Rule", "×N", "State", "Title"),
           "acts": "Activities (detections on this machine with ≤ 30 min between them)",
           "acols": ("Activity", "From (UTC)", "To", "Detections", "Techniques", "Max"),
           "export": "Export ATT&CK layer…", "learn": "Learn about this rule", "detail": "Details",
           "pick_det": "Select a detection to see its teaching card; double-click to open the triage console.",
           "pick_act": "Select an activity to compare its techniques with known ATT&CK groups and campaigns.",
           "running": "Running the {m} scan as root (an authorisation window may appear)…",
           "noacc": "No access to the detections: ask an administrator to add you to the 'cybershield' group.",
           "notq": "This detection is below the queue threshold, so it has no triage record; showing its teaching card.",
           "none": "No detections in this period.", "updated": "Updated {t}",
           "footer": "MIT License · educational and lab use only · no warranty · ATT&CK matches are hypotheses, not attribution",
           "result": "Scan result", "close": "Close", "saved": "Saved", "reports": "Reports", "glossary": "Glossary", "academy": "Academy", "content": "Content updates",
           "labs": "Lab exercises", "controls": "Control self-assessment", "profile": "Questions only you can answer…",
           "assessing": "Assessing the controls on this computer (a few seconds)…", "save": "Save and assess",
           "privacy": "Privacy scan", "scanning": "Scanning your home folder (read-only)…",
           "risks": "Risk register (text)", "centre": "Risk centre…", "standards": "Standards and frameworks"},
}
DASH_STATUS_COLOURS = {"OK": "#2ea043", "WARN": "#d29922", "FAIL": "#f85149"}
# One dark palette for every window. WCAG 2.2: text at least 4.5:1 against its background (SC 1.4.3), the edges of
# buttons, fields and tabs at least 3:1 (SC 1.4.11, non-text contrast). Checked by the tests, pair by pair.
GUI_PALETTE = {"bg": "#16181d", "card": "#1e2127", "code": "#111317", "bar": "#23272f", "fg": "#e6edf3",
               "muted": "#9ba5b0", "accent": "#1f6feb", "accent_hi": "#388bfd", "button": "#30363d",
               "edge": "#7d8590", "side": "#1b1e24", "tab": "#262b33"}
GUI_TEXT_PAIRS = (("fg", "bg"), ("fg", "card"), ("fg", "code"), ("fg", "bar"), ("fg", "button"), ("fg", "side"),
                  ("fg", "tab"), ("muted", "bg"), ("muted", "card"), ("muted", "side"), ("muted", "tab"),
                  ("#ffffff", "accent"))
GUI_EDGE_PAIRS = (("edge", "bg"), ("edge", "card"), ("edge", "side"), ("accent_hi", "bg"))
GUI_MIN_FONT = 9                        # points: nothing on screen smaller


def gui_contrast(a, b):
    """WCAG 2.x contrast ratio of two #rrggbb colours (or palette names)."""
    def lum(h):
        h = GUI_PALETTE.get(h, h).lstrip("#")
        c = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
        c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
        return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]
    la, lb = lum(a), lum(b)
    return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)


def apply_gui_theme(root, ttk):
    """Every ttk widget (tabs, drop-down boxes, fields, check boxes, tables, scroll bars) in the dark palette, so no
    window falls back to the system's light theme with grey on grey."""
    P = GUI_PALETTE
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except Exception:  # noqa: BLE001 - a Tk without clam keeps its default
        pass
    font = ("Sans", GUI_MIN_FONT)
    style.configure(".", background=P["bg"], foreground=P["fg"], fieldbackground=P["card"], bordercolor=P["edge"],
                    lightcolor=P["card"], darkcolor=P["card"], troughcolor=P["code"], selectbackground=P["accent"],
                    selectforeground="#ffffff", insertcolor=P["fg"], font=font)
    style.configure("TNotebook", background=P["bg"], borderwidth=0, tabmargins=[0, 4, 0, 0])
    style.configure("TNotebook.Tab", background=P["tab"], foreground=P["muted"], padding=[12, 6], borderwidth=1,
                    bordercolor=P["edge"], font=("Sans", GUI_MIN_FONT, "bold"))
    style.map("TNotebook.Tab", background=[("selected", P["accent"]), ("active", P["button"])],
              foreground=[("selected", "#ffffff"), ("active", P["fg"])])
    for w in ("TCombobox", "TEntry", "TSpinbox"):
        style.configure(w, fieldbackground=P["card"], background=P["button"], foreground=P["fg"], arrowcolor=P["fg"],
                        bordercolor=P["edge"], insertcolor=P["fg"])
        style.map(w, fieldbackground=[("readonly", P["card"]), ("disabled", P["bg"])],
                  foreground=[("readonly", P["fg"]), ("disabled", P["muted"])],
                  selectbackground=[("readonly", P["card"])], selectforeground=[("readonly", P["fg"])])
    for w in ("TCheckbutton", "TRadiobutton"):
        style.configure(w, background=P["bg"], foreground=P["fg"], indicatorbackground=P["card"], indicatorforeground=P["fg"])
        style.map(w, background=[("active", P["bar"])])
    style.configure("Treeview", background=P["card"], fieldbackground=P["card"], foreground=P["fg"], rowheight=22,
                    bordercolor=P["edge"])
    style.configure("Treeview.Heading", background=P["bar"], foreground=P["fg"], relief="flat",
                    font=("Sans", GUI_MIN_FONT, "bold"))
    style.map("Treeview", background=[("selected", P["accent"])], foreground=[("selected", "#ffffff")])
    style.configure("Vertical.TScrollbar", background=P["button"], troughcolor=P["code"], arrowcolor=P["fg"])
    style.configure("Horizontal.TScrollbar", background=P["button"], troughcolor=P["code"], arrowcolor=P["fg"])
    for opt, val in (("*TCombobox*Listbox.background", P["card"]), ("*TCombobox*Listbox.foreground", P["fg"]),
                     ("*TCombobox*Listbox.selectBackground", P["accent"]), ("*TCombobox*Listbox.selectForeground", "#ffffff"),
                     ("*Menu.background", P["card"]), ("*Menu.foreground", P["fg"]),
                     ("*Menu.activeBackground", P["accent"]), ("*Menu.activeForeground", "#ffffff")):
        root.option_add(opt, val)
    return style


def light_name(name):
    """The name a status light shows: short enough never to be cut ('Layer network intrusion detection (Suricata)' ->
    'Suricata', 'Log /var/log/suricata/fast.log' -> 'Log fast.log')."""
    m = re.match(r"^Layer (.*?) \((.+)\)$", name)
    if m:                                         # a product name in brackets ('Suricata'), else the layer's own words
        return m.group(2) if " " not in m.group(2) else m.group(1)
    if name.startswith("Log /"):
        return "Log " + os.path.basename(name)
    return name if len(name) <= 24 else re.sub(r"\s*\(.*\)$", "", name)   # 'Content (rules, playbooks, Academy)' -> 'Content'


def _short_ts(ts):
    """'2026-12-08T13:06:40Z' -> '12-08 13:06:40' (the year is implied in a dashboard)."""
    return str(ts)[5:19].replace("T", " ") if len(str(ts)) >= 19 else str(ts)


def launch_dashboard(cfg=None, refresh_ms=60000, focus_risk=None, focus_host=False):
    """Graphical dashboard for a group member: sensor status, on-demand scans, the most severe detections (aggregated),
    activities with ATT&CK hypotheses and Navigator export, and the teaching card of any rule."""
    cfg = cfg or load_config()
    lang = _lang(cfg)
    t = DASH_TEXT[lang]
    if os.geteuid() == 0 and not os.environ.get("CYBERSHIELD_ALLOW_ROOT_GUI"):
        print("Refusing to run the dashboard as root. Run 'cybershield --dashboard' as your normal user.", file=sys.stderr)
        return 1
    try:
        import threading
        import tkinter as tk
        from tkinter import filedialog, messagebox, ttk
        root = tk.Tk()
    except Exception as e:  # noqa: BLE001 - no tkinter or no display
        print(f"Dashboard unavailable ({e}). In a terminal: cybershield --doctor, --top 10, --actors", file=sys.stderr)
        return 1

    P = GUI_PALETTE
    BG, CARD, CODE, FG, MUTED, ACCENT, BORDER = P["bg"], P["card"], P["code"], P["fg"], P["muted"], P["accent"], P["edge"]
    SIDE = P["side"]
    root.title(t["title"])
    root.geometry(f"1240x{max(560, min(860, root.winfo_screenheight() - 90))}")
    root.minsize(1000, 560)
    root.configure(bg=BG)
    apply_gui_theme(root, ttk)

    def button(parent, text, cmd, primary=False):
        return tk.Button(parent, text=text, command=cmd, bg=ACCENT if primary else P["button"], fg="white", relief="flat",
                         activebackground=P["accent_hi"], activeforeground="white", padx=12, pady=5,
                         font=("Sans", GUI_MIN_FONT, "bold"), cursor="hand2", borderwidth=0, anchor="w",
                         highlightthickness=1, highlightbackground=P["edge"], highlightcolor=P["accent_hi"])

    def label(parent, text, size=9, bold=False, fg=FG, bg=BG):
        return tk.Label(parent, text=text, bg=bg, fg=fg, font=("Sans", max(GUI_MIN_FONT, size), "bold" if bold else "normal"),
                        anchor="w", justify="left")

    def menu_button(text):
        return tk.Menubutton(actions, text=text, bg=P["button"], fg="white", relief="flat", activebackground=P["accent_hi"],
                             activeforeground="white", padx=12, pady=5, font=("Sans", GUI_MIN_FONT, "bold"), cursor="hand2",
                             borderwidth=0, anchor="w", highlightthickness=1, highlightbackground=P["edge"])

    # Header: title, actions
    head = tk.Frame(root, bg=BG)
    head.pack(fill="x", padx=14, pady=(12, 6))
    label(head, t["title"], 14, True).pack(side="left")
    label(head, f"  v{__version__}", 9, fg=MUTED).pack(side="left", pady=(5, 0))
    updated = label(head, "", 8, fg=MUTED)
    updated.pack(side="right", padx=(10, 0))
    # Navigation in a side bar that never depends on the window's width (every function stays visible: Nielsen's
    # 'visibility' and 'recognition rather than recall'; consoles such as Microsoft Defender and Elastic Security do this).
    actions = tk.Frame(root, bg=SIDE, padx=10, pady=8, highlightthickness=1, highlightbackground=BORDER)
    actions.pack(side="left", fill="y", padx=(14, 0), pady=(0, 10))

    # Status lights
    label(root, t["status"], 9, True, fg=MUTED).pack(fill="x", padx=14)
    lights = tk.Frame(root, bg=BG)
    lights.pack(fill="x", padx=14, pady=(4, 2))
    light_detail = label(root, "", 8, fg=MUTED)
    light_detail.pack(fill="x", padx=14, pady=(0, 8))

    panes = tk.PanedWindow(root, orient="horizontal", bg=BG, sashwidth=6, borderwidth=0)
    panes.pack(fill="both", expand=True, padx=14)
    left, right = tk.Frame(panes, bg=BG), tk.Frame(panes, bg=BG)
    panes.add(left, minsize=560, width=660)
    panes.add(right, minsize=460)

    # Left: top N detections
    lhead = tk.Frame(left, bg=BG)
    lhead.pack(fill="x")
    label(lhead, t["top"], 10, True).pack(side="left")
    n_var, h_var = tk.StringVar(value="10"), tk.StringVar(value="24")
    tk.Label(lhead, text=t["hours"], bg=BG, fg=MUTED).pack(side="right")
    hours_box = ttk.Combobox(lhead, textvariable=h_var, width=5, values=("1", "6", "24", "72", "168", "720"))
    hours_box.pack(side="right")
    tk.Label(lhead, text=f" {t['last']} ", bg=BG, fg=MUTED).pack(side="right")
    n_box = tk.Spinbox(lhead, from_=1, to=100, width=4, textvariable=n_var, bg=CARD, fg=FG, buttonbackground=CARD,
                       insertbackground=FG, relief="flat")
    n_box.pack(side="right")
    tk.Label(lhead, text=f"{t['show']} ", bg=BG, fg=MUTED).pack(side="right")
    det = ttk.Treeview(left, columns=("s", "b", "ts", "r", "n", "st", "ti"), show="headings", height=12)
    for cid, name, width, anchor in zip(("s", "b", "ts", "r", "n", "st", "ti"), t["cols"], (50, 76, 112, 82, 34, 80, 220),
                                        ("e", "w", "w", "w", "center", "w", "w")):
        det.heading(cid, text=name)
        det.column(cid, width=width, anchor=anchor, stretch=cid == "ti")
    for band, colour in (("CRITICAL", "#f85149"), ("HIGH", "#ff9b52"), ("MEDIUM", "#d29922"), ("LOW", "#8b949e")):
        det.tag_configure(band, foreground=colour)
    det.pack(fill="both", expand=True, pady=(6, 8))
    button(left, "Ask the assistant about this alert", lambda: ask_selected()).pack(anchor="e", pady=(0, 4))

    # Right: activities + hypotheses
    rhead = tk.Frame(right, bg=BG)
    rhead.pack(fill="x")
    label(rhead, t["acts"], 10, True).pack(side="left")
    act = ttk.Treeview(right, columns=("id", "f", "l", "n", "k", "m"), show="headings", height=6)
    for cid, name, width in zip(("id", "f", "l", "n", "k", "m"), t["acols"], (132, 96, 96, 86, 86, 44)):
        act.heading(cid, text=name)
        act.column(cid, width=width, minwidth=40, anchor="w" if cid in ("id", "f", "l") else "center", stretch=cid == "id")
    act.pack(fill="x", pady=(6, 4))
    export_btn = button(right, t["export"], lambda: export_layer())
    export_btn.pack(anchor="e", pady=(0, 4))

    # Bottom: detail / teaching text
    label(root, t["detail"], 10, True).pack(fill="x", padx=14)
    detail = tk.Text(root, height=14, bg=CODE, fg=FG, insertbackground=FG, relief="flat", wrap="word", font=("Monospace", 9),
                     padx=10, pady=8)
    detail.pack(fill="both", expand=False, padx=14, pady=(4, 6))
    label(root, t["footer"], 8, fg=MUTED).pack(side="bottom", fill="x", padx=14, pady=(0, 10),
                                               before=root.pack_slaves()[0])   # kept visible on short screens

    state = {"rows": {}, "acts": {}, "hours": 24.0}

    def show(text):
        detail.configure(state="normal")
        detail.delete("1.0", "end")
        detail.insert("1.0", text)
        detail.configure(state="disabled")

    def draw_lights():
        for w in lights.winfo_children():
            w.destroy()
        light_detail.configure(text="")
        try:
            results = doctor(cfg)
        except Exception as e:  # noqa: BLE001
            results = [("WARN", "Self-check", str(e))]
        for i, (st, name, text) in enumerate(results):
            chip = tk.Frame(lights, bg=CARD, cursor="hand2")
            chip.grid(row=i // 5, column=i % 5, sticky="we", padx=(0, 6), pady=3)
            dot = tk.Canvas(chip, width=12, height=12, bg=CARD, highlightthickness=0)
            dot.create_oval(2, 2, 11, 11, fill=DASH_STATUS_COLOURS.get(st, MUTED), outline="")
            dot.pack(side="left", padx=(8, 4), pady=6)
            short = light_name(name)
            short = short if len(short) <= 28 else short[:27] + "…"
            mark = {"WARN": "! ", "FAIL": "✖ "}.get(st, "")             # not by colour alone (WCAG 1.4.1)
            lab = tk.Label(chip, text=mark + short, bg=CARD, fg=FG, font=("Sans", GUI_MIN_FONT))
            lab.pack(side="left", padx=(0, 8))
            for w in (chip, dot, lab):
                w.bind("<Button-1>", lambda _e, s=st, n=name, d=text: light_detail.configure(
                    text=f"[{s}] {n}: {d}", fg=DASH_STATUS_COLOURS.get(s, MUTED)))
            if st != "OK" and not light_detail.cget("text"):
                light_detail.configure(text=f"[{st}] {name}: {text}", fg=DASH_STATUS_COLOURS.get(st, MUTED))
        for c in range(5):
            lights.grid_columnconfigure(c, weight=1)

    def refresh(*_):
        try:
            n = max(1, min(100, int(n_var.get())))
            hours = max(0.05, float(h_var.get().replace(",", ".")))
        except ValueError:
            n, hours = 10, 24.0
        state["hours"] = hours
        det.delete(*det.get_children())
        act.delete(*act.get_children())
        state["rows"], state["acts"] = {}, {}
        try:
            rows = top_rows(cfg, n, hours)
            clusters = activity_clusters(recent_detections(cfg, hours), _all_rules())
        except PermissionError:
            show(t["noacc"])
            return
        for i, r in enumerate(rows):
            band = severity_band(r.get("cvss"))[0]
            iid = f"d{i}"
            state["rows"][iid] = r
            det.insert("", "end", iid=iid, tags=(band,), values=(
                f"{float(r.get('cvss') or 0):.1f}", band, _short_ts(r.get("timestamp", "")), r.get("rule_id", ""),
                r["count"] if r["count"] > 1 else "", t.get("states", {}).get(r["state"], r["state"]), r.get("title", "")))
        for i, c in enumerate(clusters):
            iid = f"a{i}"
            state["acts"][iid] = c
            act.insert("", "end", iid=iid, values=(c["id"], _short_ts(c["first"])[:11], _short_ts(c["last"])[:11], len(c["rows"]),
                                                   len(c["techniques"]), f"{c['max_score']:.1f}"))
        show(t["pick_det"] + "\n" + t["pick_act"] if rows else t["none"])
        updated.configure(text=t["updated"].format(t=time.strftime("%H:%M:%S")))

    def on_detection(_e=None):
        sel = det.selection()
        if sel:
            r = state["rows"][sel[0]]
            show(explain_rule(r.get("rule_id", ""), lang, juris=jurisdiction(cfg)))

    def open_triage(_e=None, extra=()):
        extra = list(extra)
        sel = det.selection()
        if not sel:
            return
        r = state["rows"][sel[0]]
        digest = next((d for d in r["digests"] if d), None)
        try:
            queued = find_alert(cfg, digest) if digest else None
        except OSError:
            queued = None
        if not queued:
            show(t["notq"] + "\n\n" + explain_rule(r.get("rule_id", ""), lang, juris=jurisdiction(cfg)))
            return
        subprocess.Popen([sys.executable, os.path.abspath(__file__), "--triage-digest", digest] + extra)

    def ask_selected():
        open_triage(extra=["--triage-tab", "8"])

    def on_activity(_e=None):
        sel = act.selection()
        if sel:
            c = state["acts"][sel[0]]
            show(actors_report(cfg, state["hours"], activity=c["id"]))

    def export_layer():
        sel = act.selection()
        if not sel:
            show(t["pick_act"])
            return
        c = state["acts"][sel[0]]
        path = filedialog.asksaveasfilename(parent=root, initialfile=f"cybershield-{c['id']}.json", defaultextension=".json",
                                            filetypes=[("ATT&CK Navigator layer", "*.json")])
        if path:
            ok, msg = write_activity_layer(cfg, path, state["hours"], c["id"])
            (messagebox.showinfo if ok else messagebox.showwarning)(t["saved"] if ok else t["title"], msg, parent=root)

    def result_window(title, text, wrap="none"):
        win = tk.Toplevel(root, bg=BG)
        win.title(title)
        win.geometry(f"{1000 if wrap != 'none' else 900}x{max(480, min(640, root.winfo_screenheight() - 120))}")
        button(win, t["close"], win.destroy, True).pack(side="bottom", anchor="e", padx=10, pady=(0, 10))
        bar = tk.Scrollbar(win)
        box = tk.Text(win, bg=CODE, fg=FG, relief="flat", wrap=wrap, font=("Monospace", 9), padx=10, pady=8, yscrollcommand=bar.set)
        bar.configure(command=box.yview)
        box.tag_configure("hang", lmargin2=78)              # wrapped lines stay under the text they continue
        box.insert("1.0", text, "hang")
        box.configure(state="disabled")
        bar.pack(side="right", fill="y", pady=(10, 6))
        box.pack(fill="both", expand=True, padx=(10, 0), pady=(10, 6))
        win.text_box = box
        return win

    def controls_window():
        """The control self-assessment, computed in the background (apt-get -s takes a few seconds)."""
        win, done = result_window(t["controls"], t["assessing"], wrap="word"), []

        def work():                                          # no Tk calls here: Tkinter is not thread-safe
            done.append(controls_text(assess_controls(), jurisdiction(cfg)))

        def poll():
            if not win.winfo_exists():
                return
            if not done:
                win.after(150, poll)
                return
            win.text_box.configure(state="normal")
            win.text_box.delete("1.0", "end")
            win.text_box.insert("1.0", done[0], "hang")
            win.text_box.configure(state="disabled")
        gc.collect()
        threading.Thread(target=work, daemon=True).start()
        win.after(150, poll)
        return win

    def risks_window():
        win, done = result_window(t["risks"], t["assessing"], wrap="word"), []

        def work():                                          # no Tk calls here: Tkinter is not thread-safe
            results = assess_controls()
            done.append(risk_text(risk_register(results, detections_by_rule(cfg)), results))

        def poll():
            if not win.winfo_exists():
                return
            if not done:
                win.after(150, poll)
                return
            win.text_box.configure(state="normal")
            win.text_box.delete("1.0", "end")
            win.text_box.insert("1.0", done[0], "hang")
            win.text_box.configure(state="disabled")
        gc.collect()
        threading.Thread(target=work, daemon=True).start()
        win.after(150, poll)
        return win

    def privacy_window():
        win, done = result_window(t["privacy"], t["scanning"], wrap="word"), []

        def work():                                          # no Tk calls here: Tkinter is not thread-safe
            done.append(privacy_text(privacy_scan()))

        def poll():
            if not win.winfo_exists():
                return
            if not done:
                win.after(150, poll)
                return
            win.text_box.configure(state="normal")
            win.text_box.delete("1.0", "end")
            win.text_box.insert("1.0", done[0], "hang")
            win.text_box.configure(state="disabled")
        gc.collect()
        threading.Thread(target=work, daemon=True).start()
        win.after(150, poll)
        return win

    def profile_window():
        """The questions only the user can answer, as choices; saved in the user's home folder."""
        data, prev = load_controls(), load_risk_profile().get("answers", {})
        win = tk.Toplevel(root, bg=BG)
        win.title(t["profile"].rstrip("…"))
        win.geometry(f"820x{max(480, min(600, root.winfo_screenheight() - 120))}")
        choice = {}

        def save():
            save_risk_profile({k: v.get() for k, v in choice.items()})
            win.destroy()
            controls_window()
        bottom = tk.Frame(win, bg=BG)
        bottom.pack(side="bottom", fill="x", padx=12, pady=(4, 10))
        button(bottom, t["save"], save, True).pack(side="right")
        button(bottom, t["close"], win.destroy).pack(side="right", padx=(0, 6))
        label(bottom, f"Stored only in {risk_profile_path()}", 8, fg=MUTED).pack(side="left")
        for key, title, question in profile_questions(data):
            box = tk.Frame(win, bg=CARD, padx=12, pady=8)
            box.pack(fill="x", padx=12, pady=(10, 0))
            label(box, f"{key}: {title}", 9, True, bg=CARD).pack(anchor="w")
            tk.Label(box, text=question, bg=CARD, fg=FG, font=("Sans", 9), justify="left", anchor="w",
                     wraplength=760).pack(anchor="w", pady=(2, 4))
            choice[key] = var = tk.StringVar(value=prev.get(key, ""))
            row = tk.Frame(box, bg=CARD)
            row.pack(anchor="w")
            for ans in DECLARED_ANSWERS:
                tk.Radiobutton(row, text=ans, value=ans, variable=var, bg=CARD, fg=FG, selectcolor=CODE, activebackground=CARD,
                               activeforeground=FG, highlightthickness=0).pack(side="left", padx=(0, 14))
        return win

    def risk_centre(focus=None):
        """Risk centre: Overview (heat map, key risk indicators), Register (scenarios and their questions), Treatment
        (decisions with owner, reason, due and review dates) and Controls (tests, evidence and their questions)."""
        win = tk.Toplevel(root, bg=BG)
        win.title("CyberShield — Risk centre")
        win.geometry(f"1180x{max(560, min(820, root.winfo_screenheight() - 100))}")
        top_line = label(win, "Assessing controls (a few seconds)…", 10, True)
        top_line.pack(fill="x", padx=12, pady=(10, 4))
        nb = ttk.Notebook(win)
        nb.pack(fill="both", expand=True, padx=12, pady=(0, 6))
        tabs = {}
        for key, name in (("over", "Overview"), ("reg", "Register"), ("treat", "Treatment"), ("ctl", "Controls"),
                          ("bia", "Continuity (BIA)"), ("gap", "Gap analysis"), ("eur", "Euros (FAIR)"),
                          ("ins", "Insurance & third parties"), ("ai", "Assistant"), ("std", "Standards")):
            tabs[key] = tk.Frame(nb, bg=BG)
            nb.add(tabs[key], text=name)
        bottom = tk.Frame(win, bg=BG)
        bottom.pack(side="bottom", fill="x", padx=12, pady=(0, 10))
        button(bottom, t["close"], win.destroy).pack(side="right")
        st = {"results": [], "rows": [], "profile": {}, "alerts": []}

        def export_pdf():
            if not st["rows"]:
                return
            ok, msg = export_risk_report(cfg, None, st["results"], st["rows"])
            (messagebox.showinfo if ok else messagebox.showwarning)("Risk report", msg, parent=win)
        button(bottom, "Export risk report (PDF)", export_pdf, True).pack(side="right", padx=(0, 8))

        def text_box(parent, height=12):
            bar = tk.Scrollbar(parent)
            box = tk.Text(parent, height=height, bg=CODE, fg=FG, relief="flat", wrap="word", font=("Sans", 9), padx=10, pady=8,
                          yscrollcommand=bar.set)
            bar.configure(command=box.yview)
            box.tag_configure("q", font=("Sans", 9, "bold"), foreground="#79c0ff", spacing1=6)
            box.tag_configure("h", font=("Sans", 10, "bold"))
            bar.pack(side="right", fill="y")
            box.pack(fill="both", expand=True)
            return box

        def fill(box, title, qa):
            box.configure(state="normal")
            box.delete("1.0", "end")
            box.insert("end", title + "\n", "h")
            for q, a in qa:
                box.insert("end", q + "\n", "q")
                box.insert("end", str(a) + "\n")
            box.configure(state="disabled")

        # Overview: heat map on a canvas, key risk indicators beside it
        heat = tk.Canvas(tabs["over"], width=470, height=470, bg=BG, highlightthickness=0)
        heat.pack(side="left", padx=(6, 12), pady=8, anchor="n")
        kri_box = text_box(tk.Frame(tabs["over"], bg=BG))
        kri_box.master.pack(side="left", fill="both", expand=True, pady=8)
        # Register
        reg = ttk.Treeview(tabs["reg"], columns=("id", "ti", "inh", "res", "app", "dec"), show="headings", height=7)
        for cid, name, w in zip(("id", "ti", "inh", "res", "app", "dec"),
                                ("Scenario", "Title", "Inherent", "Residual", "Appetite", "Decision"), (130, 330, 110, 110, 90, 200)):
            reg.heading(cid, text=name)
            reg.column(cid, width=w, anchor="w", stretch=cid == "ti")
        reg.tag_configure("over", foreground="#ff9b52")
        reg.pack(fill="x", padx=4, pady=(6, 4))
        reg_box = text_box(tk.Frame(tabs["reg"], bg=BG))
        reg_box.master.pack(fill="both", expand=True, padx=4, pady=(0, 4))
        # Controls
        ctl = ttk.Treeview(tabs["ctl"], columns=("id", "ti", "ty", "st", "last", "due"), show="headings", height=9)
        for cid, name, w in zip(("id", "ti", "ty", "st", "last", "due"),
                                ("Control", "Title", "Type", "Status", "Last tested", "Next test"), (130, 330, 90, 80, 100, 110)):
            ctl.heading(cid, text=name)
            ctl.column(cid, width=w, anchor="w", stretch=cid == "ti")
        for tag, colour in (("PASS", "#3fb950"), ("PARTIAL", "#d29922"), ("FAIL", "#f85149"), ("UNKNOWN", MUTED)):
            ctl.tag_configure(tag, foreground=colour)
        ctl.pack(fill="x", padx=4, pady=(6, 4))
        ctl_box = text_box(tk.Frame(tabs["ctl"], bg=BG))
        ctl_box.master.pack(fill="both", expand=True, padx=4, pady=(0, 4))
        # Continuity (BIA): the assets, their targets and what is achieved, with a form to record your own values
        bia_tv = ttk.Treeview(tabs["bia"], columns=("id", "ti", "mtpd", "rto", "arto", "rpo", "arpo", "st"), show="headings", height=5)
        for cid, name, w in zip(("id", "ti", "mtpd", "rto", "arto", "rpo", "arpo", "st"),
                                ("Asset", "Title", "MTPD", "RTO", "RTO achieved", "RPO", "RPO achieved", "Status"),
                                (110, 230, 60, 60, 95, 60, 95, 110)):
            bia_tv.heading(cid, text=name)
            bia_tv.column(cid, width=w, anchor="w", stretch=cid == "ti")
        for tag, colour in (("OK", "#3fb950"), ("GAP", "#f85149"), ("NOT MEASURED", MUTED), ("INCONSISTENT", "#d29922")):
            bia_tv.tag_configure(tag, foreground=colour)
        bia_tv.pack(fill="x", padx=4, pady=(6, 4))
        bia_form = tk.Frame(tabs["bia"], bg=CARD, padx=10, pady=8)
        bia_form.pack(fill="x", padx=4)
        bv = {k: tk.StringVar() for k in ("rto_h", "rpo_h", "mtpd_h", "achieved_rto_h", "achieved_rpo_h", "mbco")}
        brow = tk.Frame(bia_form, bg=CARD)
        brow.pack(fill="x")
        for k, name, w in (("mtpd_h", "MTPD h", 6), ("rto_h", "RTO h", 6), ("achieved_rto_h", "achieved", 6), ("rpo_h", "RPO h", 6),
                           ("achieved_rpo_h", "achieved", 6)):
            label(brow, name, bg=CARD).pack(side="left")
            tk.Entry(brow, textvariable=bv[k], width=w, bg=CODE, fg=FG, insertbackground=FG, relief="flat").pack(side="left", padx=(4, 12))
        brow2 = tk.Frame(bia_form, bg=CARD)
        brow2.pack(fill="x", pady=(6, 0))
        label(brow2, "MBCO", bg=CARD).pack(side="left")
        tk.Entry(brow2, textvariable=bv["mbco"], width=80, bg=CODE, fg=FG, insertbackground=FG, relief="flat").pack(side="left", padx=4)
        bia_box = text_box(tk.Frame(tabs["bia"], bg=BG), 8)
        bia_box.master.pack(fill="both", expand=True, padx=4, pady=(4, 4))

        def bia_fill():
            bia_tv.delete(*bia_tv.get_children())
            for a, v, st_, _ in bia_rows(profile=st["profile"]):
                bia_tv.insert("", "end", iid=a["id"], tags=(st_,), values=(a["id"], a["title"], _hours(v["mtpd_h"]), _hours(v["rto_h"]),
                                                                           _hours(v["achieved_rto_h"]), _hours(v["rpo_h"]),
                                                                           _hours(v["achieved_rpo_h"]), st_))
            fill(bia_box, "Business impact analysis", [(f"{a['id']} {a['title']} — {st_}", f"MBCO: {v['mbco']}\n"
                                                         + ("\n".join(f"- {n}" for n in notes) or "Targets met.")) for a, v, st_, notes in bia_rows(profile=st["profile"])]
                 + [("Standards", refs_block(["ISO22301-8.2.2", "ISO22300-3", "ISO22317-BIA", "SP80034-3.2", "ISO27001-A.5.30"]))])

        def on_bia(_e=None):
            sel = bia_tv.selection()
            hit = [x for x in bia_rows(profile=st["profile"]) if sel and x[0]["id"] == sel[0]]
            if hit:
                a, v, _, _ = hit[0]
                for k in bv:
                    bv[k].set("" if v.get(k) is None else (f"{float(v[k]):g}" if k != "mbco" else v[k]))

        def bia_save():
            sel = bia_tv.selection()
            if not sel:
                return
            ok, msg = set_bia(sel[0], {k: bv[k].get().strip() for k in bv})
            (messagebox.showinfo if ok else messagebox.showwarning)("Continuity", msg, parent=win)
            if ok:
                st["profile"] = load_risk_profile()
                bia_fill()
                bia_tv.selection_set(sel[0])
        bia_tv.bind("<<TreeviewSelect>>", on_bia)
        button(bia_form, "Save values", bia_save, True).pack(anchor="e", pady=(6, 0))
        # Gap analysis: one framework at a time
        gbar = tk.Frame(tabs["gap"], bg=BG)
        gbar.pack(fill="x", padx=4, pady=(6, 2))
        gv = tk.StringVar(value="CIS")
        label(gbar, "Framework").pack(side="left")
        gcombo = ttk.Combobox(gbar, textvariable=gv, values=list(GAP_FRAMEWORKS) + ["ALL"], width=10, state="readonly")
        gcombo.pack(side="left", padx=6)
        gap_box = text_box(tk.Frame(tabs["gap"], bg=BG))
        gap_box.master.pack(fill="both", expand=True, padx=4, pady=(0, 4))

        def gap_fill(_e=None):
            if not st["rows"]:
                return
            gap_box.configure(state="normal")
            gap_box.delete("1.0", "end")
            gap_box.insert("1.0", gap_text(st["results"], gv.get(), st["rows"], st["profile"], cfg))
            gap_box.configure(state="disabled")
        gcombo.bind("<<ComboboxSelected>>", gap_fill)
        # Euros (FAIR): one scenario, sliders on its estimate, what-if controls, the live result
        ebar = tk.Frame(tabs["eur"], bg=CARD, padx=12, pady=8)
        ebar.pack(fill="x", padx=4, pady=(6, 2))
        ev = {"sid": tk.StringVar(), "lef": tk.DoubleVar(value=1.0), "loss": tk.DoubleVar(value=1.0)}
        label(ebar, "Scenario", bg=CARD).grid(row=0, column=0, sticky="w")
        esid = ttk.Combobox(ebar, textvariable=ev["sid"], width=22, state="readonly")
        esid.grid(row=0, column=1, sticky="w", padx=6)
        eout = label(ebar, "", 10, True, bg=CARD)
        eout.grid(row=0, column=2, columnspan=3, sticky="w", padx=12)
        label(ebar, "How often (x the estimate)", bg=CARD).grid(row=1, column=0, sticky="w", pady=(6, 0))
        tk.Scale(ebar, variable=ev["lef"], from_=0.1, to=10, resolution=0.1, orient="horizontal", length=280, bg=CARD, fg=FG,
                 highlightthickness=0, troughcolor=CODE, command=lambda _v: e_later()).grid(row=1, column=1, sticky="w")
        label(ebar, "How much one loss costs (x)", bg=CARD).grid(row=2, column=0, sticky="w")
        tk.Scale(ebar, variable=ev["loss"], from_=0.1, to=10, resolution=0.1, orient="horizontal", length=280, bg=CARD, fg=FG,
                 highlightthickness=0, troughcolor=CODE, command=lambda _v: e_later()).grid(row=2, column=1, sticky="w")
        ectl = tk.Frame(ebar, bg=CARD)
        ectl.grid(row=1, column=2, rowspan=2, columnspan=3, sticky="nw", padx=12)
        ewhat = {}
        eest = label(ebar, "", 8, fg=MUTED, bg=CARD)
        eest.grid(row=3, column=0, columnspan=5, sticky="w", pady=(6, 0))
        eur_box = text_box(tk.Frame(tabs["eur"], bg=BG))
        eur_box.master.pack(fill="both", expand=True, padx=4, pady=(0, 4))
        epend = []

        def e_sc():
            return next((sc for sc, _ in st["rows"] if sc["id"] == ev["sid"].get()), None)

        def e_compute():
            epend.clear()
            sc = e_sc()
            if not sc:
                return
            status = {c["id"]: s_ for c, s_, _ in st["results"]}
            lef, loss, src = fair_inputs(sc, st["profile"])
            if not lef:
                eout.configure(text="No estimate for this scenario.")
                return
            prof = {"fair": {sc["id"]: {"lef": [x * ev["lef"].get() for x in lef], "loss": [x * ev["loss"].get() for x in loss]}}}
            over = {cid: "PASS" for cid, var in ewhat.items() if var.get()}
            seen = next((r.get("seen", 0) for s_, r in st["rows"] if s_["id"] == sc["id"]), 0)
            f = fair_scenario(sc, status, prof, seen, FAIR_GUI_YEARS, over)
            eout.configure(text=f"Expected {_eur(f['residual']['ale'])} a year   bad year {_eur(f['residual']['p90'])}   "
                                f"without controls {_eur(f['inherent']['ale'])}" + ("   (what-if)" if over else ""))
            eest.configure(text=f"{src}: {', '.join(f'{x:g}' for x in prof['fair'][sc['id']]['lef'])} events a year; "
                                f"{' / '.join(_eur(x) for x in prof['fair'][sc['id']]['loss'])} per event. {sc['fair'].get('loss_why', '')}")

        def e_later():
            if not epend:
                epend.append(win.after(250, e_compute))
                rk_after_gui.append(epend[-1])

        def e_pick(_e=None):
            for w in ectl.winfo_children():
                w.destroy()
            ewhat.clear()
            sc = e_sc()
            if not sc:
                return
            ev["lef"].set(1.0)
            ev["loss"].set(1.0)
            status = {c["id"]: s_ for c, s_, _ in st["results"]}
            label(ectl, "What if this control passed?", 8, True, bg=CARD).pack(anchor="w")
            for c in sc.get("controls", []):
                if status.get(c["id"]) == "PASS":
                    continue
                ewhat[c["id"]] = var = tk.BooleanVar(value=False)
                tk.Checkbutton(ectl, text=f"{c['id']} [{status.get(c['id'], 'UNKNOWN')}]", variable=var, command=e_later, bg=CARD,
                               fg=FG, selectcolor=CODE, activebackground=CARD, activeforeground=FG,
                               highlightthickness=0).pack(anchor="w")
            e_compute()

        def e_save():
            sc = e_sc()
            if not sc:
                return
            lef, loss, _src = fair_inputs(sc, st["profile"])
            ok, msg = set_fair(sc["id"], ",".join(f"{x * ev['lef'].get():g}" for x in lef),
                               ",".join(f"{x * ev['loss'].get():g}" for x in loss))
            (messagebox.showinfo if ok else messagebox.showwarning)("Euros (FAIR)", msg, parent=win)
            if ok:
                st["profile"] = load_risk_profile()
                e_pick()
        esid.bind("<<ComboboxSelected>>", e_pick)
        button(ebar, "Save as my estimate", e_save, True).grid(row=0, column=5, sticky="e")
        rk_after_gui = []
        win.bind("<Destroy>", lambda e: [win.after_cancel(x) for x in rk_after_gui if e.widget is win], add="+")
        # Assistant: a question about the whole risk picture or one scenario, control or third party
        abar = tk.Frame(tabs["ai"], bg=CARD, padx=12, pady=8)
        abar.pack(fill="x", padx=4, pady=(6, 2))
        av = {"about": tk.StringVar(value="(everything)"), "q": tk.StringVar(), "hyp": tk.StringVar(), "tutor": tk.BooleanVar(value=False)}
        label(abar, "About", bg=CARD).grid(row=0, column=0, sticky="w")
        aabout = ttk.Combobox(abar, textvariable=av["about"], width=20, state="readonly")
        aabout.grid(row=0, column=1, sticky="w", padx=6)
        label(abar, "Question", bg=CARD).grid(row=1, column=0, sticky="w", pady=(6, 0))
        aq_entry = tk.Entry(abar, textvariable=av["q"], width=90, bg=CODE, fg=FG, insertbackground=FG, relief="flat")
        aq_entry.grid(row=1, column=1, columnspan=3, sticky="we", pady=(6, 0))
        aq_entry.bind("<Return>", lambda _e: ai_ask())
        tk.Checkbutton(abar, text="Tutor: my hypothesis first", variable=av["tutor"], bg=CARD, fg=FG, selectcolor=CODE,
                       activebackground=CARD, activeforeground=FG, highlightthickness=0).grid(row=2, column=0, sticky="w", pady=(6, 0))
        ahyp_entry = tk.Entry(abar, textvariable=av["hyp"], width=90, bg=CODE, fg=FG, insertbackground=FG, relief="flat")
        ahyp_entry.grid(row=2, column=1, columnspan=3, sticky="we", pady=(6, 0))
        ahyp_entry.bind("<Return>", lambda _e: ai_ask())
        astate = label(abar, assistant_status()[1] if load_assistant_config().get("model") else
                       "Not set up yet: cybershield --assistant-setup --server PATH --model FILE.gguf (see the README)", 8, fg=MUTED, bg=CARD)
        astate.grid(row=3, column=0, columnspan=4, sticky="w", pady=(6, 0))
        ai_box = text_box(tk.Frame(tabs["ai"], bg=BG))
        ai_box.master.pack(fill="both", expand=True, padx=4, pady=(0, 4))
        aout, abusy = [], []

        def ai_show(txt):
            ai_box.configure(state="normal")
            ai_box.delete("1.0", "end")
            ai_box.insert("1.0", txt)
            ai_box.configure(state="disabled")

        def ai_poll():
            if not win.winfo_exists():
                return
            if not aout:
                ai_show(assistant_wait_text(time.monotonic() - abusy[0]))
                rk_after_gui.append(win.after(1000, ai_poll))
                return
            ai_show(aout.pop())
            abusy.clear()

        def ai_ask():
            if abusy:                                       # one question at a time
                return
            q, tutor, hyp_text = av["q"].get().strip(), av["tutor"].get(), av["hyp"].get().strip()
            problem = assistant_input_problem(q, tutor, hyp_text)
            if problem:
                ai_show(problem)
                (ahyp_entry if q else aq_entry).focus_set()
                return
            hyp = hyp_text if tutor else None
            about = av["about"].get().split()[0] if av["about"].get().startswith(("RSK-", "CTL-", "TP-")) else None
            abusy[:] = [time.monotonic()]
            ai_show(assistant_wait_text(0))

            def work_ai():                                  # no Tk calls here
                try:
                    aout.append(ask_assistant(cfg, q, about, hyp)[1])
                except Exception as e:  # noqa: BLE001 - shown in the tab, never a hang
                    aout.append(f"The assistant failed: {e}")
            gc.collect()
            threading.Thread(target=work_ai, daemon=True).start()
            rk_after_gui.append(win.after(1000, ai_poll))
        button(abar, "Ask", ai_ask, True).grid(row=0, column=3, sticky="e")
        ins_box = text_box(tk.Frame(tabs["ins"], bg=BG))
        ins_box.master.pack(fill="both", expand=True, padx=4, pady=6)
        std_box = text_box(tk.Frame(tabs["std"], bg=BG))
        std_box.master.pack(fill="both", expand=True, padx=4, pady=6)
        fill(std_box, "Standards and frameworks", [(step, "\n".join(f"{ref_label(r)} — {load_references()['refs'][r]['title']}"
                                                                     for r in ids if r in load_references()['refs'])
                                                     + f"\nIn CyberShield: {where}") for step, ids, where in RISK_PROCESS])
        # Treatment: a form and the plan
        form = tk.Frame(tabs["treat"], bg=CARD, padx=12, pady=10)
        form.pack(fill="x", padx=4, pady=6)
        v = {k: tk.StringVar() for k in ("sid", "option", "owner", "due", "days")}
        v["option"].set("mitigate")
        v["owner"].set(getpass.getuser())
        v["days"].set("180")
        row1 = tk.Frame(form, bg=CARD)
        row1.pack(fill="x")
        label(row1, "Scenario", bg=CARD).pack(side="left")
        sid_box = ttk.Combobox(row1, textvariable=v["sid"], width=18, state="readonly")
        sid_box.pack(side="left", padx=(6, 14))
        for o in TREATMENT_OPTIONS:
            tk.Radiobutton(row1, text=o.capitalize(), value=o, variable=v["option"], bg=CARD, fg=FG, selectcolor=CODE,
                           activebackground=CARD, activeforeground=FG, highlightthickness=0).pack(side="left", padx=(0, 8))
        row2 = tk.Frame(form, bg=CARD)
        row2.pack(fill="x", pady=(8, 0))
        for key, name, w in (("owner", "Owner", 14), ("due", "Due (YYYY-MM-DD)", 12), ("days", "Review an acceptance in (days)", 5)):
            label(row2, name, bg=CARD).pack(side="left")
            tk.Entry(row2, textvariable=v[key], width=w, bg=CODE, fg=FG, insertbackground=FG, relief="flat").pack(side="left", padx=(6, 14))
        label(form, "Reason (what you will do and why; at least 15 characters)", bg=CARD).pack(anchor="w", pady=(8, 2))
        reason = tk.Text(form, height=3, bg=CODE, fg=FG, insertbackground=FG, relief="flat", wrap="word", font=("Sans", 9))
        reason.pack(fill="x")
        hint = label(form, "", 8, fg=MUTED, bg=CARD)
        hint.pack(anchor="w", pady=(6, 0))
        plan_box = text_box(tk.Frame(tabs["treat"], bg=BG), 10)
        plan_box.master.pack(fill="both", expand=True, padx=4, pady=(0, 4))

        def on_sid(_e=None):
            sc = next((sc for sc, _ in st["rows"] if sc["id"] == v["sid"].get()), None)
            if sc:
                hint.configure(text=" | ".join(f"{o.capitalize()}: {sc['treatments'][o][:90]}" for o in ("mitigate", "accept")))
        sid_box.bind("<<ComboboxSelected>>", on_sid)

        def save():
            ok, msg = set_treatment(v["sid"].get(), v["option"].get(), v["owner"].get(), reason.get("1.0", "end").strip(),
                                    v["due"].get().strip() or None, v["days"].get().strip() or 180)
            (messagebox.showinfo if ok else messagebox.showwarning)("Treatment", msg, parent=win)
            if ok:
                reason.delete("1.0", "end")
                st["profile"] = load_risk_profile()
                draw()
        button(form, "Record decision", save, True).pack(anchor="e", pady=(8, 0))

        def draw_heat():
            heat.delete("all")
            size, x0, y0 = 84, 40, 10
            colours = {"Low": "#1f4d2b", "Medium": "#5c4a12", "High": "#6b3410", "Critical": "#6e1b1b"}
            for i in range(1, 6):
                for lk in range(1, 6):
                    x, y = x0 + (lk - 1) * size, y0 + (5 - i) * size
                    heat.create_rectangle(x, y, x + size, y + size, fill=colours[risk_level(i * lk)], outline=BG, width=2)
            for k in range(1, 6):
                heat.create_text(x0 + (k - 0.5) * size, y0 + 5 * size + 12, text=str(k), fill=MUTED)
                heat.create_text(x0 - 14, y0 + (5 - k + 0.5) * size, text=str(k), fill=MUTED)
            heat.create_text(x0 + 2.5 * size, y0 + 5 * size + 32, text="Likelihood", fill=FG)
            heat.create_text(12, y0 + 2.5 * size, text="Impact", fill=FG, angle=90)
            slots = {}
            for sc, r in st["rows"]:
                code = sc["id"].replace("RSK-", "")[:2]
                pts = []
                for (lk, i), filled in (((r["l0"], r["i0"]), False), ((r["l1"], r["i1"]), True)):
                    n = slots.get((lk, i), 0)
                    slots[(lk, i)] = n + 1
                    cx = x0 + (lk - 1) * size + 18 + (n % 3) * 24
                    cy = y0 + (5 - i) * size + 20 + (n // 3) * 24
                    heat.create_oval(cx - 10, cy - 10, cx + 10, cy + 10, fill="#e6edf3" if filled else "", outline="#e6edf3", width=2)
                    heat.create_text(cx, cy, text=code, fill=BG if filled else FG, font=("Sans", GUI_MIN_FONT, "bold"))
                    pts.append((cx, cy))
                if pts[0] != pts[1]:
                    heat.create_line(*pts[0], *pts[1], fill="#79c0ff", arrow="last", dash=(3, 2))
            heat.create_text(x0, y0 + 5 * size + 52, anchor="w", fill=MUTED, font=("Sans", GUI_MIN_FONT),
                             text="Hollow = inherent (no controls), filled = residual (your controls today)")

        def draw():
            res, rows, prof = st["results"], st["rows"], st["profile"]
            score, assessed, total = posture(res)
            level = appetite(prof)
            top_line.configure(text=f"Posture {score if score is not None else '-'}% ({assessed} of {total} controls assessed)   |   "
                                    f"appetite {level}   |   alerts counted: queued, not closed as benign, last {RISK_WINDOW_DAYS} days")
            draw_heat()
            kris = risk_kris(cfg, res, rows, prof)
            fill(kri_box, "Key risk indicators", [(f"[{s}] {n}: {val}", why) for n, val, s, why in kris]
                 + [("Codes", "\n".join(f"{sc['id'].replace('RSK-', '')[:2]} = {sc['title']}" for sc, _ in rows))])
            reg.delete(*reg.get_children())
            tre = prof.get("treatments") or {}
            for sc, r in rows:
                rec = tre.get(sc["id"])
                ok = within_appetite(r["residual"], level)
                reg.insert("", "end", iid=sc["id"], tags=() if ok else ("over",), values=(
                    sc["id"], sc["title"], f"{r['inherent']} {risk_level(r['inherent'])}", f"{r['residual']} {risk_level(r['residual'])}",
                    "within" if ok else "ABOVE", (f"{rec['option']} ({rec['owner']})" + (" !" if treatment_status(rec) else "")) if rec else "none"))
            hist = control_history()[0]
            ctl.delete(*ctl.get_children())
            for c, s_, _ in res:
                last, due, overdue = control_next_test(c, hist)
                ctl.insert("", "end", iid=c["id"], tags=(s_,), values=(c["id"], c["title"], c.get("type", ""), s_, last or "never",
                                                                       due + (" (due)" if overdue else "")))
            sid_box.configure(values=[sc["id"] for sc, _ in rows])
            plan = []
            for sc, r in rows:
                rec = tre.get(sc["id"])
                plan.append((f"{sc['id']} {sc['title']} — residual {r['residual']} {risk_level(r['residual'])}",
                             (f"{rec['option'].capitalize()}, owner {rec['owner']}, decided {rec['decided']}"
                              + (f", due {rec['due']}" if rec.get("due") else "") + (f", review by {rec['review_by']}" if rec.get("review_by") else "")
                              + f"\nWhy: {rec['reason']}" + (f"\nAttention: {treatment_status(rec)}" if treatment_status(rec) else ""))
                             if rec else "No decision yet" + ("" if within_appetite(r["residual"], level) else " — above appetite: decide")))
            fill(plan_box, "Treatment plan", plan)
            target = focus if focus in [sc["id"] for sc, _ in rows] else (rows[0][0]["id"] if rows else None)
            if target and not reg.selection():
                reg.selection_set(target)
                reg.see(target)
                if focus:
                    nb.select(tabs["reg"])

        def on_reg(_e=None):
            sel = reg.selection()
            hit = [(sc, r) for sc, r in st["rows"] if sel and sc["id"] == sel[0]]
            if hit:
                sc, r = hit[0]
                fill(reg_box, f"{sc['id']} {sc['title']}", scenario_qa(sc, r, st["results"], st["profile"], st["alerts"]))
                v["sid"].set(sc["id"])
                on_sid()

        def on_ctl(_e=None):
            sel = ctl.selection()
            hit = [x for x in st["results"] if sel and x[0]["id"] == sel[0]]
            if hit:
                c, s_, ev = hit[0]
                fix = [(f"To fix: {fx['title']}", "$ " + fx["cmd"]) for fx in c.get("fix", [])] if s_ != "PASS" else []
                fill(ctl_box, f"{c['id']} {c['title']} — {s_}", control_qa(c, s_, ev) + [("Why it matters", c.get("why", ""))] + fix)
        reg.bind("<<TreeviewSelect>>", on_reg)
        ctl.bind("<<TreeviewSelect>>", on_ctl)
        done = []

        def work():                                          # no Tk calls here: Tkinter is not thread-safe
            res = assess_controls()
            rows = risk_register(res, detections_by_rule(cfg))
            _keep_tests(res, rows)
            try:
                alerts = all_alerts(cfg)
            except OSError:
                alerts = []
            prof = load_risk_profile()
            extra = {"fair": fair_text(res, rows, prof), "ins": insurance_text(res) + "\n\n" + third_parties_text(profile=prof)}
            done.append((res, rows, prof, alerts, extra))

        def poll():
            if not win.winfo_exists():
                return
            if not done:
                win.after(150, poll)
                return
            st["results"], st["rows"], st["profile"], st["alerts"], extra = done[0]
            draw()
            bia_fill()
            gap_fill()
            for box, txt in ((eur_box, extra["fair"]), (ins_box, extra["ins"])):
                box.configure(state="normal")
                box.delete("1.0", "end")
                box.insert("1.0", txt)
                box.configure(state="disabled")
            aabout.configure(values=["(everything)"] + [f"{sc['id']} {sc['title'][:30]}" for sc, _ in st["rows"]]
                             + [f"{c['id']}" for c, _, _ in st["results"]]
                             + [t["id"] for t in load_controls().get("third_parties", [])])
            esid.configure(values=[sc["id"] for sc, _ in st["rows"] if sc.get("fair")])
            if esid.cget("values"):
                ev["sid"].set(esid.cget("values")[0])
                e_pick()
        gc.collect()
        threading.Thread(target=work, daemon=True).start()
        win.after(150, poll)
        win.risk_state = st
        return win

    def host_window():
        """Host & Exposure: the quick analysis with each finding's evidence, step-by-step fix (copyable), check, undo and
        citations; the review of scripts and configuration files and the AI leads you confirm or reject."""
        from tkinter import filedialog
        win = tk.Toplevel(root, bg=BG)
        win.title("CyberShield — Host & Exposure")
        win.geometry(f"1180x{max(560, min(820, root.winfo_screenheight() - 100))}")
        head_ = tk.Frame(win, bg=BG)
        head_.pack(fill="x", padx=12, pady=(10, 4))
        score = label(head_, "Press 'Quick analysis' (about a minute; nothing is changed on the computer).", 11, True)
        score.pack(side="left")
        nb = ttk.Notebook(win)
        nb.pack(fill="both", expand=True, padx=12, pady=(0, 6))
        tab_f, tab_l = tk.Frame(nb, bg=BG), tk.Frame(nb, bg=BG)
        nb.add(tab_f, text="Findings")
        nb.add(tab_l, text="AI leads (the AI proposes, a tool confirms)")
        st = {"rep": None, "items": {}, "leads": {}}

        def mkbox(parent, height=12):
            bar = tk.Scrollbar(parent)
            box = tk.Text(parent, height=height, bg=CODE, fg=FG, relief="flat", wrap="word", font=("Sans", 9), padx=10,
                          pady=8, yscrollcommand=bar.set)
            bar.configure(command=box.yview)
            box.tag_configure("h", font=("Sans", 10, "bold"))
            box.tag_configure("q", font=("Sans", 9, "bold"), foreground="#79c0ff", spacing1=6)
            box.tag_configure("cmd", font=("Monospace", 9), foreground="#a5d6ff", lmargin1=18, lmargin2=18)
            bar.pack(side="right", fill="y")
            box.pack(fill="both", expand=True)
            return box

        def show(box, parts):
            box.configure(state="normal")
            box.delete("1.0", "end")
            for text, tag in parts:
                box.insert("end", text, tag)
            box.configure(state="disabled")

        # Findings tab
        fpanes = tk.PanedWindow(tab_f, orient="vertical", bg=BG, sashwidth=6, borderwidth=0)
        fpanes.pack(fill="both", expand=True, pady=(6, 0))
        ftop, fbot = tk.Frame(fpanes, bg=BG), tk.Frame(fpanes, bg=BG)
        fpanes.add(ftop, minsize=150, height=250)
        fpanes.add(fbot, minsize=150)
        ftv = ttk.Treeview(ftop, columns=("st", "sev", "id", "ti", "eur"), show="headings", height=9)
        for cid, name, w in (("st", "Status", 80), ("sev", "Severity", 70), ("id", "Finding", 140), ("ti", "What", 600),
                             ("eur", "€/year if fixed", 110)):
            ftv.heading(cid, text=name)
            ftv.column(cid, width=w, anchor="w", stretch=cid == "ti")
        for tag, colour in (("FAIL", "#f85149"), ("PARTIAL", "#d29922"), ("PASS", "#3fb950"), ("INFO", "#8b949e"), ("UNKNOWN", "#8b949e")):
            ftv.tag_configure(tag, foreground=colour)
        ftv.pack(fill="both", expand=True)
        fdetail = mkbox(fbot)
        show(fdetail, [("Select a finding to see what was found, why it matters, how to fix it step by step, how to check "
                        "the fix and how to undo it.", "")])
        fbar = tk.Frame(fbot, bg=BG)
        fbar.pack(fill="x", pady=(4, 0))
        copy_lbl = label(fbar, "", 8, fg=MUTED)

        def copy_steps():
            f = st["items"].get((ftv.selection() or [""])[0])
            if f:
                root.clipboard_clear()
                root.clipboard_append("\n".join(x["cmd"] for x in f.get("fix", [])))
                copy_lbl.configure(text="Commands copied: paste them in a terminal one at a time, reading each first.")
        button(fbar, "Copy the fix commands", copy_steps).pack(side="left")
        copy_lbl.pack(side="left", padx=8)

        def on_finding(_e=None):
            f = st["items"].get((ftv.selection() or [""])[0])
            if not f:
                return
            parts = [(f"{f['id']} — {f['title']}  [{f['status']}, {f['severity']}]\n", "h"),
                     ("What was found\n", "q"), (f"{f['evidence']}\n", ""), ("Why it matters\n", "q"), (f"{f.get('why', '')}\n", "")]
            if f.get("eur_per_year"):
                parts += [("Worth\n", "q"), (f"Fixing it lowers the expected yearly loss by about {_eur(f['eur_per_year'])} "
                                              "(FAIR, from your estimates).\n", "")]
            if f.get("attack"):
                parts += [("MITRE ATT&CK®\n", "q"), (f"{f['attack']}" + (f"  |  mitigation {f['mitigation']}" if f.get("mitigation") else "") + "\n", "")]
            parts.append(("How to fix it, step by step\n", "q"))
            for n, x in enumerate(f.get("fix", []), 1):
                parts += [(f"{n}. {x['title']}\n", ""), (f"$ {x['cmd']}\n", "cmd")]
            parts += [("Check the fix\n", "q"), (f"$ {f.get('verify', '')}\n", "cmd"), ("Undo\n", "q"), (f"{f.get('undo', '')}\n", ""),
                      ("Which standards and laws, why, and how\n", "q"),
                      ("\n".join(cards_text(f.get("citations", []), "")) + "\n" + NOT_COMPLIANCE + "\n", "")]
            show(fdetail, parts)
        ftv.bind("<<TreeviewSelect>>", on_finding)
        out = []

        def poll():
            if not win.winfo_exists():
                return
            if not out:
                win.after(250, poll)
                return
            rep_ = out.pop()
            if isinstance(rep_, str):
                score.configure(text=f"The analysis failed: {rep_}")
                return
            st["rep"], st["items"] = rep_, {}
            ftv.delete(*ftv.get_children())
            order = {"FAIL": 0, "PARTIAL": 1, "UNKNOWN": 2, "INFO": 3, "PASS": 4}
            for i, f in enumerate(sorted(rep_["findings"], key=lambda x: (order.get(x["status"], 9),
                                                                         -HOST_SEVERITY.get(x["severity"] or "low", 1),
                                                                         -(x["eur_per_year"] or 0)))):
                iid = f"f{i}"
                st["items"][iid] = f
                ftv.insert("", "end", iid=iid, tags=(f["status"],), values=(f["status"], f["severity"] or "", f["id"],
                                                                           f["title"] + " — " + f["evidence"][:120],
                                                                           _eur(f["eur_per_year"]) if f.get("eur_per_year") else ""))
            top = ", ".join(rep_["top"][:3])
            score.configure(text=f"Score {rep_['score']}/100 — do first: {top or 'nothing'}"
                                 + ("" if rep_["root"] else "   (as your user; sudo cybershield host analyse quick names the programs behind ports)"))
            if ftv.get_children():
                ftv.selection_set(ftv.get_children()[0])

        def run_quick():
            score.configure(text="Analysing (about a minute)…")

            def work():                                      # no Tk calls here
                try:
                    r = host_analysis()
                    try:
                        save_host_report(r)
                    except OSError:
                        pass
                    out.append(r)
                except Exception as e:  # noqa: BLE001 - shown in the window
                    out.append(str(e))
            gc.collect()
            threading.Thread(target=work, daemon=True).start()
            win.after(250, poll)

        # AI leads tab
        lpanes = tk.PanedWindow(tab_l, orient="vertical", bg=BG, sashwidth=6, borderwidth=0)
        lpanes.pack(fill="both", expand=True, pady=(6, 0))
        ltop, lbot = tk.Frame(lpanes, bg=BG), tk.Frame(lpanes, bg=BG)
        lpanes.add(ltop, minsize=150, height=260)
        lpanes.add(lbot, minsize=120)
        ltv = ttk.Treeview(ltop, columns=("st", "src", "sev", "cat", "where", "issue"), show="headings", height=9)
        for cid, name, w in (("st", "Status", 120), ("src", "Source", 60), ("sev", "Severity", 70), ("cat", "Category", 120),
                             ("where", "File:line", 260), ("issue", "Issue", 420)):
            ltv.heading(cid, text=name)
            ltv.column(cid, width=w, anchor="w", stretch=cid == "issue")
        ltv.pack(fill="both", expand=True)
        ldetail = mkbox(lbot, 8)
        lbar = tk.Frame(lbot, bg=BG)
        lbar.pack(fill="x", pady=(4, 0))
        lnote = tk.StringVar()
        prec_lbl = label(lbar, "", 8, fg=MUTED)

        def fill_leads(extra_notes=()):
            leads = load_leads()
            st["leads"] = {l["id"]: l for l in leads}
            ltv.delete(*ltv.get_children())
            for l in sorted(leads, key=lambda x: (x.get("status") not in ("lead", "confirmed by rule"), x["severity"] != "high")):
                ltv.insert("", "end", iid=l["id"], values=(l["status"], l["source"], l["severity"], l["category"],
                                                           f"{l['file']}:{l['line']}", l["issue"]))
            prec = lead_precision(leads)
            prec_lbl.configure(text="Model right: " + ("; ".join(f"{c} {a}/{a + r}" for c, (a, r) in sorted(prec.items())) or
                                                       "no decisions yet") + ("   " + " | ".join(extra_notes) if extra_notes else ""))

        def on_lead(_e=None):
            l = st["leads"].get((ltv.selection() or [""])[0])
            if l:
                show(ldetail, [(f"{l['id']} — {l['issue']}\n", "h"), ("Line " + str(l["line"]) + " of " + l["file"] + "\n", "q"),
                               (l["quote"] + "\n", "cmd"),
                               (("Check: " + l["check"] + "\n") if l.get("check") else "", "q"),
                               ("Status: " + l["status"] + (" (a fixed pattern matched)" if l["source"] == "rule" else
                                                            " (the model proposed it and the quoted line exists; whether it is a "
                                                            "problem is for you to judge)") + "\n", ""),
                               ("Nothing is changed on the computer. Confirm or reject it below: your decisions measure how "
                                "far to trust the model, category by category.\n", "")])
        ltv.bind("<<TreeviewSelect>>", on_lead)

        def decide(decision):
            lid = (ltv.selection() or [""])[0]
            if lid:
                decide_lead(lid, decision, lnote.get().strip())
                lnote.set("")
                fill_leads()
        lout = []

        def lpoll():
            if not win.winfo_exists():
                return
            if not lout:
                win.after(250, lpoll)
                return
            leads, notes = lout.pop()
            record_leads(leads)
            fill_leads(notes)
            nb.select(tab_l)

        def review():
            paths = filedialog.askopenfilenames(parent=win, title="Review scripts or configuration files")
            if not paths:
                return
            prec_lbl.configure(text="Reviewing (the local model can take a minute per file)…")

            def work():                                      # no Tk calls here
                lout.append(review_paths(list(paths)))
            gc.collect()
            threading.Thread(target=work, daemon=True).start()
            win.after(250, lpoll)
        def review_logs_gui():
            prec_lbl.configure(text="Reading the logs; the local model then reviews the rare lines (up to a minute)…")

            def work():                                      # no Tk calls here
                leads, notes, rare = review_logs()
                if rare and not leads:
                    notes = notes + [f"{len(rare)} rare line(s), none proposed: cybershield logs review lists them"]
                lout.append((leads, notes))
            gc.collect()
            threading.Thread(target=work, daemon=True).start()
            win.after(250, lpoll)
        button(lbar, "Confirm", lambda: decide("confirmed"), True).pack(side="left")
        button(lbar, "Reject", lambda: decide("rejected")).pack(side="left", padx=(6, 0))
        label(lbar, " Note:", 9).pack(side="left")
        tk.Entry(lbar, textvariable=lnote, width=40, bg=CODE, fg=FG, insertbackground=FG, relief="flat").pack(side="left", padx=4)
        prec_lbl.pack(side="left", padx=8)
        fill_leads()
        bottom = tk.Frame(win, bg=BG)
        bottom.pack(side="bottom", fill="x", padx=12, pady=(0, 10))
        button(bottom, t["close"], win.destroy).pack(side="right")
        button(bottom, "Review a script or config…", review).pack(side="right", padx=(0, 8))
        button(bottom, "Review the logs", review_logs_gui).pack(side="right", padx=(0, 8))

        def detection_health_gui():
            return result_window("Detection health — what CyberShield can and cannot see",
                                 detection_health_text(detection_health()) + "\n\n"
                                 + journal_origin_text(*journal_origin_summary(24)), wrap="word")
        button(bottom, "What it can't see", detection_health_gui).pack(side="right", padx=(0, 8))
        button(bottom, "Quick analysis", run_quick, True).pack(side="right", padx=(0, 8))
        label(bottom, "Nothing here changes the computer: you run the fixes. Deep analysis (Lynis): sudo cybershield --host-analyse deep",
              8, fg=MUTED).pack(side="left")
        win.host_state = st
        win.run_quick = run_quick
        win.review_logs = review_logs_gui
        win.detection_health = detection_health_gui
        return win

    state["host_window"] = host_window
    if focus_host:
        root.after(300, host_window)

    state["risk_centre"] = risk_centre
    if focus_risk is not None:
        root.after(300, lambda: risk_centre(focus_risk or None))

    def risk_menu():
        mb = menu_button("Risk ▾")
        menu = tk.Menu(mb, tearoff=0, bg=CARD, fg=FG, activebackground=ACCENT, activeforeground="white")
        menu.add_command(label=t["centre"], command=risk_centre)
        menu.add_command(label=t["controls"], command=controls_window)
        menu.add_command(label=t["profile"], command=profile_window)
        menu.add_command(label=t["privacy"], command=privacy_window)
        menu.add_command(label=t["risks"], command=risks_window)
        menu.add_command(label=t["standards"], command=lambda: result_window(t["standards"], risk_standards_text(), wrap="word"))
        mb.configure(menu=menu)
        return mb

    def run_privileged(mode):
        show(t["running"].format(m=mode))
        for b in root.side_buttons:
            b.configure(state="disabled")

        def work():
            if mode == "doctor":
                code, text = 0, ""
                pkexec = shutil.which("pkexec")
                if pkexec:
                    r = subprocess.run([pkexec, sys.executable, os.path.abspath(__file__), "--doctor"], capture_output=True,
                                       text=True, timeout=300)
                    text = (r.stdout or r.stderr).strip() or f"exit code {r.returncode}"
                else:
                    text = "pkexec is not available. Run in a terminal: sudo cybershield --doctor"
            else:
                code, text = request_scan(mode)
            root.after(0, lambda: done(text))

        def done(text):
            for b in root.side_buttons:
                b.configure(state="normal")
            result_window(t["result"], text)
            draw_lights()
            refresh()
        gc.collect()
        threading.Thread(target=work, daemon=True).start()

    def content_window():
        """Checks the latest signed content pack in the background and shows what it would change (never applies)."""
        lines = [f"Installed content: {content_info().get('content_version', '?')}. Checking the latest signed pack...", ""]

        def work():
            update_content(cfg, None, apply=False, out=lines.append)
        gc.collect()
        th = threading.Thread(target=work, daemon=True)
        th.start()

        def wait():
            if th.is_alive():
                root.after(300, wait)
            else:
                result_window(t["content"], "\n".join(lines) + "\n\nApplying always asks for confirmation in a terminal "
                              "and is recorded in the audit vault; undo with: sudo cybershield --rollback-content")
        wait()

    def academy_window():
        """Modules and lessons on the left, the selected text on the right (teaching, not evidence)."""
        data = load_academy()
        win = tk.Toplevel(root)
        win.title("CyberShield Academy")
        win.geometry(f"1100x{max(520, min(760, root.winfo_screenheight() - 120))}")
        win.configure(bg=BG)
        items = [("overview", None)]
        for m in data["modules"]:
            items.append(("module", m["id"]))
            items += [("lesson", rid) for rid in m.get("lessons", [])]
        cases = load_cases()["cases"]
        if cases:
            items.append(("cases", None))
            items += [("case", c["id"]) for c in cases]
        lst = tk.Listbox(win, width=56, bg=CARD, fg=FG, selectbackground=ACCENT, relief="flat", font=("Sans", 9),
                         highlightthickness=0, exportselection=False)
        titles = {r.get("id"): r.get("title", "") for r in load_sigma_rules("linux")}
        full = set(data.get("lessons", {}))
        for kind, key in items:
            if kind in ("cases", "case"):
                lst.insert("end", "Case studies" if kind == "cases" else
                           f"     {key}  " + next(c["title"] for c in cases if c["id"] == key))
                continue
            lst.insert("end", "Overview and progress" if kind == "overview" else
                       (f"{key}  " + next(m["title"] for m in data["modules"] if m["id"] == key)) if kind == "module" else
                       f"     {key}  {titles.get(key, '')}{'' if key in full else ' (card)'}")
        lst.pack(side="left", fill="y", padx=(10, 4), pady=10)
        txt = tk.Text(win, bg=CARD, fg=FG, relief="flat", wrap="word", font=("Monospace", 9), padx=10, pady=8)
        sb = tk.Scrollbar(win, command=txt.yview)
        txt.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y", pady=10)
        txt.pack(side="left", fill="both", expand=True, pady=10)

        def show(_e=None):
            sel = lst.curselection()
            kind, key = items[sel[0]] if sel else items[0]
            if kind in ("cases", "case"):
                lines = []
                if kind == "case":
                    replay_case(key, out=lines.append)
                body = "\n".join(lines) if kind == "case" else cases_text()
            else:
                body = (academy_text(data=data) if kind == "overview" else academy_text(key, data=data) if kind == "module"
                        else lesson_text(key, jurisdiction(cfg), data=data))
            if kind == "lesson":
                mark_progress(key, "read", utc_stamp())
            txt.configure(state="normal")
            txt.delete("1.0", "end")
            txt.insert("1.0", body + ("\n\nPractice in a terminal: cybershield --lab " + key + "   |   on a real alert: "
                                      "cybershield --lesson ALERT" if kind == "lesson" else ""))
            txt.configure(state="disabled")
        lst.bind("<<ListboxSelect>>", show)
        lst.selection_set(0)
        show()

    def learn_menu():
        """Learning windows grouped in one menu, so the header fits a 1366-pixel screen."""
        mb = menu_button("Learn ▾")
        menu = tk.Menu(mb, tearoff=0, bg=CARD, fg=FG, activebackground=ACCENT, activeforeground="white")
        menu.add_command(label=t["academy"], command=academy_window)
        menu.add_command(label=t["labs"], command=lambda: result_window(t["labs"], lab_list()))
        menu.add_command(label=t["glossary"], command=lambda: result_window(t["glossary"], glossary_text("", jurisdiction(cfg))))
        mb.configure(menu=menu)
        return mb

    def alerts_menu():
        """Questions about the alerts and the daily summary (the model only writes the filter; the program searches)."""
        mb = menu_button("Alerts ▾")
        menu = tk.Menu(mb, tearoff=0, bg=CARD, fg=FG, activebackground=ACCENT, activeforeground="white")
        menu.add_command(label="Daily summary (yesterday)",
                         command=lambda: result_window("Daily summary", daily_summary_text(daily_summary(cfg))))
        menu.add_command(label="Today so far",
                         command=lambda: result_window("Today so far", daily_summary_text(
                             daily_summary(cfg, day=_local_now().date()))))
        menu.add_command(label="Ask about the alerts…", command=ask_alerts_gui)
        mb.configure(menu=menu)
        return mb

    ask_out = []

    def ask_alerts_gui(question=None):
        from tkinter import simpledialog
        question = question or simpledialog.askstring(
            "Ask about the alerts", "For example: what happened last night?  high alerts this week?  anything about ssh "
            "today?", parent=root)
        if not question or not question.strip():
            return None
        started = time.monotonic()
        win = result_window("Ask about the alerts", f"QUESTION: {question}\n\nReading the question… (with the local model "
                                                     "this takes a few seconds to a minute on the CPU)")

        def work():                                          # no Tk calls here
            try:
                ask_out.append(ask_alerts_text(question, *ask_alerts(cfg, question)))
            except Exception as e:  # noqa: BLE001 - shown in the window, never a hang
                ask_out.append(f"QUESTION: {question}\n\nCould not search: {e}")
        threading.Thread(target=work, daemon=True).start()

        def poll():
            if not win.winfo_exists():
                return
            box = next((w for w in win.winfo_children() if w.winfo_class() == "Text"), None) or next(
                (w for f in win.winfo_children() for w in f.winfo_children() if w.winfo_class() == "Text"), None)
            if not ask_out:
                if box is not None:
                    box.configure(state="normal")
                    box.delete("1.0", "end")
                    box.insert("1.0", f"QUESTION: {question}\n\nReading the question… {int(time.monotonic() - started)} s")
                    box.configure(state="disabled")
                root.after(1000, poll)
                return
            if box is not None:
                box.configure(state="normal")
                box.delete("1.0", "end")
                box.insert("1.0", ask_out.pop())
                box.configure(state="disabled")
        root.after(500, poll)
        return win
    root.ask_alerts = ask_alerts_gui

    def system_menu():
        """Scans, the self-check and content updates: actions that need root, grouped so the side bar fits 600 pixels."""
        mb = menu_button("System ▾")
        menu = tk.Menu(mb, tearoff=0, bg=CARD, fg=FG, activebackground=ACCENT, activeforeground="white")
        menu.add_command(label=t["quick"], command=lambda: run_privileged("quick"))
        menu.add_command(label=t["full"], command=lambda: run_privileged("full"))
        menu.add_command(label=t["doctor"], command=lambda: run_privileged("doctor"))
        menu.add_command(label=t["content"], command=lambda: content_window())
        mb.configure(menu=menu)
        return mb

    def section(text):
        return tk.Label(actions, text=text.upper(), bg=SIDE, fg=MUTED, font=("Sans", GUI_MIN_FONT, "bold"), anchor="w")
    side = [section("Overview"),
            button(actions, t["refresh"], lambda: (draw_lights(), refresh())),
            section("Alerts"), alerts_menu(),
            section("Investigate"),
            button(actions, "Host & Exposure", lambda: host_window()),
            button(actions, t["reports"], lambda: result_window(t["reports"], reports_overview(cfg) + "\n\n" + "-" * 78
                                                                  + "\n\n" + report_guide_text(jurisdiction(cfg)))),
            section("Learn"), learn_menu(),
            section("Assistant and risk"), risk_menu(),
            section("System"), system_menu()]
    for w in side:
        w.pack(side="top", fill="x", pady=(10, 2) if w.winfo_class() == "Label" else (0, 6))
    root.side_buttons = [w for w in side if w.winfo_class() != "Label"]
    det.bind("<<TreeviewSelect>>", on_detection)
    det.bind("<Double-1>", open_triage)
    act.bind("<<TreeviewSelect>>", on_activity)
    hours_box.bind("<<ComboboxSelected>>", refresh)
    hours_box.bind("<Return>", refresh)
    n_box.configure(command=refresh)
    n_box.bind("<Return>", refresh)

    def tick():
        refresh()
        root.after(refresh_ms, tick)
    draw_lights()
    tick()
    if os.environ.get("CYBERSHIELD_DASHBOARD_SHOT"):          # tests/screenshots: select the first rows, then stay open
        def select_first():
            if det.get_children():
                det.selection_set(det.get_children()[0])
            if act.get_children() and os.environ.get("CYBERSHIELD_DASHBOARD_SHOT") == "activity":
                act.selection_set(act.get_children()[0])
        root.after(500, select_first)
    root.mainloop()
    return 0
