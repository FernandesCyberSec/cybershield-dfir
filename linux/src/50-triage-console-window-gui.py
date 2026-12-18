

# --------------------------------------------------------------------------- triage console window (GUI)

def launch_triage_gui(alert_data, cfg=None, start_tab=None):
    cfg = cfg or load_config()
    lang = "EN"
    t = UI[lang]
    if os.geteuid() == 0 and not os.environ.get("CYBERSHIELD_ALLOW_ROOT_GUI"):
        print("Refusing to run the graphical console as root. Run 'cybershield --triage' as your normal user.", file=sys.stderr)
        return 1
    try:
        import tkinter as tk
        from tkinter import messagebox, ttk
        root = tk.Tk()
    except Exception as e:  # noqa: BLE001 - no tkinter or no display
        print(f"Graphical console unavailable ({e}); exporting the incident report instead.", file=sys.stderr)
        print(execute_forensic_action("incident", alert_data, cfg))
        return 0

    iocs = extract_iocs(alert_data.get("details", ""))
    block_ip = next((ip for ip in iocs["ips"] if blockable_ip(ip)), None)
    P = GUI_PALETTE
    BG_MAIN, BG_CARD, BG_CODE, BG_BAR, BORDER = P["bg"], P["card"], P["code"], P["bar"], P["edge"]
    FG_TEXT, FG_MUTED, ACCENT, BTN_SEC, DANGER = P["fg"], P["muted"], P["accent"], P["button"], "#b62324"
    root.title(t["title"])
    # Fit small screens (e.g. 1366x768 with a panel): never taller than the screen; the bottom bars are packed first
    # (side=bottom), so when space is short the tabs shrink instead of the buttons and footer disappearing.
    root.geometry(f"980x{max(560, min(780, root.winfo_screenheight() - 90))}")
    root.configure(bg=BG_MAIN)

    def draw_icon(cv, ok=False):
        cv.delete("all")
        if ok:
            cv.create_line(3, 8, 6, 11, 13, 4, fill="#3fb950", width=1.6, capstyle="round", joinstyle="round")
        else:
            cv.create_line(3, 5, 3, 13, 11, 13, fill=FG_MUTED, width=1.2)
            cv.create_rectangle(6, 2, 13, 10, outline=FG_MUTED, fill=BG_BAR, width=1.2)

    def copy_code(txt_cmd, cv):
        root.clipboard_clear()
        root.clipboard_append(txt_cmd)
        root.update()
        draw_icon(cv, True)
        root.after(1400, lambda: draw_icon(cv, False))

    def code_step(parent, title_lbl, cmd_block, wrap=890):
        tk.Label(parent, text=title_lbl, bg=BG_MAIN, fg=FG_TEXT, font=("Sans", 9, "bold"), justify="left",
                 wraplength=wrap).pack(anchor="w", pady=(8, 3))
        box = tk.Frame(parent, bg=BG_CODE, highlightbackground=BORDER, highlightthickness=1)
        box.pack(fill="x", pady=(0, 4))
        tk.Label(box, text=cmd_block, bg=BG_CODE, fg=FG_TEXT, font=("Monospace", GUI_MIN_FONT), justify="left", anchor="w", wraplength=wrap, padx=10, pady=8).pack(anchor="w", fill="x")
        bar = tk.Frame(box, bg=BG_BAR, height=24)
        bar.pack(fill="x")
        tk.Label(bar, text=t["caution"], bg=BG_BAR, fg=FG_MUTED, font=("Sans", GUI_MIN_FONT), padx=10).pack(side="left", pady=3)
        cv = tk.Canvas(bar, width=16, height=16, bg=BG_BAR, highlightthickness=0, cursor="hand2")
        draw_icon(cv, False)
        cv.bind("<Button-1>", lambda e, c=cmd_block, w=cv: copy_code(c, w))
        cv.pack(side="right", padx=10, pady=3)

    def card(parent, text, mono=False, wrap=900):
        f = tk.Frame(parent, bg=BG_CARD, padx=12, pady=10, highlightbackground=BORDER, highlightthickness=1)
        f.pack(fill="x", pady=(2, 4))
        tk.Label(f, text=text, bg=BG_CARD, fg=FG_TEXT, font=("Monospace" if mono else "Sans", 8), justify="left", anchor="w", wraplength=wrap).pack(anchor="w")

    sev, cvss_v = str(alert_data.get("severity", "MEDIUM")).upper(), alert_data.get("cvss", "n/a")
    top = tk.Frame(root, bg=BG_CARD, padx=16, pady=10, highlightbackground=BORDER, highlightthickness=1)
    top.pack(fill="x")
    tk.Label(top, text=t["header"], bg=BG_CARD, fg=FG_TEXT, font=("Sans", 9, "bold")).pack(side="left")
    band, band_bg, band_fg = severity_band(cvss_v)
    tk.Label(top, text=f"  {band}  |  SCORE {cvss_v}  ", bg=band_bg, fg=band_fg, font=("Sans", GUI_MIN_FONT, "bold"), padx=8, pady=3).pack(side="right")

    apply_gui_theme(root, ttk)
    nb = ttk.Notebook(root)
    nb.pack(fill="both", expand=True, padx=14, pady=(8, 2))
    tabs = [tk.Frame(nb, bg=BG_MAIN, padx=10, pady=6) for _ in range(len(t["tabs"]))]
    for frame, label in zip(tabs, t["tabs"]):
        nb.add(frame, text=label)

    analyst, host = getpass.getuser(), os.uname().nodename
    case_hint = f"CASE-{alert_data.get('id', 'manual')}-<UTC>"
    src = ", ".join(iocs["ips"]) or f"{host} (local)"
    tgt = ", ".join(iocs["users"]) or "-"
    actor = ", ".join(iocs["actors"]) or "-"
    card(tabs[0], (f"INCIDENT TRIAGE (NIST SP 800-61r3)\nRule: {alert_data.get('id', 'manual')} — {alert_data.get('title', 'Security event')}\n"
                   f"Detected: {alert_data.get('timestamp', utc_stamp())} | Host: {host} | Analyst: {analyst}\n"
                   f"Score: {cvss_v}/10 [{sev}] (rule-assigned, CVSS scale) | SLA: {alert_data.get('sla', 'n/a')}\n"
                   f"MITRE ATT&CK: {alert_data.get('tactic', 'n/a')} | {alert_data.get('mitre', 'n/a')}\n"
                   f"Weakness: {alert_data.get('cwe') or alert_data.get('cve', 'n/a')}\n"
                   f"Source: {src} | Acting user: {actor} -> Target account: {tgt}\nLog source: {alert_data.get('source', alert_data.get('logsource', 'n/a'))}\n"
                   f"Related provisions: {alert_data.get('compliance', 'n/a')}"
                   + (f"\nProcess tree: {alert_data['lineage']}" if alert_data.get("lineage") else "")
                   + (f"\nOrigin of the log line: {alert_data['origin']}" if alert_data.get("origin") else "")
                   + (f"\nKnown false positives: {known_false_positives(alert_data)}" if known_false_positives(alert_data) else "")
                   + (f"\nAnalyst note: {alert_data['note']}" if alert_data.get("note") else "")), mono=True)
    code_step(tabs[0], t["s1"], "who -a")
    code_step(tabs[0], t["s2"], "last -n 5")
    if block_ip:
        code_step(tabs[0], t["s3_ip"], f"sudo ufw prepend deny from {block_ip} to any")
    elif inspection_commands(alert_data):
        code_step(tabs[0], t["s3_inspect"], inspection_commands(alert_data))
    else:
        code_step(tabs[0], t["s3_local"], "passwd\nsudo visudo -c && sudo grep -rv '^#' /etc/sudoers.d/")
    tk.Label(tabs[0], text=f"Log: {alert_data.get('details', '')}", bg=BG_MAIN, fg=FG_MUTED, font=("Monospace", GUI_MIN_FONT), wraplength=900, justify="left", anchor="w").pack(anchor="w", pady=(6, 0))

    case_var = f'CASE="$HOME/Desktop/evidence/{case_hint}"'
    card(tabs[1], f"ISO/IEC 27037:2012 6.8 · RFC 3227 Section 2.1 — {t['vol_obj']}")
    code_step(tabs[1], t["v1"], 'sudo cybershield --volatile /mnt/cs-offline            # all seven steps, as root, onto an external disk\n'
                                f'{case_var}\nmkdir -p "$CASE/01_IMMUTABLE_MASTER" "$CASE/02_WORKING_COPY"\n'
                                'ss -tunap > "$CASE/01_IMMUTABLE_MASTER/volatile_network_sockets.txt"      # 1 sessions\n'
                                'ip -s neigh show > "$CASE/01_IMMUTABLE_MASTER/volatile_arp_cache.txt"     # 2 ARP and routes\n'
                                'ip -4 route show table all > "$CASE/01_IMMUTABLE_MASTER/volatile_routes_ipv4.txt"\n'
                                'who -a > "$CASE/01_IMMUTABLE_MASTER/volatile_sessions.txt"               # 4 sessions, processes\n'
                                'ps auxww > "$CASE/01_IMMUTABLE_MASTER/volatile_processes.txt"\n'
                                '(cd "$CASE/01_IMMUTABLE_MASTER" && sha256sum -- volatile_* >> ACQUISITION.sha256)   # hash at once')
    code_step(tabs[1], t["v2"], 'ps auxww | grep <process_name>\nsudo cp -p /proc/<PID>/exe "$CASE/01_IMMUTABLE_MASTER/binary.dump"\n'
                                '(cd "$CASE/01_IMMUTABLE_MASTER" && sudo sha256sum -- binary.dump | sudo tee -a ACQUISITION.sha256)')
    code_step(tabs[1], t["v3"], 'sudo gcore -o "$CASE/01_IMMUTABLE_MASTER/ram_memory" <PID>\n'
                                '(cd "$CASE/01_IMMUTABLE_MASTER" && sudo sha256sum -- ram_memory.<PID> | sudo tee -a ACQUISITION.sha256)')
    code_step(tabs[1], t["v4"], 'cp -p "$CASE"/01_IMMUTABLE_MASTER/* "$CASE/02_WORKING_COPY/"\n'
                                '(cd "$CASE/02_WORKING_COPY" && sha256sum -c ../01_IMMUTABLE_MASTER/ACQUISITION.sha256)   # copies match\n'
                                'strings "$CASE/02_WORKING_COPY/ram_memory.<PID>" | grep -E "https?://|([0-9]{1,3}\\.){3}[0-9]{1,3}"')

    card(tabs[2], f"ISO/IEC 27037:2012 6.1 — {t['cus_obj']}")
    code_step(tabs[2], t["c1"], f'{case_var}\nmkdir -p "$CASE/01_IMMUTABLE_MASTER" "$CASE/02_WORKING_COPY"')
    code_step(tabs[2], t["c2"], '(cd "$CASE/01_IMMUTABLE_MASTER" && sha256sum -- volatile_* > CHAIN-OF-CUSTODY.sha256)\ndate -u > "$CASE/SEALED-AT-UTC.txt"')
    code_step(tabs[2], t["c3"], 'cp -p "$CASE"/01_IMMUTABLE_MASTER/volatile_* "$CASE/02_WORKING_COPY/"\n'
                                '(cd "$CASE/02_WORKING_COPY" && sha256sum -c ../01_IMMUTABLE_MASTER/CHAIN-OF-CUSTODY.sha256)')
    code_step(tabs[2], t["c4"], 'chmod a-w "$CASE"/01_IMMUTABLE_MASTER/*\nsudo chattr +i "$CASE"/01_IMMUTABLE_MASTER/* && lsattr "$CASE/01_IMMUTABLE_MASTER"')
    reports_dir = shlex.quote(os.path.join(evidence_base(cfg), REPORTS_DIR))
    code_step(tabs[2], t["c5"], f'REPORT="$(ls -t {reports_dir}/*.pdf | head -1)"   # the export does steps a-b by itself\n'
                                'sha256sum -- "$REPORT" > "$REPORT.sha256"            # a) hash (sha256sum format)\n'
                                'sudo cybershield --seal-report "$REPORT"              # b) seal the hash in the audit vault\n'
                                'sha256sum -c "$REPORT.sha256" && sudo cybershield --verify-report "$REPORT"   # c) verify')
    code_step(tabs[2], t["c6"], 'sudo cybershield --custody-transfer "$CASE" --to /mnt/nas/evidence --purpose "Copy for analysis"\n'
                                'sudo cybershield --custody "$CASE"      # each exhibit, its integrity now, every movement')

    # 4. Learn: questions and answers about this alert, with each step's command (copy icon) and its reason
    # (teaching, never part of the evidence). Scrollable: the lesson is longer than the window.
    blocks = learn_blocks(alert_data, jurisdiction(cfg), cfg=cfg)
    think_first = bool(load_progress().get("think_first"))
    if not blocks:
        card(tabs[3], t["l_none"])
    else:
        l_canvas = tk.Canvas(tabs[3], bg=BG_MAIN, highlightthickness=0)
        l_scroll = tk.Scrollbar(tabs[3], command=l_canvas.yview)
        l_canvas.configure(yscrollcommand=l_scroll.set)
        l_scroll.pack(side="right", fill="y")
        l_canvas.pack(side="left", fill="both", expand=True)
        l_inner = tk.Frame(l_canvas, bg=BG_MAIN)
        l_win = l_canvas.create_window((0, 0), window=l_inner, anchor="nw")
        l_inner.bind("<Configure>", lambda e: l_canvas.configure(scrollregion=l_canvas.bbox("all")))
        l_canvas.bind("<Configure>", lambda e: l_canvas.itemconfigure(l_win, width=e.width))

        def l_wheel(e):
            if l_canvas.winfo_exists():
                l_canvas.yview_scroll(-3 if (getattr(e, "num", 0) == 4 or getattr(e, "delta", 0) > 0) else 3, "units")
        for seq in ("<Button-4>", "<Button-5>", "<MouseWheel>"):
            l_canvas.bind_all(seq, lambda e: l_wheel(e) if str(nb.select()) == str(tabs[3]) else None, add="+")
        for b in blocks:
            if b[0] == "step":
                code_step(l_inner, b[1], b[2], wrap=850)
                if b[2].startswith("cybershield --risks RSK-"):
                    sid = b[2].split()[-1]
                    tk.Button(l_inner, text=f"Open {sid} in the risk centre", bg="#1f6feb", fg="white", relief="flat",
                              activebackground="#388bfd", activeforeground="white", padx=12, pady=4, cursor="hand2",
                              font=("Sans", 9, "bold"), command=lambda s_=sid: subprocess.Popen(
                                  [sys.executable, os.path.abspath(__file__), "--risk-centre-gui", s_])).pack(anchor="w", pady=(0, 6))
            elif think_first and b[1].split("\n", 1)[0].endswith("?") and "\n" in b[1]:
                q, answer = b[1].split("\n", 1)
                f = tk.Frame(l_inner, bg=BG_CARD, padx=12, pady=10, highlightbackground=BORDER, highlightthickness=1)
                f.pack(fill="x", pady=(2, 4))
                tk.Label(f, text=q, bg=BG_CARD, fg=FG_TEXT, font=("Sans", GUI_MIN_FONT, "bold"), justify="left", anchor="w",
                         wraplength=850).pack(anchor="w")
                hint = tk.Label(f, text="Think about your answer first, then:", bg=BG_CARD, fg=FG_MUTED, font=("Sans", GUI_MIN_FONT))
                hint.pack(anchor="w", pady=(4, 2))
                ans_lbl = tk.Label(f, text=answer, bg=BG_CARD, fg=FG_TEXT, font=("Monospace" if q.startswith("1. ") else "Sans", 8),
                                   justify="left", anchor="w", wraplength=850)

                def reveal(btn, lbl=ans_lbl, h=hint):
                    h.destroy()
                    btn.destroy()
                    lbl.pack(anchor="w")
                show_btn = tk.Button(f, text="Show answer", bg="#262b33", fg="white", relief="flat", padx=10, pady=2,
                                     cursor="hand2", font=("Sans", GUI_MIN_FONT, "bold"))
                show_btn.configure(command=lambda b_=show_btn: reveal(b_))
                show_btn.pack(anchor="w")
            else:
                card(l_inner, b[1], mono=b[1].startswith("1. WHAT HAPPENED?"), wrap=850)

    # 5. Reports: what protects each report and how to read and check one (teaching, not evidence)
    rep_box = tk.Text(tabs[4], bg=BG_CODE, fg=FG_TEXT, relief="flat", wrap="word", font=("Monospace", 9), padx=10, pady=8,
                      insertbackground=FG_TEXT)
    rep_scroll = tk.Scrollbar(tabs[4], command=rep_box.yview)
    rep_box.configure(yscrollcommand=rep_scroll.set)
    rep_scroll.pack(side="right", fill="y")
    rep_box.pack(fill="both", expand=True)
    rep_box.insert("1.0", reports_overview(cfg) + "\n\n" + "-" * 78 + "\n\n" + report_guide_text(jurisdiction(cfg)))
    rep_box.configure(state="disabled")

    # 6. Response: the playbook for this alert, commands filled from its log line, steps already recorded
    pb_box = tk.Text(tabs[5], bg=BG_CODE, fg=FG_TEXT, relief="flat", wrap="word", font=("Monospace", 9), padx=10, pady=8,
                     insertbackground=FG_TEXT)
    pb_scroll = tk.Scrollbar(tabs[5], command=pb_box.yview)
    pb_box.configure(yscrollcommand=pb_scroll.set)
    pb_scroll.pack(side="right", fill="y")
    pb_box.pack(fill="both", expand=True)
    pb_box.insert("1.0", playbook_text(alert_data, cfg))
    pb_box.configure(state="disabled")

    # 7. Risk: what this alert means for the risk register (computed in the background: the assessment takes seconds)
    rk_bar = tk.Frame(tabs[6], bg=BG_MAIN)
    rk_bar.pack(side="bottom", fill="x", pady=(6, 0))
    rk_box = tk.Text(tabs[6], bg=BG_CODE, fg=FG_TEXT, relief="flat", wrap="word", font=("Sans", 9), padx=10, pady=8,
                     insertbackground=FG_TEXT)
    rk_box.tag_configure("q", font=("Sans", 9, "bold"), foreground="#79c0ff", spacing1=6)
    rk_box.tag_configure("h", font=("Sans", 10, "bold"))
    rk_scroll = tk.Scrollbar(tabs[6], command=rk_box.yview)
    rk_box.configure(yscrollcommand=rk_scroll.set)
    rk_scroll.pack(side="right", fill="y")
    rk_box.pack(fill="both", expand=True)
    rk_box.insert("1.0", "Assessing the controls and the risk register (a few seconds)…")
    rk_box.configure(state="disabled")
    rk_risks = alert_risks(alert_data.get("id", ""))
    rk_done = []
    if rk_risks:
        tk.Button(rk_bar, text=f"Open {rk_risks[0]['id']} in the risk centre", bg=ACCENT, fg="#ffffff", relief="flat", padx=12, pady=4,
                  font=("Sans", 9, "bold"), command=lambda: subprocess.Popen(
                      [sys.executable, os.path.abspath(__file__), "--risk-centre-gui", rk_risks[0]["id"]])).pack(side="left")

    def rk_export():
        if rk_done:
            ok, msg = export_risk_report(cfg, None, rk_done[0][0], rk_done[0][1])
            (messagebox.showinfo if ok else messagebox.showwarning)("Risk report", msg)
    tk.Button(rk_bar, text="Export risk report (PDF)", bg=BTN_SEC, fg=FG_TEXT, relief="flat", padx=12, pady=4,
              command=rk_export).pack(side="left", padx=(8, 0))

    def rk_work():                                          # no Tk calls here: Tkinter is not thread-safe
        try:
            res = assess_controls()
            rows = risk_register(res, detections_by_rule(cfg))
            rk_done.append((res, rows, load_risk_profile()))
        except Exception as e:  # noqa: BLE001 - shown in the tab instead of a traceback
            rk_done.append((None, None, str(e)))

    def rk_poll():
        if not rk_box.winfo_exists():
            return
        if not rk_done:
            rk_after[:] = [rk_box.after(150, rk_poll)]
            return
        res, rows, prof = rk_done[0]
        rk_box.configure(state="normal")
        rk_box.delete("1.0", "end")
        if res is None:
            rk_box.insert("end", f"The risk register could not be computed here: {prof}")
        else:
            mine = [(sc, r) for sc, r in rows if sc["id"] in {x["id"] for x in rk_risks}]
            if not mine:
                rk_box.insert("end", "This rule feeds no risk scenario\n", "h")
                rk_box.insert("end", "It watches the computer's health or a step no scenario covers yet; it does not change the risk "
                                     "register. The register and its decisions: Dashboard > Risk > Risk centre.\n")
            for sc, r in mine:
                rk_box.insert("end", f"{sc['id']} {sc['title']}: residual {r['residual']} ({risk_level(r['residual'])}), "
                                     f"inherent {r['inherent']} ({risk_level(r['inherent'])})\n", "h")
                rk_box.insert("end", "What this alert does to it\n", "q")
                rk_box.insert("end", "Until it is closed as false positive or benign, this alert counts as evidence: a queued alert raises "
                                     "the scenario's likelihood by 1, and by 2 once one is confirmed as a true positive. Close it with the "
                                     "right verdict and a note so the register stays honest.\n")
                for q, a in scenario_qa(sc, r, res, prof, None):
                    if q in ("Why this likelihood?", "Is it within appetite?", "Who owns it, and when is it reviewed?",
                             "Which treatment, and why not the others?", "What early warning would I see?"):
                        rk_box.insert("end", q + "\n", "q")
                        rk_box.insert("end", str(a) + "\n")
                rk_box.insert("end", "\n")
            rk_box.insert("end", "Educational self-assessment: not an audit, insurance or certification opinion.")
        rk_box.configure(state="disabled")
    rk_after = []
    gc.collect()                                            # free old Tk objects here, never in the worker
    threading.Thread(target=rk_work, daemon=True).start()
    rk_after.append(rk_box.after(150, rk_poll))

    def rk_cancel(_e=None):
        for i in rk_after:
            try:
                rk_box.after_cancel(i)
            except tk.TclError:
                pass
    rk_box.bind("<Destroy>", rk_cancel)

    # 8. Assistant: the local model explains THIS alert, its rule card and the risks (and euros) it touches
    ai_conf = load_assistant_config()
    ai_top = tk.Frame(tabs[7], bg=BG_MAIN)
    ai_top.pack(fill="x")
    tk.Label(ai_top, text=("Local model: " + os.path.basename(ai_conf["model"])) if ai_conf.get("model") else
             "The assistant is not set up yet: bash tools/install_assistant.sh (or cybershield --assistant-setup)",
             bg=BG_MAIN, fg=FG_MUTED, font=("Sans", GUI_MIN_FONT), anchor="w").pack(fill="x")
    ai_q = tk.StringVar(value="What does this alert mean, and what should I check before deciding?")
    ai_hyp, ai_tutor = tk.StringVar(), tk.BooleanVar(value=False)
    quick = tk.Frame(ai_top, bg=BG_MAIN)
    quick.pack(fill="x", pady=(4, 2))
    for short, qtext in (("What does it mean?", "What does this alert mean, and what should I check before deciding?"),
                         ("Risks and cost?", "Which risks does it touch, and what could they cost in a year?"),
                         ("Attacker's next step?", "What would an attacker do next, and what would I see?"),
                         ("Rule card for a beginner", "Explain the rule card to a beginner.")):
        tk.Button(quick, text=short, bg=BTN_SEC, fg=FG_TEXT, relief="flat", padx=8, pady=2,
                  font=("Sans", GUI_MIN_FONT), command=lambda q=qtext: (ai_q.set(q), ai_ask())).pack(side="left", padx=(0, 6))
    row1 = tk.Frame(ai_top, bg=BG_MAIN)
    row1.pack(fill="x", pady=2)
    tk.Label(row1, text="Question", bg=BG_MAIN, fg=FG_TEXT, font=("Sans", 9), width=10, anchor="w").pack(side="left")
    ai_q_entry = tk.Entry(row1, textvariable=ai_q, bg=BG_CODE, fg=FG_TEXT, insertbackground=FG_TEXT, relief="flat")
    ai_q_entry.pack(side="left", fill="x", expand=True)
    ai_q_entry.bind("<Return>", lambda _e: ai_ask())
    row2 = tk.Frame(ai_top, bg=BG_MAIN)
    row2.pack(fill="x", pady=2)
    tk.Checkbutton(row2, text="Tutor: my hypothesis", variable=ai_tutor, bg=BG_MAIN, fg=FG_TEXT, selectcolor=BG_CODE,
                   activebackground=BG_MAIN, activeforeground=FG_TEXT, highlightthickness=0).pack(side="left")
    ai_hyp_entry = tk.Entry(row2, textvariable=ai_hyp, bg=BG_CODE, fg=FG_TEXT, insertbackground=FG_TEXT, relief="flat")
    ai_hyp_entry.pack(side="left", fill="x", expand=True)
    ai_hyp_entry.bind("<Return>", lambda _e: ai_ask())
    ai_box = tk.Text(tabs[7], bg=BG_CODE, fg=FG_TEXT, relief="flat", wrap="word", font=("Sans", 9), padx=10, pady=8,
                     insertbackground=FG_TEXT)
    ai_scroll = tk.Scrollbar(tabs[7], command=ai_box.yview)
    ai_box.configure(yscrollcommand=ai_scroll.set)

    def ai_show(txt):
        ai_box.configure(state="normal")
        ai_box.delete("1.0", "end")
        ai_box.insert("1.0", txt)
        ai_box.configure(state="disabled")
    ai_out, ai_after, ai_busy = [], [], []

    def ai_poll():
        if not ai_box.winfo_exists():
            return
        if not ai_out:
            ai_show(assistant_wait_text(time.monotonic() - ai_busy[0]))
            ai_after[:] = [ai_box.after(1000, ai_poll)]
            return
        ai_show(ai_out.pop())
        ai_busy.clear()
        ai_btn.configure(state="normal")

    def ai_ask():
        if ai_busy:                                         # one question at a time
            return
        q, tutor, hyp_text = ai_q.get().strip(), ai_tutor.get(), ai_hyp.get().strip()
        problem = assistant_input_problem(q, tutor, hyp_text)
        if problem:
            ai_show(problem)
            (ai_hyp_entry if q else ai_q_entry).focus_set()
            return
        hyp = hyp_text if tutor else None
        ai_busy[:] = [time.monotonic()]
        ai_show(assistant_wait_text(0))
        ai_btn.configure(state="disabled")
        snapshot = dict(alert_data)

        def work():                                         # no Tk calls here
            try:
                ai_out.append(ask_assistant(cfg, q, None, hyp, alert=snapshot)[1])
            except Exception as e:  # noqa: BLE001 - shown in the tab
                ai_out.append(f"The assistant failed: {e}")
        gc.collect()
        threading.Thread(target=work, daemon=True).start()
        ai_after[:] = [ai_box.after(1000, ai_poll)]
    ai_bar = tk.Frame(tabs[7], bg=BG_MAIN)
    ai_bar.pack(side="bottom", fill="x", pady=(6, 0))
    ai_btn = tk.Button(ai_bar, text="Ask the assistant", bg=ACCENT, fg="#ffffff", relief="flat", padx=12, pady=4,
                       font=("Sans", 9, "bold"), command=ai_ask)
    ai_btn.pack(side="left")
    tk.Label(ai_bar, text="AI draft from CyberShield's data: it explains, you decide. Not evidence.", bg=BG_MAIN, fg=FG_MUTED,
             font=("Sans", GUI_MIN_FONT)).pack(side="left", padx=10)
    ai_scroll.pack(side="right", fill="y")
    ai_box.pack(fill="both", expand=True, pady=(4, 0))
    ai_show("Press a quick question above, or write one and press Enter or 'Ask the assistant'.\n\nThe model is given this alert (as data, "
            "never as instructions), its rule card, the risk scenarios the rule watches with their euro figures (FAIR), the "
            "controls not passing, insurance readiness and third parties. It cites them as [S1], [S2]…, gives no verdict and "
            "writes no command that CyberShield did not vet. Your verdict stays yours.")

    def ai_cancel(_e=None):
        for i in ai_after:
            try:
                ai_box.after_cancel(i)
            except tk.TclError:
                pass
    ai_box.bind("<Destroy>", ai_cancel)
    if start_tab and 0 <= start_tab - 1 < len(tabs):
        nb.select(tabs[start_tab - 1])

    f_info = tk.Frame(root, bg=BG_MAIN, padx=16)
    tk.Label(f_info, text=t["edu"], bg=BG_MAIN, fg=FG_MUTED, font=("Sans", GUI_MIN_FONT)).pack(side="left")
    tk.Label(f_info, text="Designed with ♥ by jpg.fernandes@gmail.com", bg=BG_MAIN, fg=FG_MUTED, font=("Sans", GUI_MIN_FONT)).pack(side="right")

    btn_bar = tk.Frame(root, bg=BG_CARD, padx=16, pady=10, highlightbackground=BORDER, highlightthickness=1)
    btn_bar.pack(side="bottom", fill="x", pady=(4, 0), before=nb)
    f_info.pack(side="bottom", fill="x", before=nb)
    tk.Button(btn_bar, text=t["close"], bg=BTN_SEC, fg=FG_TEXT, relief="flat", padx=18, pady=6, command=root.destroy).pack(side="left")

    def do_block():
        if not messagebox.askyesno("CyberShield DFIR", t["confirm"].format(ip=block_ip)):
            return
        ok, msg = request_block(block_ip, cfg)
        (messagebox.showinfo if ok else messagebox.showerror)("CyberShield DFIR", msg)

    if block_ip:
        tk.Button(btn_bar, text=t["block"].format(ip=block_ip), bg=DANGER, fg="#ffffff", relief="flat", padx=14, pady=6,
                  font=("Sans", 9, "bold"), command=do_block).pack(side="left", padx=(10, 0))

    digest = alert_data.get("entry_digest")

    def do_ack():
        ok, msg = request_triage("ack", digest)
        (messagebox.showinfo if ok else messagebox.showerror)("CyberShield DFIR", msg)

    def do_close():
        dlg = tk.Toplevel(root, bg=BG_CARD, padx=16, pady=12)
        dlg.title(t["close_case"])
        dlg.transient(root)
        verdict = tk.StringVar(value="fp")
        for key in ("tp", "fp", "benign"):
            tk.Radiobutton(dlg, text=t["verdicts"][key], variable=verdict, value=key, bg=BG_CARD, fg=FG_TEXT,
                           selectcolor=BG_CODE, activebackground=BG_CARD, anchor="w").pack(fill="x")
        tk.Label(dlg, text=t["note"], bg=BG_CARD, fg=FG_MUTED, anchor="w").pack(fill="x", pady=(8, 0))
        note = tk.Entry(dlg, width=60, bg=BG_CODE, fg=FG_TEXT, insertbackground=FG_TEXT)
        note.pack(fill="x")

        def submit():
            ok, msg = request_triage("close", digest, verdict.get(), note.get())
            (messagebox.showinfo if ok else messagebox.showerror)("CyberShield DFIR", msg)
            dlg.destroy()

        tk.Button(dlg, text=t["close_case"], bg=ACCENT, fg="#ffffff", relief="flat", padx=14, pady=5, command=submit).pack(anchor="e", pady=(10, 0))

    def fmt_score_ui(v):
        return t["popup_off"] if v is None else f"≥ {v:.1f}"

    popup_btn = tk.Button(btn_bar, text=t["popup_btn"].format(v=fmt_score_ui(auto_open_threshold(cfg))), bg=BTN_SEC, fg=FG_TEXT,
                          relief="flat", padx=12, pady=6)

    def do_popup():
        current = auto_open_threshold(load_config())
        dlg = tk.Toplevel(root, bg=BG_CARD, padx=16, pady=12)
        dlg.title(t["popup_btn"].format(v=fmt_score_ui(current)))
        dlg.transient(root)
        tk.Label(dlg, text=t["popup_title"], bg=BG_CARD, fg=FG_TEXT, anchor="w", font=("Sans", 9, "bold")).pack(fill="x", pady=(0, 6))
        presets = {"off" if v is None else f"{v:.1f}": v for v in AUTO_OPEN_PRESETS}
        initial = "off" if current is None else f"{current:.1f}"
        choice = tk.StringVar(value=initial if initial in presets else "custom")
        custom_val = tk.StringVar()
        band_txt = tk.StringVar()
        for v in AUTO_OPEN_PRESETS:
            tk.Radiobutton(dlg, text=t["popup_choices"][v], variable=choice, value="off" if v is None else f"{v:.1f}", bg=BG_CARD,
                           fg=FG_TEXT, selectcolor=BG_CODE, activebackground=BG_CARD, anchor="w").pack(fill="x")
        row = tk.Frame(dlg, bg=BG_CARD)
        row.pack(fill="x", pady=(4, 0))
        tk.Radiobutton(row, text=t["popup_custom"], variable=choice, value="custom", bg=BG_CARD, fg=FG_TEXT,
                       selectcolor=BG_CODE, activebackground=BG_CARD, anchor="w").pack(side="left")
        spin = tk.Spinbox(row, from_=0.0, to=10.0, increment=0.1, width=5, textvariable=custom_val, bg=BG_CODE, fg=FG_TEXT,
                          insertbackground=FG_TEXT, buttonbackground=BTN_SEC, justify="right", format="%.1f")
        spin.pack(side="left", padx=(6, 6))
        custom_val.set(f"{current:.1f}" if current is not None else "7.5")      # after creation: Tk resets it to from_
        tk.Label(row, textvariable=band_txt, bg=BG_CARD, fg=FG_MUTED, anchor="w").pack(side="left")

        def refresh(*_):
            try:
                v = parse_auto_open(custom_val.get())
                band = severity_band(v)[0] if v is not None else ""
                band_txt.set(t["popup_from"].format(band=band.capitalize()) if band else "")
            except ValueError:
                band_txt.set(t["popup_invalid"])

        custom_val.trace_add("write", lambda *_: (choice.set("custom"), refresh()))
        spin.bind("<Button-1>", lambda e: choice.set("custom"))
        refresh()
        tk.Label(dlg, text=t["popup_note"], bg=BG_CARD, fg=FG_MUTED, anchor="w", justify="left", wraplength=420,
                 font=("Sans", GUI_MIN_FONT)).pack(fill="x", pady=(8, 0))

        def submit():
            try:
                value = parse_auto_open(custom_val.get() if choice.get() == "custom" else choice.get())
                if choice.get() == "custom" and value is None:
                    raise ValueError
            except ValueError:
                messagebox.showerror("CyberShield DFIR", t["popup_invalid"], parent=dlg)
                return
            ok, msg = request_auto_open(value)
            (messagebox.showinfo if ok else messagebox.showerror)("CyberShield DFIR", msg)
            if ok:
                popup_btn.config(text=t["popup_btn"].format(v=fmt_score_ui(value)))
            dlg.destroy()

        tk.Button(dlg, text=t["popup_apply"], bg=ACCENT, fg="#ffffff", relief="flat", padx=14, pady=5, command=submit).pack(anchor="e", pady=(10, 0))

    popup_btn.config(command=do_popup)
    popup_btn.pack(side="left", padx=(10, 0))

    if digest:
        tk.Button(btn_bar, text=t["ack"], bg=BTN_SEC, fg=FG_TEXT, relief="flat", padx=12, pady=6, command=do_ack).pack(side="left", padx=(10, 0))
        tk.Button(btn_bar, text=t["close_case"], bg=BTN_SEC, fg=FG_TEXT, relief="flat", padx=12, pady=6, command=do_close).pack(side="left", padx=(10, 0))

    def export_active_tab():
        i = nb.index(nb.select())
        if i > 2:
            return
        act = ["incident", "volatile", "custody"][i]
        try:
            p_out = execute_forensic_action(act, alert_data, cfg)
        except Exception as e:  # noqa: BLE001
            messagebox.showerror("CyberShield DFIR", str(e))
            return
        if shutil.which("xdg-open"):
            subprocess.Popen(["xdg-open", p_out], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        digest = sha256_file(p_out)
        ok, msg = request_seal(p_out, cfg)
        extra = "\n".join(n for n in LAST_REPORT_NOTES if "sealed in the audit vault" not in n)
        (messagebox.showinfo if ok else messagebox.showwarning)(
            "CyberShield DFIR", f"{t['done']}\n{p_out}\n\nSHA-256: {digest}\n{msg}" + (f"\n{extra}" if extra else ""))

    act_btn = tk.Button(btn_bar, text=t["buttons"][0], bg=ACCENT, fg="#ffffff", relief="flat", padx=16, pady=6, font=("Sans", 9, "bold"), command=export_active_tab)
    act_btn.pack(side="right")
    def on_tab(_e=None):
        i = nb.index(nb.select())
        if i < len(t["buttons"]):                       # tabs 1-3 export evidence; 4. Learn has nothing to export
            act_btn.config(text=t["buttons"][i])
            if not act_btn.winfo_ismapped():
                act_btn.pack(side="right")
        else:
            act_btn.pack_forget()
    nb.bind("<<NotebookTabChanged>>", on_tab)
    root.mainloop()
    return 0


DEMO_ALERT = {
    "id": "cs-lin-003", "cvss": 6.5, "severity": "MEDIUM", "sla": "15 min",
    "cwe": "CWE-307 (Improper Restriction of Excessive Authentication Attempts)",
    "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", "tactic": "TA0006 Credential Access",
    "mitre": "T1110.001 Password Guessing", "title": "SSH brute force (demo)", "logsource": "/var/log/auth.log",
    "compliance": "NIS2 Art. 21(2)(i) | ISO/IEC 27001:2022 A.8.5 | NIST CSF 2.0 DE.CM-09", "refs": ["NIS2-21-2-i", "ISO27001-A.8.5", "CSF-DE.CM-09"],
    "details": "5 events within 60s (group: 185.220.101.42). Last: Failed password for invalid user admin from 185.220.101.42 port 54122 ssh2",
}
