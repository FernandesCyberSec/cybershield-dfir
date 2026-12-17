"""The graphical console and dashboard, opened on a display (Xvfb in CI): each tab shows what it should.

Skipped when tkinter or a display is missing, unless CYBERSHIELD_GUI_TESTS=1 (as in CI), where that is a failure."""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

try:
    import tkinter as tk
    tk.Tk().destroy()
    GUI = True
except Exception:  # noqa: BLE001 - no tkinter or no display
    GUI = False
if not GUI and os.environ.get("CYBERSHIELD_GUI_TESTS") == "1":
    raise RuntimeError("CYBERSHIELD_GUI_TESTS=1 but tkinter or the display is not available")
pytestmark = pytest.mark.skipif(not GUI, reason="needs tkinter and a display (run under xvfb-run)")

SU = ("Dec  9 11:19:45 oem su: pam_unix(su-l:auth): authentication failure; logname=mint uid=1000 euid=0 tty=/dev/pts/1 "
      "ruser=mint rhost=  user=root")
CRON = ('type=SYSCALL msg=audit(1796825000.100:7): arch=c000003e syscall=257 success=yes exit=3 auid=1000 uid=0 ses=3 '
        'comm="tee" exe="/usr/bin/tee" key="cs_persist" name="/etc/cron.d/backup-nas"')


def texts(w):
    """Every text a widget and its children show, in order."""
    out = []
    cls = w.winfo_class()
    if cls in ("Label", "Button", "Menubutton"):
        out.append(str(w.cget("text")))
    elif cls == "Text":
        out.append(w.get("1.0", "end"))
    for c in w.winfo_children():
        out += texts(c)
    return out


def walk(w):
    yield w
    for c in w.winfo_children():
        yield from walk(c)


def copy_icons(w):
    n = 1 if w.winfo_class() == "Canvas" and int(w.cget("width")) == 16 else 0
    return n + sum(copy_icons(c) for c in w.winfo_children())


def find(w, cls):
    if w.winfo_class() == cls:
        return w
    for c in w.winfo_children():
        hit = find(c, cls)
        if hit is not None:
            return hit
    return None


@pytest.fixture(autouse=True)
def _collect_tk_on_main_thread():
    """A destroyed Tk interpreter's leftover objects must be freed on the main thread: if the garbage collector first runs
    inside a worker thread of the next window, Tcl aborts the process."""
    import gc
    import threading
    yield
    for th in threading.enumerate():
        if th is not threading.current_thread() and th.daemon:
            th.join(timeout=10)
    gc.collect()


@pytest.fixture
def capture(monkeypatch, tmp_path):
    """Opens a window, runs `look(root)` instead of waiting for the user, then closes it."""
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setenv("HOME", str(tmp_path))
    seen = {}

    def install(look):
        def mainloop(self, *a):
            self.update()
            seen["result"] = look(self)
            self.destroy()
        monkeypatch.setattr(tk.Tk, "mainloop", mainloop)
        return seen
    return install


def _cfg(tmp_path):
    os.makedirs(tmp_path / "v", exist_ok=True)
    return {"vault_log": str(tmp_path / "v" / "a.log")}


def console_tabs(root):
    nb = find(root, "TNotebook")
    return [nb.nametowidget(t) for t in nb.tabs()]


def test_console_learn_tab_answers_the_questions_with_copyable_steps(capture, tmp_path):
    seen = capture(lambda root: [(texts(t), copy_icons(t)) for t in console_tabs(root)])
    alert = {"id": "cs-lin-011", "title": "Local Password Authentication Failure", "details": SU, "evidence": SU,
             "timestamp": "2026-12-09 11:19:45", "cvss": 4.0, "severity": "MEDIUM", "entry_digest": "ab" * 32}
    cs.launch_triage_gui(alert, _cfg(tmp_path))
    tabs = seen["result"]
    assert len(tabs) == 8 and all(t[0] for t in tabs[:6])
    learn, icons = "\n".join(tabs[3][0]), tabs[3][1]
    for q in ("1. WHAT HAPPENED?", "2. WHAT IS IT?", "3. WHY DID IT HAPPEN?", "4. WHY DOES IT MATTER?", "5. WHAT TO DO?",
              "6. THEN RESPOND, AND WHY"):
        assert q in learn, q
    assert SU in learn and "service su-l" in learn and "service sudo" not in learn
    assert icons >= 8                                     # every investigation and response step can be copied
    assert not cs.PLACEHOLDER_RE.search(learn)
    assert "loginctl list-sessions" in learn and "awk -v t=pts/1" in learn    # the session on this alert's terminal
    assert "RESPONSE PLAYBOOK" in "\n".join(tabs[5][0])


def test_console_fills_steps_from_a_file_alert(capture, tmp_path):
    seen = capture(lambda root: "\n".join(texts(console_tabs(root)[3])))
    cs.launch_triage_gui({"id": "cs-lin-014", "title": "Cron Job Created or Modified", "details": CRON, "cvss": 7.2,
                          "severity": "HIGH"}, _cfg(tmp_path))
    learn = seen["result"]
    assert "sudo cat /etc/cron.d/backup-nas" in learn and not cs.PLACEHOLDER_RE.search(learn)


def test_console_unknown_rule(capture, tmp_path):
    seen = capture(lambda root: "\n".join(texts(console_tabs(root)[3])))
    cs.launch_triage_gui({"id": "cs-lin-999", "title": "x", "details": "x"}, _cfg(tmp_path))
    assert cs.UI["EN"]["l_none"] in seen["result"]


def test_dashboard_learn_menu_opens_its_three_windows(capture, tmp_path):
    def look(root):
        mb = next(w for w in root.winfo_children() for w in [w] + list(_walk(w))
                  if w.winfo_class() == "Menubutton" and "Learn" in str(w.cget("text")))
        menu = root.nametowidget(mb.cget("menu"))
        labels = [menu.entrycget(i, "label") for i in range(menu.index("end") + 1)]
        before = set(str(w) for w in root.winfo_children())
        for i in range(len(labels)):
            menu.invoke(i)
            root.update()
        new = [w for w in root.winfo_children() if str(w) not in before and w.winfo_class() == "Toplevel"]
        return labels, ["\n".join(texts(w)) for w in new]
    seen = capture(look)
    cs.launch_dashboard(_cfg(tmp_path), refresh_ms=3_600_000)
    labels, windows = seen["result"]
    assert len(labels) == 3 and len(windows) == 3
    assert all(len(w) > 200 for w in windows)
    assert "M1" in windows[0] and "cs-lin-037" in windows[1]


def _walk(w):
    for c in w.winfo_children():
        yield c
        yield from _walk(c)


def test_dashboard_alerts_menu_summary_and_a_question(capture, tmp_path, monkeypatch):
    monkeypatch.setattr(cs, "ask_alerts", lambda cfg, q, **k: (
        {"since": None, "until": None, "min_score": 7.0, "rules": [], "tactics": [], "text": None, "state": "any",
         "limit": 50}, "fixed reader (no model)", [], [{"id": "cs-lin-042", "cvss": 8.4, "title": "Canary Document Changed",
                                                       "timestamp": "2026-12-16T01:00:00Z", "state": "new"}]))

    def look(root):
        import time
        mb = next(w for w in _walk(root) if w.winfo_class() == "Menubutton" and "Alerts" in str(w.cget("text")))
        menu = root.nametowidget(mb.cget("menu"))
        labels = [menu.entrycget(i, "label") for i in range(menu.index("end") + 1)]
        before = set(str(w) for w in root.winfo_children())
        menu.invoke(0)
        root.update()
        win = root.ask_alerts("high alerts last night?")
        for _ in range(100):
            root.update()
            if "cs-lin-042" in "\n".join(texts(win)):
                break
            time.sleep(0.05)
        new = [w for w in root.winfo_children() if str(w) not in before and w.winfo_class() == "Toplevel"]
        return labels, ["\n".join(texts(w)) for w in new]
    seen = capture(look)
    cs.launch_dashboard(_cfg(tmp_path), refresh_ms=3_600_000)
    labels, windows = seen["result"]
    assert labels == ["Daily summary (yesterday)", "Today so far", "Ask about the alerts…"]
    assert "DAILY SUMMARY" in windows[0]
    assert "UNDERSTOOD AS: score 7 or more" in windows[1] and "cs-lin-042" in windows[1]


def test_dashboard_risk_menu_questions_and_assessment(capture, tmp_path, monkeypatch):
    path = str(tmp_path / "risk-profile.json")
    monkeypatch.setattr(cs, "risk_profile_path", lambda user=None: path)
    monkeypatch.setattr(cs, "assess_controls", lambda *a, **k: [({"id": "CTL-MFA", "title": "Two-factor", "weight": 3, "refs": []},
                                                                  "PASS", "you answered 'yes'")])

    def look(root):
        mb = next(w for w in _walk(root) if w.winfo_class() == "Menubutton" and "Risk" in str(w.cget("text")))
        menu = root.nametowidget(mb.cget("menu"))
        labels = [menu.entrycget(i, "label") for i in range(menu.index("end") + 1)]
        before = set(str(w) for w in root.winfo_children())
        menu.invoke(2)                                     # the questions (0 is the risk centre, 1 the controls)
        root.update()
        form = next(w for w in root.winfo_children() if str(w) not in before and w.winfo_class() == "Toplevel")
        radios = [w for w in _walk(form) if w.winfo_class() == "Radiobutton"]
        for r in radios:
            if r.cget("value") == "yes":
                r.invoke()
        save = next(w for w in _walk(form) if w.winfo_class() == "Button" and "Save" in str(w.cget("text")))
        save.invoke()
        for _ in range(50):                                # the assessment runs in a thread
            root.update()
            wins = [w for w in root.winfo_children() if w.winfo_class() == "Toplevel" and w.winfo_exists()]
            text = "\n".join("\n".join(texts(w)) for w in wins)
            if "CONTROL SELF-ASSESSMENT" in text:
                break
            import time
            time.sleep(0.05)
        return labels, len(radios), text
    seen = capture(look)
    cs.launch_dashboard(_cfg(tmp_path), refresh_ms=3_600_000)
    labels, radios, text = seen["result"]
    assert len(labels) == 6 and radios == 27                # nine questions, yes / partly / no each
    assert labels[0].startswith("Risk centre")
    assert set(cs.load_risk_profile(path)["answers"].values()) == {"yes"} and len(cs.load_risk_profile(path)["answers"]) == 9
    assert "CONTROL SELF-ASSESSMENT" in text and "CTL-MFA" in text


def test_risk_centre_tabs_heat_map_questions_and_a_decision(capture, tmp_path, monkeypatch):
    path = str(tmp_path / "cfg" / "risk-profile.json")
    monkeypatch.setattr(cs, "risk_profile_path", lambda user=None: path)
    data = cs.load_controls()
    monkeypatch.setattr(cs, "assess_controls", lambda *a, **k: [(c, "FAIL", "test evidence") for c in data["controls"]])
    import tkinter.messagebox as mbox
    monkeypatch.setattr(mbox, "showinfo", lambda *a, **k: None)
    monkeypatch.setattr(mbox, "showwarning", lambda *a, **k: None)

    def look(root):
        import time
        mb = next(w for w in _walk(root) if w.winfo_class() == "Menubutton" and "Risk" in str(w.cget("text")))
        root.nametowidget(mb.cget("menu")).invoke(0)
        root.update()
        win = next(w for w in root.winfo_children() if w.winfo_class() == "Toplevel")
        for _ in range(400):
            root.update()
            if getattr(win, "risk_state", {}).get("rows"):
                break
            time.sleep(0.05)
        root.update()
        nb = find(win, "TNotebook")
        tabs = [nb.tab(t, "text") for t in nb.tabs()]
        trees = [w for w in _walk(win) if w.winfo_class() == "Treeview"]
        reg, ctl = trees[0], trees[1]
        reg.selection_set("RSK-RANSOMWARE")
        root.update()
        ctl.selection_set("CTL-BACKUP")
        root.update()
        canvas_items = len(find(win, "Canvas").find_all())
        # record a decision through the form
        combo = next(w for w in _walk(win) if w.winfo_class() == "TCombobox")
        combo.set("RSK-ACCOUNT")
        reason = [w for w in _walk(win) if w.winfo_class() == "Text" and int(w.cget("height")) == 3][0]
        reason.insert("1.0", "turn on two-factor sign-in for e-mail and bank")
        next(w for w in _walk(win) if w.winfo_class() == "Button" and "Record decision" in str(w.cget("text"))).invoke()
        root.update()
        return tabs, reg.get_children(), "\n".join(texts(win)), canvas_items
    seen = capture(look)
    cs.launch_dashboard(_cfg(tmp_path), refresh_ms=3_600_000)
    tabs, rows, text, items = seen["result"]
    assert tabs == ["Overview", "Register", "Treatment", "Controls", "Continuity (BIA)", "Gap analysis", "Euros (FAIR)",
                    "Insurance & third parties", "Assistant", "Standards"]
    assert len(rows) == 8 and items > 25                                # 25 cells plus the scenario markers
    for part in ("Key risk indicators", "Why this likelihood?", "Which treatment, and why not the others?",
                 "Does it actually work?", "Is it preventive, detective, corrective or recovery?", "Treatment plan",
                 "ISO/IEC 27001:2022 6.1.2 d) 2)", "Approval and acceptance of residual risk", "Business impact analysis",
                 "AST-FILES", "GAP ANALYSIS", "CIS CONTROLS V8.1 SAFEGUARDS", "CONTINUITY GAPS", "RISK IN EUROS",
                 "INSURANCE READINESS", "THIRD PARTIES", "What could it cost in a year?", "Expected €"):
        assert part in text, part
    rec = cs.load_risk_profile(path)["treatments"]["RSK-ACCOUNT"]
    assert rec["option"] == "mitigate" and rec["reason"].startswith("turn on two-factor")


def test_console_learn_tab_has_the_risk_bridge(capture, tmp_path):
    seen = capture(lambda root: "\n".join(texts(console_tabs(root)[3])))
    cs.launch_triage_gui({"id": "cs-lin-037", "title": "Program Run From Downloads", "details": "x", "evidence": "x",
                          "cvss": 6.0, "severity": "MEDIUM", "entry_digest": "cd" * 32}, _cfg(tmp_path))
    text = seen["result"]
    assert "WHICH RISK DOES THIS ALERT TOUCH?" in text and "Open RSK-RANSOMWARE in the risk centre" in text


def visible_texts(w):
    """Texts of the widgets that are placed on screen (an answer not yet revealed is not packed)."""
    if w.winfo_manager() == "" and w.winfo_class() != "Tk":
        return []
    out = [str(w.cget("text"))] if w.winfo_class() in ("Label", "Button") else []
    for c in w.winfo_children():
        out += visible_texts(c)
    return out


def test_think_first_hides_answers_until_asked(capture, tmp_path):
    os.makedirs(tmp_path / ".local" / "share" / "cybershield", exist_ok=True)
    cs.set_learn_setting("think", "on", str(tmp_path / ".local" / "share" / "cybershield" / "academy-progress.json"))

    def look(root):
        tab = console_tabs(root)[3]
        before = "\n".join(visible_texts(tab))
        buttons = [w for w in _walk(tab) if w.winfo_class() == "Button" and w.cget("text") == "Show answer"]
        buttons[0].invoke()
        root.update()
        return before, len(buttons), "\n".join(visible_texts(tab))
    seen = capture(look)
    cs.launch_triage_gui({"id": "cs-lin-011", "title": "Local Password Authentication Failure", "details": SU, "evidence": SU,
                          "cvss": 4.0, "severity": "MEDIUM", "entry_digest": "ab" * 32}, _cfg(tmp_path))
    before, n, after = seen["result"]
    assert n >= 5 and "Think about your answer first" in before
    assert "WHAT NOT TO DO?" in before and "Do not keep typing passwords" not in before
    assert after.count("Think about your answer first") == before.count("Think about your answer first") - 1


def test_console_risk_tab_next_to_response(capture, tmp_path, monkeypatch):
    data = cs.load_controls()
    monkeypatch.setattr(cs, "assess_controls", lambda *a, **k: [(c, "FAIL", "test") for c in data["controls"]])
    monkeypatch.setattr(cs, "risk_profile_path", lambda user=None: str(tmp_path / "p.json"))

    def look(root):
        import time
        nb = find(root, "TNotebook")
        names = [nb.tab(t, "text") for t in nb.tabs()]
        tab = console_tabs(root)[6]
        for _ in range(100):
            root.update()
            if "Assessing" not in "\n".join(texts(tab)):
                break
            time.sleep(0.05)
        return names, "\n".join(texts(tab))
    seen = capture(look)
    cs.launch_triage_gui({"id": "cs-lin-037", "title": "Program Run From Downloads", "details": "x", "evidence": "x",
                          "cvss": 6.0, "severity": "MEDIUM", "entry_digest": "cd" * 32}, _cfg(tmp_path))
    names, text = seen["result"]
    assert names[5:] == ["6. Response", "7. Risk", "8. Assistant"]
    assert "RSK-RANSOMWARE" in text and "What this alert does to it" in text and "Why this likelihood?" in text
    assert "Open RSK-RANSOMWARE in the risk centre" in text and "Export risk report (PDF)" in text


def test_console_assistant_tab_asks_about_this_alert(capture, tmp_path, monkeypatch):
    asked = []

    def fake(cfg, q, about=None, hyp=None, alert=None, **k):
        asked.append((q, hyp, alert.get("entry_digest")))
        return True, cs.ASSISTANT_LABEL + "\n\nIt is a test answer [S4].", {}
    monkeypatch.setattr(cs, "ask_assistant", fake)
    monkeypatch.setattr(cs, "load_assistant_config", lambda *a: {"model": "/m/qwen.gguf"})

    def look(root):
        import time
        nb = find(root, "TNotebook")
        tab = console_tabs(root)[7]
        selected = nb.tab(nb.select(), "text")
        btn = [w for w in walk(tab) if w.winfo_class() == "Button" and w.cget("text") == "Ask the assistant"][0]
        btn.invoke()
        for _ in range(100):
            root.update()
            if "test answer" in "\n".join(texts(tab)):
                break
            time.sleep(0.05)
        return selected, "\n".join(texts(tab))
    seen = capture(look)
    cs.launch_triage_gui({"id": "cs-lin-037", "title": "Program Run From Downloads", "details": "x", "evidence": "x",
                          "cvss": 6.0, "severity": "MEDIUM", "entry_digest": "cd" * 32}, _cfg(tmp_path), start_tab=8)
    selected, text = seen["result"]
    assert selected == "8. Assistant" and "test answer [S4]" in text and "qwen.gguf" in text
    assert asked and asked[0][2] == "cd" * 32 and asked[0][1] is None


def test_console_quick_question_asks_at_once_and_tutor_says_what_is_missing(capture, tmp_path, monkeypatch):
    asked = []

    def fake(cfg, q, about=None, hyp=None, alert=None, **k):
        asked.append((q, hyp))
        return True, cs.ASSISTANT_LABEL + "\n\nAnswer for " + q, {}
    monkeypatch.setattr(cs, "ask_assistant", fake)
    monkeypatch.setattr(cs, "load_assistant_config", lambda *a: {"model": "/m/qwen.gguf"})

    def look(root):
        import time
        tab = console_tabs(root)[7]
        buttons = {w.cget("text"): w for w in walk(tab) if w.winfo_class() == "Button"}
        entries = [w for w in walk(tab) if w.winfo_class() == "Entry"]
        tutor = [w for w in walk(tab) if w.winfo_class() == "Checkbutton"][0]
        box = [w for w in walk(tab) if w.winfo_class() == "Text"][0]

        def wait_for(text):
            for _ in range(100):
                root.update()
                if text in box.get("1.0", "end"):
                    return True
                time.sleep(0.05)
            return False
        buttons["Rule card for a beginner"].invoke()           # a quick question is asked at once
        first = wait_for("Answer for Explain the rule card to a beginner.")
        tutor.invoke()
        entries[1].insert(0, entries[0].get())                 # the question pasted as the hypothesis (as seen)
        buttons["Ask the assistant"].invoke()
        root.update()
        told = box.get("1.0", "end")
        entries[1].delete(0, "end")
        entries[1].insert(0, "I ran a test script from Downloads myself")
        entries[1].event_generate("<Return>")                   # Enter asks too
        second = wait_for("Answer for")
        return first, told, second
    seen = capture(look)
    cs.launch_triage_gui({"id": "cs-lin-037", "title": "Program Run From Downloads", "details": "x", "evidence": "x",
                          "cvss": 6.0, "severity": "MEDIUM", "entry_digest": "cd" * 32}, _cfg(tmp_path), start_tab=8)
    first, told, second = seen["result"]
    assert first and second and "holds the question itself" in told
    assert asked == [("Explain the rule card to a beginner.", None),
                     ("Explain the rule card to a beginner.", "I ran a test script from Downloads myself")]


def test_dashboard_host_window_shows_findings_with_steps_and_leads(capture, tmp_path, monkeypatch):
    finding = cs.make_finding("host", "HST-SECUPDATES", "Security updates waiting to be installed", "FAIL", severity="high",
                              evidence="2 security update(s) waiting", refs=["ISO27001-A.8.8"], eur=191.0,
                              extra={"why": "Known flaws.", "fix": [{"title": "Install", "cmd": "sudo apt upgrade"}],
                                     "verify": "cybershield host analyse quick", "undo": "Timeshift.", "mitigation": "M1051"})
    finding["citations"] = cs.citation_cards("control", {"id": "HST-SECUPDATES", "title": "x", "check": "secupdates"},
                                             ["ISO27001-A.8.8"], "home")
    rep = {"schema": "cybershield.host/1", "mode": "quick", "when": "t", "score": 40, "findings": [finding],
           "top": ["HST-SECUPDATES"], "root": False}
    monkeypatch.setattr(cs, "host_analysis", lambda *a, **k: rep)
    monkeypatch.setattr(cs, "save_host_report", lambda *a, **k: ("", ""))
    monkeypatch.setattr(cs, "leads_path", lambda user=None: str(tmp_path / "leads.jsonl"))
    log_lead = {"id": "L-log0000001", "file": "/var/log/syslog", "line": "2026-12-14T10:02:00", "quote": "new USB device",
                "category": "other", "severity": "medium", "issue": "A USB device was connected", "source": "ai",
                "kind": "log", "status": "lead"}
    monkeypatch.setattr(cs, "review_logs", lambda *a, **k: ([log_lead], ["1 rare"], [{"line": "x"}]))

    def look(root):
        import time
        for _ in range(100):                                   # the window opens 300 ms after the dashboard
            root.update()
            wins = [w for w in root.winfo_children() if w.winfo_class() == "Toplevel" and hasattr(w, "run_quick")]
            if wins:
                break
            time.sleep(0.02)
        win = wins[-1]
        win.run_quick()
        for _ in range(200):
            root.update()
            if win.host_state["rep"]:
                break
            time.sleep(0.02)
        nb = find(win, "TNotebook")
        tabs = [nb.tab(t, "text") for t in nb.tabs()]
        tv = find(win, "Treeview")
        tv.selection_set(tv.get_children()[0])
        root.update()
        win.review_logs()                                     # the logs button: rare lines, model proposals as leads
        for _ in range(200):
            root.update()
            if any(r.get("kind") == "log" for r in cs.load_leads()):
                break
            time.sleep(0.02)
        return tabs, "\n".join(texts(win))
    seen = capture(look)
    cs.launch_dashboard(_cfg(tmp_path), focus_host=True)
    tabs, text = seen["result"]
    assert tabs == ["Findings", "AI leads (the AI proposes, a tool confirms)"]
    assert any(r["id"] == "L-log0000001" for r in cs.load_leads())
    for part in ("Score 40/100", "How to fix it, step by step", "sudo apt upgrade", "Check the fix", "Undo", "For you:",
                 "Copy the fix commands", "Review a script or config", "Review the logs", "Quick analysis"):
        assert part in text, part


# ---- v5.7.0: every function visible at any width, and readable colours (WCAG 2.2) -----------------------------------------
def test_palette_meets_wcag_contrast():
    for a, b in cs.GUI_TEXT_PAIRS:
        assert cs.gui_contrast(a, b) >= 4.5, (a, b, round(cs.gui_contrast(a, b), 2))       # SC 1.4.3
    for a, b in cs.GUI_EDGE_PAIRS:
        assert cs.gui_contrast(a, b) >= 3.0, (a, b, round(cs.gui_contrast(a, b), 2))       # SC 1.4.11
    for colour in cs.DASH_STATUS_COLOURS.values():
        assert cs.gui_contrast(colour, "card") >= 3.0
    for _, _, bg, fg in cs.SEVERITY_BANDS:
        assert cs.gui_contrast(fg, bg) >= 4.5


def test_light_names_are_never_cut_in_the_middle():
    assert cs.light_name("Layer network intrusion detection (Suricata)") == "Suricata"
    assert cs.light_name("Log /var/log/suricata/fast.log") == "Log fast.log"
    assert cs.light_name("Audit vault") == "Audit vault"
    assert cs.light_name("Layer Wazuh agent (central logs)") == "Wazuh agent"
    assert cs.light_name("Content (rules, playbooks, Academy)") == "Content"
    assert cs.light_name("Layer kernel audit (auditd)") == "auditd" and cs.light_name("Clock (NTP)") == "Clock (NTP)"
    assert cs.light_name("Layer daily file integrity check (AIDE)") == "AIDE"


def test_dashboard_side_bar_fits_a_small_window(capture, tmp_path):
    def look(root):
        root.geometry("1000x620")
        root.update()
        rw, rh = root.winfo_width(), root.winfo_height()
        out = []
        for b in root.side_buttons:
            x, y = b.winfo_rootx() - root.winfo_rootx(), b.winfo_rooty() - root.winfo_rooty()
            out.append((str(b.cget("text")), b.winfo_ismapped(), x >= 0 and y >= 0 and x + b.winfo_width() <= rw
                        and y + b.winfo_height() <= rh, b.winfo_reqwidth() <= b.winfo_width()))
        return out
    seen = capture(look)
    cs.launch_dashboard(_cfg(tmp_path), refresh_ms=3_600_000)
    names = [n for n, *_ in seen["result"]]
    assert any("Learn" in n for n in names) and any("Alerts" in n for n in names) and any("Risk" in n for n in names)
    assert all(m and inside and whole for _, m, inside, whole in seen["result"]), seen["result"]


def test_every_window_uses_the_dark_theme(capture, tmp_path):
    def look(root):
        from tkinter import ttk
        st = ttk.Style(root)
        return (st.lookup("TNotebook.Tab", "background"), st.lookup("TCombobox", "fieldbackground", ["readonly"]),
                st.lookup("TCombobox", "foreground", ["readonly"]), st.lookup("TCheckbutton", "background"))
    seen = capture(look)
    cs.launch_dashboard(_cfg(tmp_path), refresh_ms=3_600_000)
    tab, field, text, check = seen["result"]
    P = cs.GUI_PALETTE
    assert tab == P["tab"] and field == P["card"] and text == P["fg"] and check == P["bg"]
    assert cs.gui_contrast(text, field) >= 4.5


def test_dashboard_system_menu_runs_the_self_check(capture, tmp_path, monkeypatch):
    started = []
    monkeypatch.setattr(cs.threading.Thread, "start", lambda self: started.append(self))   # the work itself is not run here

    def look(root):
        mb = next(w for w in _walk(root) if w.winfo_class() == "Menubutton" and "System" in str(w.cget("text")))
        menu = root.nametowidget(mb.cget("menu"))
        labels = [menu.entrycget(i, "label") for i in range(menu.index("end") + 1)]
        menu.invoke(2)                                    # the self-check: the side bar waits while it runs
        root.update()
        return labels, [str(b.cget("state")) for b in root.side_buttons]
    seen = capture(look)
    cs.launch_dashboard(_cfg(tmp_path), refresh_ms=3_600_000)
    labels, states = seen["result"]
    assert len(labels) == 4 and "Self-check (root)" in labels and set(states) == {"disabled"} and started
