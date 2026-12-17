

# --------------------------------------------------------------------------- desktop notifications

NOTIFY_TEXT = {
    "EN": {"many": "CyberShield: {n} new alerts", "highest": "Highest: [{sev}] {title}", "list": "Run: cybershield --list",
           "open": "Open triage", "score": "score"},
}


def _score(alert):
    try:
        return float(alert.get("cvss", 0))
    except (TypeError, ValueError):
        return 0.0


def auto_open_threshold(cfg):
    """Score at or above which the notifier opens the console by itself; None when disabled."""
    value = cfg.get("auto_open_min_cvss", DEFAULT_AUTO_OPEN)
    if value is None or str(value).strip().lower() in ("", "off", "false", "none", "no"):
        return None
    try:
        value = float(value)
    except (TypeError, ValueError):
        return DEFAULT_AUTO_OPEN
    return value if 0.0 <= value <= 10.0 else None


def pick_auto_open(alerts, threshold):
    """The most severe alert at or above the threshold (the console opens for at most one at a time)."""
    if threshold is None:
        return None
    candidates = [a for a in alerts if _score(a) >= threshold]
    return max(candidates, key=_score) if candidates else None


# CVSS v3.1 qualitative bands (FIRST) with the colours most scanners and SIEMs use: critical red, high orange,
# medium yellow, low green. Dark shades keep the badge text readable (contrast >= 4.5:1). Keep in sync with
# $script:CsSeverityBands in windows/cybershield_win.ps1 (a test compares them).
SEVERITY_BANDS = (  # (lowest score, label, badge background, badge text)
    (9.0, "CRITICAL", "#b91c1c", "#ffffff"),
    (7.0, "HIGH", "#c2410c", "#ffffff"),
    (4.0, "MEDIUM", "#facc15", "#111827"),
    (0.1, "LOW", "#15803d", "#ffffff"),
    (0.0, "NONE", "#475569", "#ffffff"),
)


def severity_band(score):
    """(label, background, text colour) for a 0-10 score, following the CVSS v3.1 bands."""
    try:
        value = float(score)
    except (TypeError, ValueError):
        value = 0.0
    for low, label, bg, fg in SEVERITY_BANDS:
        if value >= low:
            return label, bg, fg
    return SEVERITY_BANDS[-1][1:]


def _urgency(alert):
    label = severity_band(alert.get("cvss"))[0]
    return "critical" if label in ("CRITICAL", "HIGH") else "normal" if label == "MEDIUM" else "low"


def _markup_safe(text):
    # Most notification servers interpret a small HTML subset in the body.
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def known_false_positives(alert):
    """The rule's Sigma `falsepositives`, joined for display ("" when the rule lists none)."""
    fps = alert.get("falsepositives") or []
    if isinstance(fps, str):
        fps = [fps]
    return "; ".join(sanitize_field(str(f), 120) for f in fps if str(f).strip())


def build_notifications(alerts, lang="EN", burst=3):
    """Returns [(summary, body, urgency, entry_digest_or_None)]. More than `burst` alerts become one summary."""
    t = NOTIFY_TEXT.get(lang, NOTIFY_TEXT["EN"])
    if not alerts:
        return []
    if len(alerts) > burst:
        worst = max(alerts, key=_score)
        body = t["highest"].format(sev=worst.get("severity", "?"), title=worst.get("title", "")) + "\n" + t["list"]
        return [(t["many"].format(n=len(alerts)), _markup_safe(body), _urgency(worst), None)]
    out = []
    for a in alerts:
        iocs = extract_iocs(a.get("details", ""))
        who = f"{', '.join(iocs['actors']) or '?'} → {', '.join(iocs['users']) or '?'}"
        src = ", ".join(iocs["ips"]) or a.get("host", "local")
        body = f"{a.get('id', '?')} | {t['score']} {a.get('cvss', '?')} [{a.get('severity', '?')}]\n{who} | {src}"
        out.append((f"CyberShield: {a.get('title', 'Security event')}", _markup_safe(body), _urgency(a), a.get("entry_digest")))
    return out


def find_alert(cfg, digest):
    """Finds a queued alert by its vault entry digest (alert numbers shift as new alerts arrive)."""
    with open(vault_paths(cfg)["alerts"], "r", encoding="utf-8") as f:
        for line in f:
            if digest not in line:
                continue
            try:
                al = json.loads(line)
            except ValueError:
                continue
            if al.get("entry_digest") == digest:
                return al
    return None


def open_console(digest=None):
    args = ["--triage-digest", digest] if digest else ["--triage"]
    return subprocess.Popen([sys.executable, os.path.abspath(__file__)] + args, start_new_session=True,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _send_notification(notify_send, summary, body, urgency, digest, label, with_actions):
    cmd = [notify_send, "--app-name=CyberShield DFIR", f"--urgency={urgency}", "--icon=security-high"]
    if not with_actions:
        subprocess.Popen(cmd + [summary, body], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return

    def wait_for_click():
        try:
            r = subprocess.run(cmd + [f"--action=open={label}", "--wait", summary, body], capture_output=True, text=True)
        except Exception:  # noqa: BLE001 - a lost notification must not stop the notifier
            return
        if r.stdout.strip() == "open":
            open_console(digest)

    threading.Thread(target=wait_for_click, daemon=True).start()


SUMMARY_HOUR = 9                         # the daily summary appears once a day, at the first check after 09:00 local


def summary_state_path():
    return os.path.join(os.path.expanduser("~"), ".local", "state", "cybershield", "summary-shown")


def summary_due(now=None, state_path=None):
    """True once a day, after SUMMARY_HOUR local time, until summary_shown() records it."""
    local = _local_now(now)
    if local.hour < SUMMARY_HOUR:
        return False
    try:
        with open(state_path or summary_state_path(), "r", encoding="ascii") as f:
            return f.read().strip() != str(local.date())
    except OSError:
        return True


def summary_shown(now=None, state_path=None):
    p = state_path or summary_state_path()
    try:
        os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
        with open(p, "w", encoding="ascii") as f:
            f.write(str(_local_now(now).date()))
    except OSError:
        pass


def summary_notify(cfg, notify_send=None, now=None, state_path=None, send=None):
    """Shows yesterday's summary on the desktop once a day (cfg 'daily_summary': false turns it off)."""
    if str(cfg.get("daily_summary", True)).lower() in ("false", "0", "off", "no") or not summary_due(now, state_path):
        return 0
    head, body = summary_notification(daily_summary(cfg, now=now))
    notify_send = notify_send or shutil.which("notify-send")
    if send:
        send(head, body)
    elif notify_send:
        run_safe([notify_send, "--app-name=CyberShield DFIR", "--urgency=normal", "--icon=" + ICON_PATH, head, body])
    summary_shown(now, state_path)
    return 0


def run_notifier(cfg=None, poll_sec=2.0, reload_sec=30.0, opener=None):
    cfg = cfg or load_config()
    if os.geteuid() == 0:
        print("Notifications run in the desktop session of a normal user, not as root.", file=sys.stderr)
        return 1
    notify_send = shutil.which("notify-send")
    if not notify_send:
        print("notify-send not found. Install it with: sudo apt install libnotify-bin", file=sys.stderr)
        return 1
    path = vault_paths(cfg)["alerts"]
    try:
        with open(path, "rb"):
            pass
    except PermissionError:
        # Started from autostart for every user: users outside the 'cybershield' group just exit quietly.
        print("No access to the alert queue (not in the 'cybershield' group); notifications disabled.", file=sys.stderr)
        return 0
    except FileNotFoundError:
        pass
    with_actions = "--action" in run_safe([notify_send, "--help"])
    lang = "EN"
    label = NOTIFY_TEXT[lang]["open"]
    opener = opener or open_console
    follower = LogFollower([path], from_end=True)
    auto_open, auto_console, last_reload = auto_open_threshold(cfg), None, time.monotonic()
    while True:
        if time.monotonic() - last_reload >= reload_sec:
            auto_open, last_reload = auto_open_threshold(load_config()), time.monotonic()
        new = []
        for _, line in follower.poll():
            try:
                new.append(json.loads(line))
            except ValueError:
                continue
        severe = pick_auto_open(new, auto_open)
        # Only one automatically opened console at a time: no window storms during an attack.
        if severe and (auto_console is None or auto_console.poll() is not None):
            auto_console = opener(severe.get("entry_digest"))
        for summary, body, urgency, digest in build_notifications(new, lang):
            _send_notification(notify_send, summary, body, urgency, digest, label, with_actions)
        if time.monotonic() - last_reload < poll_sec * 1.5:      # about every reload: is the daily summary due?
            try:
                summary_notify(cfg, notify_send)
            except (OSError, ValueError) as e:
                warn(f"daily summary: {e}")
        time.sleep(poll_sec)
