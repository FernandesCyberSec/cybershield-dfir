

# --------------------------------------------------------------------------- risk centre (v5.0)
# What professional risk tools keep for every risk, at the scale of one computer: an owner, a treatment decision with
# its reason and date, a review date for accepted risks, an appetite to compare with, control tests with their
# evidence and next due date, a history to show trends, and the questions a risk professional asks, answered from
# this computer's own data.

RISK_APPETITES = ("Low", "Medium", "High")
DEFAULT_APPETITE = "Medium"
ACCEPT_MAX_DAYS = 365
LEVEL_ORDER = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}


def risk_state_dir(user=None):
    return os.path.dirname(risk_profile_path(user))


def appetite(profile=None):
    a = (profile if profile is not None else load_risk_profile()).get("appetite")
    return a if a in RISK_APPETITES else DEFAULT_APPETITE


def within_appetite(score, level):
    return LEVEL_ORDER[risk_level(score)] <= LEVEL_ORDER[level]


def set_appetite(level, path=None):
    level = str(level or "").capitalize()
    if level not in RISK_APPETITES:
        return False, f"Appetite must be one of {', '.join(RISK_APPETITES)} (the highest residual level you accept)."
    save_risk_profile(None, path, extra={"appetite": level})
    return True, f"[OK] Risk appetite: residual risks above {level} are flagged for treatment."


def set_treatment(sid, option, owner, reason, due=None, review_days=180, path=None, now=None, data=None):
    """Records a treatment decision for a scenario. Returns (ok, message)."""
    data = data or load_controls()
    ids = {sc["id"]: sc for sc in data.get("scenarios", [])}
    sid = str(sid or "").upper()
    if sid not in ids:
        return False, f"No scenario {sid!r}: {', '.join(ids)}"
    option = str(option or "").lower()
    if option not in TREATMENT_OPTIONS:
        return False, f"Treatment must be one of {', '.join(TREATMENT_OPTIONS)}."
    owner, reason = sanitize_field(owner or "", 60), sanitize_field(reason or "", 400)
    if not owner:
        return False, "Every risk needs an owner (--owner NAME): the person who decides and answers for it."
    if len(reason) < 15:
        return False, "Write why (--reason, at least 15 characters): a decision without a reason cannot be reviewed."
    now = now or time.time()
    today = datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%d")
    if due:
        try:
            datetime.strptime(due, "%Y-%m-%d")
        except ValueError:
            return False, "The due date is YYYY-MM-DD."
    rec = {"option": option, "owner": owner, "reason": reason, "decided": today, "due": due or None}
    if option == "accept":
        try:
            review_days = int(review_days)
        except (TypeError, ValueError):
            review_days = 180
        if not 1 <= review_days <= ACCEPT_MAX_DAYS:
            return False, f"An accepted risk is reviewed within {ACCEPT_MAX_DAYS} days."
        rec["review_by"] = datetime.fromtimestamp(now + review_days * 86400, timezone.utc).strftime("%Y-%m-%d")
    profile = load_risk_profile(path)
    treatments = dict(profile.get("treatments") or {})
    history = list(profile.get("treatment_history") or [])
    if sid in treatments:
        history.append(dict(treatments[sid], scenario=sid, replaced=today))
    treatments[sid] = rec
    save_risk_profile(None, path, extra={"treatments": treatments, "treatment_history": history[-100:]})
    extra = f"; review by {rec['review_by']}" if option == "accept" else (f"; due {due}" if due else "")
    return True, f"[OK] {sid} {ids[sid]['title']}: {option} (owner {owner}){extra}."


def treatment_status(rec, now=None):
    """'' when nothing is overdue, else why it needs attention."""
    today = datetime.fromtimestamp(now or time.time(), timezone.utc).strftime("%Y-%m-%d")
    if rec.get("option") == "accept" and rec.get("review_by") and rec["review_by"] < today:
        return f"acceptance expired on {rec['review_by']}: review it"
    if rec.get("due") and rec["due"] < today and rec.get("option") in ("mitigate", "avoid"):
        return f"due on {rec['due']}: done? record it again, or change the plan"
    return ""


def control_tests_path(user=None):
    return os.path.join(risk_state_dir(user), "control-tests.jsonl")


def record_control_tests(results, path=None, now=None):
    """Appends one test record per control: status, the evidence text and its SHA-256, so a later reader can see what
    was observed and that the record was not edited (each line also chains the previous line's hash)."""
    path = path or control_tests_path()
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    try:
        with open(path, "rb") as f:
            last = f.read().splitlines()[-1:]
        prev = hashlib.sha256(last[0]).hexdigest() if last else GENESIS
    except OSError:
        prev = GENESIS
    ts = datetime.fromtimestamp(now or time.time(), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = []
    for ctl, status, ev in results:
        rec = {"tested": ts, "id": ctl["id"], "status": status, "evidence": ev,
               "evidence_sha256": hashlib.sha256(str(ev).encode()).hexdigest(), "prev": prev}
        line = json.dumps(rec, sort_keys=True)
        prev = hashlib.sha256(line.encode()).hexdigest()
        lines.append(line)
    _append_private(path, "\n".join(lines) + "\n", 0o600)
    owner = os.environ.get("SUDO_USER")
    if os.geteuid() == 0 and owner:
        try:
            shutil.chown(path, owner)
        except (LookupError, OSError):
            pass
    return path


def control_history(path=None):
    """{control id: [records, oldest first]} and whether the chain of records is intact."""
    out, intact, prev = {}, True, GENESIS
    try:
        with open(path or control_tests_path(), "rb") as f:
            for raw in f:
                raw = raw.rstrip(b"\n")
                try:
                    rec = json.loads(raw)
                except ValueError:
                    intact = False
                    continue
                if rec.get("prev") != prev:
                    intact = False
                prev = hashlib.sha256(raw).hexdigest()
                out.setdefault(rec.get("id"), []).append(rec)
    except OSError:
        pass
    return out, intact


def control_next_test(ctl, history, now=None):
    """(last tested 'YYYY-MM-DD' or None, next due 'YYYY-MM-DD', overdue bool)."""
    recs = history.get(ctl["id"]) or []
    now = now or time.time()
    if not recs:
        return None, datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%d"), True
    last = _utc_epoch(recs[-1]["tested"])
    due = last + ctl.get("test_every_days", 90) * 86400
    fmt = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d")    # noqa: E731
    return fmt(last), fmt(due), due < now


def risk_history_path(user=None):
    return os.path.join(risk_state_dir(user), "risk-history.jsonl")


def record_risk_history(results, rows, path=None, now=None, min_gap=3600):
    """One point per hour at most: posture and residual risk per scenario, for the trend."""
    path = path or risk_history_path()
    now = now or time.time()
    hist = load_risk_history(path)
    if hist and now - _utc_epoch(hist[-1]["ts"]) < min_gap:
        return False
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    point = {"ts": datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "posture": posture(results)[0],
             "residual": {sc["id"]: r["residual"] for sc, r in rows}, "inherent": {sc["id"]: r["inherent"] for sc, r in rows}}
    _append_private(path, json.dumps(point) + "\n", 0o600)
    return True


def load_risk_history(path=None):
    try:
        with open(path or risk_history_path(), encoding="utf-8") as f:
            return [json.loads(l) for l in f if l.strip()]
    except (OSError, ValueError):
        return []


def risk_kris(cfg, results, rows, profile, now=None, history=None):
    """Key risk indicators: [(name, value, status OK/WARN, why it matters)]."""
    now = now or time.time()
    level = appetite(profile)
    out = []
    over = [sc["id"] for sc, r in rows if not within_appetite(r["residual"], level)]
    out.append(("Risks above appetite", f"{len(over)}" + (f" ({', '.join(over)})" if over else ""), "WARN" if over else "OK",
                f"residual above {level}: each needs a treatment decision"))
    treatments = profile.get("treatments") or {}
    undecided = [sc["id"] for sc, r in rows if sc["id"] not in treatments and not within_appetite(r["residual"], level)]
    overdue = [sid for sid, rec in treatments.items() if treatment_status(rec, now)]
    out.append(("Decisions missing or overdue", f"{len(undecided)} missing, {len(overdue)} overdue",
                "WARN" if undecided or overdue else "OK", "a risk without an owner and a decision is a risk nobody manages"))
    hist, _ = history if history is not None else control_history()
    due = [c["id"] for c, _, _ in results if control_next_test(c, hist, now)[2]]
    out.append(("Control tests due", f"{len(due)} of {len(results)}", "WARN" if due else "OK",
                "a control not tested again may have stopped working silently"))
    try:
        states = alert_states(cfg)
        sla_h = 24
        old = [a for a in all_alerts(cfg) if states.get(a.get("entry_digest"), {"state": "new"})["state"] == "new"
               and now - _utc_epoch(a.get("timestamp")) > sla_h * 3600]
        out.append(("Alerts untriaged over 24 h", str(len(old)), "WARN" if old else "OK",
                    "untriaged alerts raise likelihood and hide the real ones"))
    except OSError:
        pass
    trend = load_risk_history()
    score = posture(results)[0]
    if len(trend) >= 2 and trend[0].get("posture") is not None and score is not None:
        delta = score - trend[0]["posture"]
        out.append(("Posture trend", f"{score}% now, {delta:+d} since {trend[0]['ts'][:10]}", "WARN" if delta < 0 else "OK",
                    "the direction matters as much as the level"))
    return out


def heatmap_text(rows):
    """5 x 5 matrix, impact up, likelihood right: each scenario by a two-letter code, residual as RA, inherent as (ra)."""
    code = {sc["id"]: sc["id"].replace("RSK-", "")[:2] for sc, _ in rows}
    cell = {}
    for sc, r in rows:
        cell.setdefault((r["l0"], r["i0"]), []).append(code[sc["id"]].lower())
        cell.setdefault((r["l1"], r["i1"]), []).append(code[sc["id"]])
    out = ["          Likelihood 1 -> 5", "Impact " + "".join(f"{l:^18}" for l in range(1, 6))]
    for i in range(5, 0, -1):
        out.append(f"  {i}   " + "".join(f"| {risk_level(i * l)[0]} {' '.join(cell.get((l, i), [])):<14.14}" for l in range(1, 6)) + "|")
    out.append("  L/M/H/C = level of the cell; CAPITALS = residual (after controls), lower case = inherent (before)")
    out.append("  " + ", ".join(f"{c}={sc['title']}" for (sc, _), c in zip(rows, (code[sc['id']] for sc, _ in rows))))
    return "\n".join(out)


# The clause (and item) of each standard behind every question the risk centre asks: ISO 31000:2018, ISO/IEC 27001:2022
# (6.1.2 and 6.1.3 with their items), ISO/IEC 27005:2022, NIST SP 800-30 Rev. 1 tasks and NIST CSF 2.0 subcategories.
RISK_QUESTION_REFS = {
    "What is the asset, the threat and the vulnerability?": ["ISO27001-6.1.2c1", "ISO27005-7.2.1", "ISO31000-6.4.2", "SP80030-T2-2",
                                                             "SP80030-T2-3", "CSF-ID.RA-01", "CSF-ID.RA-03"],
    "What is the cause, the event and the consequence?": ["ISO31000-6.4.2", "ISO27005-7.2.1"],
    "Why this likelihood?": ["ISO27001-6.1.2d2", "ISO27005-7.3.3", "ISO31000-6.4.3", "SP80030-T2-4", "CSF-ID.RA-04"],
    "Why this impact?": ["ISO27001-6.1.2d1", "ISO27005-7.3.2", "ISO31000-6.4.3", "SP80030-T2-5", "CSF-ID.RA-04"],
    "What is inherent and what is residual, and why the gap?": ["ISO27001-6.1.2d3", "ISO27005-7.3.4", "ISO27005-6.4.3.4",
                                                                "SP80030-T2-6", "CSF-ID.RA-05"],
    "Is it within appetite?": ["ISO27001-6.1.2a1", "ISO27001-6.1.2e1", "ISO27001-6.1.2e2", "ISO27005-7.4.1", "ISO27005-7.4.2",
                               "ISO31000-6.3.4", "ISO31000-6.4.4", "CSF-GV.RM-02"],
    "Which treatment, and why not the others?": ["ISO27001-6.1.3a", "ISO27001-6.1.3b", "ISO27005-8.2", "ISO31000-6.5.2", "CSF-ID.RA-06"],
    "Who owns it, and when is it reviewed?": ["ISO27001-6.1.2c2", "ISO27001-6.1.3e", "ISO27001-6.1.3f", "ISO27005-7.2.2",
                                              "ISO27005-8.6.1", "ISO27005-8.6.2", "ISO27005-8.6.3", "ISO31000-6.5.3", "ISO31000-6.6"],
    "What early warning would I see?": ["ISO31000-6.6", "SP80030-T4-1", "ISO27001-9.1"],
    "What is the physical side of this risk?": ["ISO27001-A.7.8", "ISO27001-A.7.9", "ISO27001-A.7.11"],
    "Which alerts touched it?": ["ISO27005-7.3.3", "CSF-ID.RA-05", "ISO27001-8.2"],
    "What risk does this control reduce, and how?": ["ISO27001-6.1.3b", "ISO27005-8.4"],
    "Does it actually work?": ["ISO27001-9.1", "ISO31000-6.6"],
    "Is it preventive, detective, corrective or recovery?": ["ISO27001-6.1.3b"],
    "What happens if it fails silently?": ["ISO31000-6.6", "ISO27001-9.1"],
    "How long can I live without it?": ["ISO22301-8.2.2", "ISO22300-3", "SP80034-3.2", "ISO27001-A.5.30"],
    "What could it cost in a year?": ["FAIR-2.1", "FAIR-LEF", "FAIR-LM", "FAIR-RANGES", "ISO27005-7.3.2"],
}
RISK_PROCESS = (   # (step, references, where in CyberShield)
    ("Context and risk criteria (appetite, scales)", ["ISO31000-6.3.4", "ISO27001-6.1.2a1", "ISO27005-6.4.3.4", "CSF-GV.RM-01",
                                                       "CSF-GV.RM-02"], "--appetite; scales Low/Medium/High/Critical on 5 x 5"),
    ("Risk identification (asset, threat, vulnerability, owner)", ["ISO31000-6.4.2", "ISO27001-6.1.2c1", "ISO27001-6.1.2c2",
                                                                    "ISO27005-7.2.1", "ISO27005-7.2.2", "SP80030-T2-2", "SP80030-T2-3",
                                                                    "CSF-ID.RA-01", "CSF-ID.RA-03"], "six scenarios in controls.json; owner in --treat"),
    ("Risk analysis (consequences, likelihood, level)", ["ISO31000-6.4.3", "ISO27001-6.1.2d1", "ISO27001-6.1.2d2", "ISO27001-6.1.2d3",
                                                         "ISO27005-7.3.2", "ISO27005-7.3.3", "ISO27005-7.3.4", "SP80030-T2-4",
                                                         "SP80030-T2-5", "SP80030-T2-6", "CSF-ID.RA-04", "CSF-ID.RA-05"],
     "--risks RSK-ID: likelihood and impact, inherent and residual"),
    ("Risk evaluation (against criteria, priorities)", ["ISO31000-6.4.4", "ISO27001-6.1.2e1", "ISO27001-6.1.2e2", "ISO27005-7.4.1",
                                                        "ISO27005-7.4.2"], "within or above appetite; register sorted by residual"),
    ("Risk treatment (options, controls, plan)", ["ISO31000-6.5.2", "ISO31000-6.5.3", "ISO27001-6.1.3a", "ISO27001-6.1.3b",
                                                  "ISO27001-6.1.3e", "ISO27005-8.2", "ISO27005-8.4", "ISO27005-8.6.1", "CSF-ID.RA-06"],
     "--treat: mitigate, transfer, accept, avoid; controls with evidence"),
    ("Approval and acceptance of residual risk", ["ISO27001-6.1.3f", "ISO27005-8.6.2", "ISO27005-8.6.3"],
     "owner, reason, review date (at most a year) of an accepted risk"),
    ("Monitoring and review", ["ISO31000-6.6", "ISO27001-8.2", "ISO27001-9.1", "SP80030-T4-1"],
     "key risk indicators, control tests and their due dates, risk history"),
    ("Recording and reporting", ["ISO31000-6.7"], "--risk-report (PDF, sealed), control test records with SHA-256"),
    ("Business impact analysis (MTPD, RTO, RPO, MBCO)", ["ISO22301-8.2.2", "ISO22300-3", "ISO22317-BIA", "SP80034-3.2", "ISO27001-A.5.30",
                                                          "CSF-ID.AM-05"], "--bia and --bia-set; Risk centre > Continuity"),
    ("Gap analysis and Statement of Applicability", ["ISO27001-6.1.3c", "ISO27001-6.1.3d", "ISO27005-8.4", "ISO27005-8.5"],
     "--gap-analysis CIS|ISO27001|CSF; Risk centre > Gap analysis"),
    ("Quantitative analysis in euros (FAIR)", ["FAIR-2.1", "FAIR-LEF", "FAIR-LM", "FAIR-RANGES", "ISO27005-7.3.2", "ISO31000-6.4.3"],
     "--fair and --fair-set; Risk centre > Euros (FAIR)"),
    ("Physical and environmental risks", ["ISO27001-A.7.5", "ISO27001-A.7.8", "ISO27001-A.7.9", "ISO27001-A.7.11", "ISO27001-A.7.13"],
     "RSK-THEFT, RSK-FIREWATER, RSK-POWERHW; CTL-DISKHEALTH, CTL-UPS, CTL-FIRESAFE"),
    ("Risk transfer and insurance readiness", ["ISO31000-6.5.2", "ISO27005-8.2", "ISO27001-A.5.9"],
     "--insurance; CTL-INVENTORY, CTL-HOMEINS"),
    ("Third parties and suppliers", ["ISO27001-A.5.19", "ISO27001-A.5.21", "ISO27001-A.5.22", "ISO27001-A.5.23", "CSF-GV.SC-04",
                                     "CSF-GV.SC-07"], "--third-parties and --third-party-set"),
    ("Continuity strategies, plans and exercises", ["ISO22301-8.3", "ISO22301-8.4", "ISO22301-8.5", "ISO27001-A.5.29", "CSF-RC.RP-01"],
     "backups kept offline, restore tests, the incident contacts and the playbooks"),
)
