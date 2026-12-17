

# --------------------------------------------------------------------------- risk in euros (FAIR), property, insurance, third parties (v5.4)
# The 5 x 5 register says which risk is worse; a decision about money needs money. FAIR (Factor Analysis of Information
# Risk, Open FAIR) states a risk as how often a loss happens (loss event frequency, per year) and how big one loss is
# (loss magnitude), each as a range (minimum, most likely, maximum), and combines them by Monte Carlo simulation into a
# distribution of annual loss: the expected loss (mean) and a bad year (90th percentile). Estimates are CyberShield's
# starting values for a home computer, editable per scenario; the arithmetic is shown so you can disagree with it.

FAIR_YEARS = 10000                      # simulated years per scenario
FAIR_GUI_YEARS = 2000                   # fewer for the live sliders
FAIR_CONTROL_FACTOR = 0.7               # a passing control with weight "by" multiplies its factor by 0.7 ** by
FAIR_SEEN_FACTOR = 1.5                  # queued alerts not closed as benign raise the frequency, like +1 on the 5 x 5 scale
THIRD_PARTY_QUESTIONS = (
    ("mfa", "Is the account protected by a second factor (a security key or an app, not SMS only)?"),
    ("recovery", "Are its recovery codes or recovery contact kept somewhere other than this computer and that account?"),
    ("copy", "Do you have your own copy of what it holds (export, backup) that you could restore elsewhere?"),
    ("fallback", "If it were unavailable for a week, do you have another way (a second provider, an offline method)?"),
)
THIRD_PARTY_ANSWERS = ("yes", "partly", "no", "n/a")


def _pert(rng, lo, ml, hi, lamb=4.0):
    """One draw from a beta-PERT distribution (the usual choice for expert ranges: most weight near the most likely)."""
    if hi <= lo:
        return float(lo)
    ml = min(max(ml, lo), hi)
    a = 1 + lamb * (ml - lo) / (hi - lo)
    b = 1 + lamb * (hi - ml) / (hi - lo)
    return lo + rng.betavariate(a, b) * (hi - lo)


def _poisson(rng, lam):
    if lam <= 0:
        return 0
    if lam > 30:                                        # normal approximation for large rates
        return max(0, int(round(rng.gauss(lam, math.sqrt(lam)))))
    limit, k, p = math.exp(-lam), 0, rng.random()
    while p > limit:
        k += 1
        p *= rng.random()
    return k


def fair_simulate(lef, loss, years=FAIR_YEARS, seed="cybershield"):
    """Annual losses of `years` simulated years. lef and loss are (min, most likely, max). Reproducible: same seed, same
    numbers, so a report can be checked."""
    rng = random.Random(seed)
    out = []
    for _ in range(years):
        n = _poisson(rng, _pert(rng, *lef))
        out.append(sum(_pert(rng, *loss) for _ in range(n)))
    return out


def fair_stats(annual):
    s = sorted(annual)
    n = len(s)
    q = lambda p: s[min(n - 1, int(p * n))]          # noqa: E731
    return {"ale": sum(s) / n, "p50": q(0.5), "p90": q(0.9), "p95": q(0.95), "p_any": sum(1 for v in s if v > 0) / n}


def fair_inputs(sc, profile=None):
    """(lef, loss, source) for a scenario: your estimate (cybershield --fair-set) or CyberShield's starting values."""
    mine = ((profile or {}).get("fair") or {}).get(sc["id"]) or {}
    base = sc.get("fair") or {}
    lef = mine.get("lef") or base.get("lef")
    loss = mine.get("loss") or base.get("loss")
    if not lef or not loss:
        return None, None, None
    return [float(x) for x in lef], [float(x) for x in loss], ("your estimate" if mine else "CyberShield's starting values")


def _factors(sc, status, override=None):
    """Multipliers on frequency and on loss from the controls as they are (or as `override` says, for what-ifs)."""
    f = {"likelihood": 1.0, "impact": 1.0}
    for c in sc.get("controls", []):
        st = (override or {}).get(c["id"], status.get(c["id"], "UNKNOWN"))
        credit = CONTROL_CREDIT.get(st, 0.0)
        f[c["on"]] *= 1 - credit * (1 - FAIR_CONTROL_FACTOR ** float(c["by"]))
    return f["likelihood"], f["impact"]


def fair_scenario(sc, status, profile=None, seen=0, years=FAIR_YEARS, override=None):
    """{'inherent': stats, 'residual': stats, 'lef', 'loss', 'source', 'factors'} or None without estimates."""
    lef, loss, source = fair_inputs(sc, profile)
    if not lef:
        return None
    raise_ = FAIR_SEEN_FACTOR if seen else 1.0
    lef0 = [x * raise_ for x in lef]
    fl, fm = _factors(sc, status, override)
    seed = sc["id"]
    inh = fair_stats(fair_simulate(lef0, loss, years, seed))
    res = fair_stats(fair_simulate([x * fl for x in lef0], [x * fm for x in loss], years, seed))
    return {"inherent": inh, "residual": res, "lef": lef0, "loss": loss, "source": source, "factors": (fl, fm), "seen": bool(seen)}


def fair_control_value(sc, status, profile=None, seen=0, years=FAIR_GUI_YEARS):
    """[(control id, status, euros a year it saves now, euros a year more it would save at PASS)]."""
    now = fair_scenario(sc, status, profile, seen, years)
    if not now:
        return []
    out = []
    for c in sc.get("controls", []):
        st = status.get(c["id"], "UNKNOWN")
        off = fair_scenario(sc, status, profile, seen, years, {c["id"]: "FAIL"})["residual"]["ale"]
        on = fair_scenario(sc, status, profile, seen, years, {c["id"]: "PASS"})["residual"]["ale"]
        out.append((c["id"], st, off - now["residual"]["ale"], now["residual"]["ale"] - on))
    out.sort(key=lambda x: -(x[2] + x[3]))
    return out


def fair_register(results, rows, profile=None, years=FAIR_YEARS):
    """[(scenario, fair result)] for every scenario with estimates, in register order, and the portfolio total."""
    status = {c["id"]: s for c, s, _ in results}
    out, inh_years, res_years = [], [0.0] * years, [0.0] * years
    for sc, r in rows:
        f = fair_scenario(sc, status, profile, r.get("seen", 0), years)
        if not f:
            continue
        out.append((sc, f))
        fl, fm = f["factors"]
        for i, v in enumerate(fair_simulate(f["lef"], f["loss"], years, sc["id"])):
            inh_years[i] += v
        for i, v in enumerate(fair_simulate([x * fl for x in f["lef"]], [x * fm for x in f["loss"]], years, sc["id"])):
            res_years[i] += v
    total = {"inherent": fair_stats(inh_years), "residual": fair_stats(res_years)} if out else None
    return out, total


def _eur(v):
    return f"€{v:,.0f}".replace(",", " ")


def set_fair(sid, lef=None, loss=None, reset=False, data=None, path=None):
    """Stores your own estimate for a scenario: lef and loss as 'min,most likely,max'."""
    data = data or load_controls()
    if sid not in {s["id"] for s in data.get("scenarios", [])}:
        return False, f"No scenario {sid}: cybershield --fair lists them."
    prof = load_risk_profile(path)
    fair = dict(prof.get("fair") or {})
    if reset:
        fair.pop(sid, None)
        save_risk_profile(None, path, extra={"fair": fair})
        return True, f"[OK] {sid}: back to CyberShield's starting values."
    rec = dict(fair.get(sid) or {})
    for key, val, lo_hi in (("lef", lef, (0, 365)), ("loss", loss, (0, 10_000_000))):
        if val is None:
            continue
        try:
            nums = [float(x) for x in str(val).replace(";", ",").split(",")]
        except ValueError:
            return False, f"--{key} takes three numbers: minimum,most likely,maximum (e.g. 0.05,0.2,1)."
        if len(nums) != 3 or not (lo_hi[0] <= nums[0] <= nums[1] <= nums[2] <= lo_hi[1]):
            return False, (f"--{key} takes minimum <= most likely <= maximum, between {lo_hi[0]} and {lo_hi[1]:g}"
                           + (" events a year." if key == "lef" else " euros per event."))
        rec[key] = nums
    if not rec:
        return False, "Give --lef and/or --loss (or --reset)."
    fair[sid] = rec
    save_risk_profile(None, path, extra={"fair": fair})
    return True, f"[OK] {sid}: your estimate saved ({', '.join(f'{k} {v}' for k, v in rec.items())})."


def fair_text(results, rows, profile=None, sid=None):
    status = {c["id"]: s for c, s, _ in results}
    reg, total = fair_register(results, rows, profile)
    out = ["RISK IN EUROS — FAIR (Factor Analysis of Information Risk), Monte Carlo over "
           f"{FAIR_YEARS} simulated years per scenario", "",
           "How often a loss happens (events a year) x how big one loss is (euros), each a range (min, most likely, max).",
           "Expected = the average year. Bad year = 1 year in 10 is worse than this (90th percentile).", ""]
    if not reg:
        return "\n".join(out + ["No scenario has estimates."])
    if sid:
        hit = [(sc, f) for sc, f in reg if sc["id"] == sid]
        if not hit:
            return f"No estimates for {sid}."
        sc, f = hit[0]
        seen = next((r.get("seen", 0) for s, r in rows if s["id"] == sid), 0)
        out += [f"{sc['id']}  {sc['title']}  ({f['source']})",
                f"  Frequency: {f['lef'][0]:g} / {f['lef'][1]:g} / {f['lef'][2]:g} events a year"
                + (f" (raised x{FAIR_SEEN_FACTOR:g} by queued alerts)" if f["seen"] else ""),
                f"  One loss: {_eur(f['loss'][0])} / {_eur(f['loss'][1])} / {_eur(f['loss'][2])}. {sc['fair'].get('loss_why', '')}",
                f"  Your controls multiply the frequency by {f['factors'][0]:.2f} and the loss by {f['factors'][1]:.2f}", "",
                f"  {'':<10}{'Expected/yr':>14}{'Bad year (P90)':>16}{'P95':>12}{'Chance of any loss':>22}"]
        for k in ("inherent", "residual"):
            s = f[k]
            out.append(f"  {k.capitalize():<10}{_eur(s['ale']):>14}{_eur(s['p90']):>16}{_eur(s['p95']):>12}{s['p_any'] * 100:>21.0f}%")
        out += ["", "  What each control is worth (euros a year):"]
        for cid, st, saves, more in fair_control_value(sc, status, profile, seen):
            out.append(f"    {cid:<16} {st:<8} saves {_eur(saves):>9} now" + (f", {_eur(more)} more at PASS" if more >= 1 else ""))
        out += ["", f"  Your own estimate: cybershield --fair-set {sid} --lef 0.05,0.2,1 --loss 200,1000,5000 (--reset to undo)"]
    else:
        out.append(f"{'Scenario':<44}{'Expected/yr':>13}{'Bad year':>12}   {'Inherent exp.':>14}")
        for sc, f in sorted(reg, key=lambda x: -x[1]["residual"]["ale"]):
            out.append(f"{sc['title'][:44]:<44}{_eur(f['residual']['ale']):>13}{_eur(f['residual']['p90']):>12}   "
                       f"{_eur(f['inherent']['ale']):>14}" + ("  *" if f["source"] == "your estimate" else ""))
        out += [f"{'TOTAL (all scenarios in the same simulated years)':<44}{_eur(total['residual']['ale']):>13}"
                f"{_eur(total['residual']['p90']):>12}   {_eur(total['inherent']['ale']):>14}",
                "* your own estimate. A bad year of €0 means fewer than 1 year in 10 has any loss: rare but costly risks show",
                "  in P95 and in the chance of a loss (cybershield --fair RSK-ID).", "",
                f"Your controls lower the expected yearly loss from {_eur(total['inherent']['ale'])} to {_eur(total['residual']['ale'])}.",
                "Details and what each control is worth: cybershield --fair RSK-ID"]
    out += ["", refs_block(["FAIR-2.1", "FAIR-LEF", "FAIR-LM", "FAIR-RANGES", "ISO27005-7.3.2", "ISO31000-6.4.3"]),
            "Estimates, not prices: use them to compare risks and controls, not as a valuation. MIT License | no warranty."]
    return "\n".join(out)


# ---- insurance readiness
def insurance_readiness(results, data=None):
    """{'cyber': [(control, status, what insurers ask)], 'property': [...], 'score': {...}}. Controls with an 'insurer'
    text are what cyber insurers commonly ask; property ones (domain property) are what a home contents claim needs."""
    data = data or load_controls()
    out = {"cyber": [], "property": []}
    for c, st, ev in results:
        if c.get("domain") == "property":
            out["property"].append((c, st, ev))
        elif c.get("insurer"):
            out["cyber"].append((c, st, ev))
    score = {}
    for k, items in out.items():
        assessed = [s for _, s, _ in items if s in CONTROL_CREDIT]
        score[k] = round(100 * sum(CONTROL_CREDIT[s] for s in assessed) / len(assessed)) if assessed else None
    out["score"] = score
    return out


def insurance_text(results, data=None):
    ins = insurance_readiness(results, data)
    out = ["INSURANCE READINESS — what insurers commonly ask, answered from this computer (not an underwriting opinion)", ""]
    for key, head in (("cyber", "CYBER INSURANCE (questions on a typical proposal form)"),
                      ("property", "HOME CONTENTS / PROPERTY (what a claim for the hardware needs)")):
        sc = ins["score"][key]
        out.append(f"{head}: {sc if sc is not None else '-'}% ready")
        for c, st, ev in sorted(ins[key], key=lambda x: (x[1] == "PASS", x[0]["id"])):
            ask = c.get("insurer") or c["title"]
            out.append(f"  [{st:<7}] {c['id']:<16} {ask}")
            if st != "PASS":
                out.append(f"            {ev}" + (f"\n            Fix: {c['fix'][0]['title']}: $ {c['fix'][0]['cmd']}" if c.get("fix") else ""))
        out.append("")
    out += ["Also ready for a claim: the audit vault (sealed timeline of what happened), the risk report PDF, the incident",
            "contacts (CTL-IRCONTACTS) and the inventory (CTL-INVENTORY). Insurance transfers money, not your data: it never",
            "replaces backup and encryption (ISO 31000 6.5.2: sharing a risk leaves the rest with you).",
            refs_block(["ISO31000-6.5.2", "ISO27005-8.2", "ISO27001-A.5.9"])]
    return "\n".join(out)


# ---- third parties
def third_party_rows(data=None, profile=None):
    """[(party, answers, status, gaps)] with status OK / GAPS / NOT ANSWERED / NOT USED."""
    data = data or load_controls()
    answers = ((profile if profile is not None else load_risk_profile()).get("third_parties") or {})
    out = []
    for tp in data.get("third_parties", []):
        a = answers.get(tp["id"], {})
        if a.get("used") == "no":
            out.append((tp, a, "NOT USED", []))
            continue
        given = {k: a.get(k) for k, _ in THIRD_PARTY_QUESTIONS}
        if not any(given.values()):
            out.append((tp, a, "NOT ANSWERED", [k for k, _ in THIRD_PARTY_QUESTIONS]))
            continue
        gaps = [k for k, v in given.items() if v in (None, "no", "partly")]
        out.append((tp, a, "GAPS" if gaps else "OK", gaps))
    return out


def set_third_party(tid, answers, data=None, path=None):
    data = data or load_controls()
    if tid not in {t["id"] for t in data.get("third_parties", [])}:
        return False, f"No third party {tid}: cybershield --third-parties lists them."
    bad = {k: v for k, v in answers.items() if v is not None and (k not in dict(THIRD_PARTY_QUESTIONS) and k != "used"
                                                                 or v not in THIRD_PARTY_ANSWERS)}
    if bad:
        return False, f"Answers are {'/'.join(THIRD_PARTY_ANSWERS)} for --used --mfa --recovery --copy --fallback ({bad})."
    prof = load_risk_profile(path)
    tps = dict(prof.get("third_parties") or {})
    rec = dict(tps.get(tid) or {})
    rec.update({k: v for k, v in answers.items() if v is not None})
    rec["answered"] = utc_stamp()[:10]
    tps[tid] = rec
    save_risk_profile(None, path, extra={"third_parties": tps})
    return True, f"[OK] {tid}: answers saved."


def third_parties_text(data=None, profile=None):
    data = data or load_controls()
    titles = {s["id"]: s["title"] for s in data.get("scenarios", [])}
    qs = dict(THIRD_PARTY_QUESTIONS)
    out = ["THIRD PARTIES — the services your computer's data and accounts depend on", ""]
    for tp, a, st, gaps in third_party_rows(data, profile):
        out += [f"{tp['id']}  {tp['name']} ({tp['examples']}) — {st}",
                f"  Holds: {tp['holds']}", f"  If it is down: {tp['if_down']}", f"  If it is compromised: {tp['if_compromised']}",
                f"  Feeds: {', '.join(f'{s} {titles.get(s, s)}' for s in tp.get('scenarios', []))}"]
        if st == "NOT ANSWERED":
            out.append(f"  Answer: cybershield --third-party-set {tp['id']} --mfa yes --recovery yes --copy partly --fallback no")
        for g in gaps if st == "GAPS" else []:
            out.append(f"  Gap ({a.get(g) or 'not answered'}): {qs[g]}")
        out.append("")
    out += [refs_block(["ISO27001-A.5.19", "ISO27001-A.5.21", "ISO27001-A.5.22", "ISO27001-A.5.23", "CSF-GV.SC-04", "CSF-GV.SC-07"]),
            "Answers stay in your risk profile (your home folder); nothing is sent anywhere."]
    return "\n".join(out)


def refs_block(ids, table=None):
    table = table or load_references()
    rows = [f"  {ref_label(r, table)} — {table['refs'][r]['title']}" for r in ids if r in table["refs"]]
    return ("Standards:\n" + "\n".join(rows)) if rows else ""


def with_refs(qa):
    table = load_references()
    out = []
    for q, a in qa:
        block = refs_block(RISK_QUESTION_REFS.get(q, []), table)
        out.append((q, f"{a}\n{block}" if block else a))
    return out


def risk_standards_text():
    table = load_references()
    out = ["STANDARDS AND FRAMEWORKS BEHIND THE RISK CENTRE — each step of the risk process, the clause (and item) of each",
           "standard that defines it, and where CyberShield does it. Mappings show what each step supports, not compliance.", ""]
    for step, ids, where in RISK_PROCESS:
        out.append(step.upper())
        out += [f"  {ref_label(r, table)} — {table['refs'][r]['title']}" for r in ids if r in table["refs"]]
        out += [f"  In CyberShield: {where}", ""]
    docs = sorted({table["refs"][r]["doc"] for _, ids, _ in RISK_PROCESS for r in ids if r in table["refs"]})
    out.append("SOURCES")
    out += [f"  {table['docs'][d]['name']} — {table['docs'][d].get('url', '')}" for d in docs]
    out.append(f"  References verified: {table.get('verified', '?')}")
    return "\n".join(out)


def scenario_qa(sc, r, results, profile, alerts=None, data=None):
    """[(question, answer)] for one scenario, from this computer's data (ISO 31000, ISO/IEC 27005, NIST SP 800-30)."""
    data = data or load_controls()
    titles = {c["id"]: c["title"] for c in data.get("controls", [])}
    status = {c["id"]: s for c, s, _ in results}
    level, rec = appetite(profile), (profile.get("treatments") or {}).get(sc["id"])
    red = {"likelihood": [], "impact": []}
    for c in sc.get("controls", []):
        credit = CONTROL_CREDIT.get(status.get(c["id"], "UNKNOWN"), 0.0)
        red[c["on"]].append(f"{c['id']} {status.get(c['id'], 'UNKNOWN')} -{c['by'] * credit:g}")
    raised = [f"+1 because {r['seen']} queued alert(s) in {RISK_WINDOW_DAYS} days ({', '.join(f'{k} x{v}' for k, v in r.get('by_rule', {}).items())})"] if r["seen"] else []
    if r["confirmed"]:
        raised.append(f"+1 because {r['confirmed']} was confirmed as a true positive")
    qa = [
        ("What is the asset, the threat and the vulnerability?",
         f"Asset: {sc['asset']}\nThreat: {sc['threat']}\nVulnerability: {sc['vulnerability']}"),
        ("What is the cause, the event and the consequence?",
         f"Cause: {sc['cause']}\nEvent: {sc['event']}\nConsequence: {sc['consequence']}"),
        ("Why this likelihood?",
         f"Starting value {sc['likelihood']} (CyberShield's estimate for a home computer)"
         + ("; " + "; ".join(raised) if raised else "; no queued alert raised it")
         + f" = {r['l0']} inherent. Controls: {', '.join(red['likelihood']) or 'none'} -> {r['l1']} residual (never below 1)."),
        ("Why this impact?", f"{sc['impact_why']} Controls: {', '.join(red['impact']) or 'none'} -> {r['i1']} residual."),
        ("What is inherent and what is residual, and why the gap?",
         f"Inherent {r['inherent']} ({risk_level(r['inherent'])}) is the risk with no control working; residual {r['residual']} "
         f"({risk_level(r['residual'])}) is what remains with your controls as they are today. The gap ({r['inherent'] - r['residual']}) "
         "is the value of your controls for this scenario."),
        ("Is it within appetite?",
         f"Your appetite is {level}: residual {risk_level(r['residual'])} is "
         + ("within it." if within_appetite(r["residual"], level) else "ABOVE it: it needs a treatment decision (cybershield --treat).")),
        ("Which treatment, and why not the others?",
         "\n".join(f"{o.capitalize()}: {sc['treatments'][o]}" for o in TREATMENT_OPTIONS)
         + ("\nBest next controls: " + "; ".join(f"{cid} {titles.get(cid, '')} [{st}]" for _, cid, st, _ in r["gaps"][:3]) if r["gaps"] else "")),
        ("Who owns it, and when is it reviewed?",
         (f"{rec['option'].capitalize()}, owner {rec['owner']}, decided {rec['decided']}"
          + (f", review by {rec['review_by']}" if rec.get("review_by") else "") + (f", due {rec['due']}" if rec.get("due") else "")
          + f". Why: {rec['reason']}" + (f"\nAttention: {treatment_status(rec)}" if treatment_status(rec) else ""))
         if rec else "Nobody yet. Record a decision: cybershield --treat " + sc["id"] + " --option mitigate --owner \"$USER\" "
         "--reason 'what you will do and why' --due " + datetime.fromtimestamp(time.time() + 30 * 86400, timezone.utc).strftime("%Y-%m-%d")),
        ("What early warning would I see?", sc["early_warning"]),
        ("What is the physical side of this risk?", sc["physical"]),
    ]
    bia = [(a, v, st) for a, v, st, _ in bia_rows(data, profile) if sc["id"] in a.get("scenarios", [])]
    if bia:
        qa.append(("How long can I live without it?", "\n".join(
            f"{a['title']}: MTPD {_hours(v['mtpd_h'])}, RTO {_hours(v['rto_h'])}" + (f", RPO {_hours(v['rpo_h'])}" if v["rpo_h"] is not None else "")
            + f" — {st}. MBCO: {v['mbco']}" for a, v, st in bia) + "\nDetails and gaps: cybershield --bia"))
    f = fair_scenario(sc, status, profile, r.get("seen", 0), FAIR_GUI_YEARS)
    if f:
        qa.append(("What could it cost in a year?",
                   f"Expected {_eur(f['residual']['ale'])} a year with your controls ({_eur(f['inherent']['ale'])} without them); "
                   f"a bad year (1 in 10) {_eur(f['residual']['p90'])}. From {f['source']}: {f['lef'][1]:g} events a year most likely, "
                   f"{_eur(f['loss'][1])} per event most likely. {sc['fair'].get('loss_why', '')}\nDetails: cybershield --fair {sc['id']}"))
    if alerts is not None:
        mine = [a for a in alerts if a.get("id") in sc.get("rules", [])]
        qa.append(("Which alerts touched it?", "\n".join(f"{a.get('timestamp')}  {a.get('id')}  {a.get('title', '')[:70]}  "
                                                       f"(cybershield --lesson {a.get('entry_digest', '')[:12]})" for a in mine[-10:])
                   or f"None in the queue. The rules that watch it: {', '.join(sc.get('rules', [])) or 'none'}."))
    return with_refs(qa)


def control_qa(ctl, st, ev, data=None, history=None, now=None):
    """[(question, answer)] for one control."""
    data = data or load_controls()
    uses = [(sc, c) for sc in data.get("scenarios", []) for c in sc.get("controls", []) if c["id"] == ctl["id"]]
    hist = (history if history is not None else control_history()[0])
    last, due, overdue = control_next_test(ctl, hist, now)
    recs = hist.get(ctl["id"]) or []
    changed = next((f"{p['status']} -> {q['status']} on {q['tested'][:10]}" for p, q in zip(recs[::-1][1:], recs[::-1])
                    if p["status"] != q["status"]), "")
    others = {sc["id"]: [c["id"] for c in sc["controls"] if c["id"] != ctl["id"]] for sc, _ in uses}
    qa = [
        ("What risk does this control reduce, and how?",
         "\n".join(f"{sc['id']} {sc['title']}: lowers {c['on']} by {c['by']:g} when it passes (half when partial)" for sc, c in uses)
         or "No scenario uses it yet: it counts in the posture only."),
        ("Does it actually work?", f"{st}. Evidence: {ev}\nLast tested {last or 'never'}, next test due {due}"
         + (" (OVERDUE)" if overdue else "") + (f". Changed: {changed}" if changed else "")),
        ("Is it preventive, detective, corrective or recovery?",
         f"{ctl.get('type', '?').capitalize()}. Preventive controls stop the event, detective ones tell you it happened, corrective "
         "ones limit the damage, recovery ones bring you back. A scenario covered by one type only has a gap."),
        ("What happens if it fails silently?",
         "\n".join(f"{sid}: still covered by {', '.join(o) or 'nothing else'}" for sid, o in others.items())
         or "Nothing depends on it."),
        ("Which frameworks ask for it?", ", ".join(ref_label(x) for x in ctl.get("refs", [])) or "-"),
        ("Would an insurer ask about it?", f"Yes: {ctl['insurer']}." if ctl.get("insurer") else "Not usually on its own."),
    ]
    return with_refs(qa)


def qa_text(qa):
    out = []
    for q, a in qa:
        out.append(f"  {q}")
        out += [f"    {line}" for line in str(a).splitlines()]
    return out


def risk_overview_text(cfg, results, rows, profile, now=None):
    score, assessed, total = posture(results)
    out = ["RISK CENTRE — this computer (educational; not an audit, insurance or certification opinion)",
           f"Posture {score if score is not None else '-'}% ({assessed} of {total} controls assessed) | appetite {appetite(profile)} | "
           f"window {RISK_WINDOW_DAYS} days", "", heatmap_text(rows), "", "KEY RISK INDICATORS"]
    out += [f"  [{st:<4}] {name}: {val}  ({why})" for name, val, st, why in risk_kris(cfg, results, rows, profile, now)]
    out += ["", "TREATMENT PLAN"]
    tre = profile.get("treatments") or {}
    for sc, r in rows:
        rec = tre.get(sc["id"])
        flag = "" if within_appetite(r["residual"], appetite(profile)) else "  ABOVE APPETITE"
        out.append(f"  {sc['id']:<16} {r['residual']:>2} {risk_level(r['residual']):<8} "
                   + (f"{rec['option']:<9} owner {rec['owner']}" + (f"  ! {treatment_status(rec, now)}" if treatment_status(rec, now) else "")
                      if rec else "no decision") + flag)
    out += ["", "Details and the questions a risk professional asks: cybershield --risks RSK-ID | cybershield --controls CTL-ID",
            "Decide: cybershield --treat RSK-ID --option mitigate|transfer|accept|avoid --owner NAME --reason TEXT [--due YYYY-MM-DD]"]
    return "\n".join(out)


def risk_detail_text(sid, cfg, results, rows, profile, data=None):
    hit = [(sc, r) for sc, r in rows if sc["id"].lower() == str(sid).lower()]
    if not hit:
        return f"No scenario {sid!r}: " + ", ".join(sc["id"] for sc, _ in rows)
    sc, r = hit[0]
    out = [f"{sc['id']}  {sc['title']}  —  inherent {r['inherent']} ({risk_level(r['inherent'])}), "
           f"residual {r['residual']} ({risk_level(r['residual'])})", ""]
    try:
        alerts = all_alerts(cfg)
    except OSError:
        alerts = None
    out += qa_text(scenario_qa(sc, r, results, profile, alerts, data))
    return "\n".join(out)


def _keep_tests(results, rows=None):
    """Records the control tests (and the risk history point) of a CLI or dashboard assessment; never fails the command."""
    try:
        record_control_tests(results)
        if rows is not None:
            record_risk_history(results, rows)
    except OSError as e:
        warn(f"could not keep the test history: {e}")


RISK_LEVEL_COLOURS = {"Low": "#d9f2e3", "Medium": "#fdf0c8", "High": "#fbd9c4", "Critical": "#f5c2c2"}


def risk_report_pdf(cfg, results, rows, profile, path=None, now=None):
    """The risk report for whoever decides: executive summary, heat map, register, treatment plan, key risk indicators,
    controls with their evidence digests, method and limits. Returns the path (a .txt when reportlab is missing)."""
    now = now or time.time()
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now))
    if not path:
        problem = evidence_dir_problem(evidence_base(cfg))
        if problem:
            raise RuntimeError(problem)
        path = os.path.join(evidence_base(cfg), REPORTS_DIR, f"RISK-REPORT-{stamp}.pdf")
    os.makedirs(os.path.dirname(os.path.abspath(path)), mode=0o700, exist_ok=True)
    score, assessed, total = posture(results)
    level = appetite(profile)
    tre = profile.get("treatments") or {}
    kris = risk_kris(cfg, results, rows, profile, now)
    over = [(sc, r) for sc, r in rows if not within_appetite(r["residual"], level)]
    hist = control_history()[0]
    titles = {c["id"]: c["title"] for c, _, _ in results}
    host = sanitize_field(os.uname().nodename, 64)
    when = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(now))
    summary = [f"Posture {score if score is not None else '-'}% of the achievable risk reduction ({assessed} of {total} controls assessed).",
               (f"{len(over)} risk(s) above the appetite ({level}): " + ", ".join(f"{sc['title']} ({risk_level(r['residual'])})" for sc, r in over) + "."
                if over else f"Every residual risk is within the appetite ({level})."),
               f"Highest residual risk: {rows[0][0]['title']} ({rows[0][1]['residual']}, {risk_level(rows[0][1]['residual'])})." if rows else ""]
    best = sorted({(g[0], g[1]) for _, r in rows for g in r["gaps"]}, key=lambda g: -g[0])[:3]
    summary.append("Most useful next steps: " + "; ".join(f"{cid} {titles.get(cid, '')}" for _, cid in best) + "." if best else "")
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    except ImportError:
        txt = path[:-4] + ".txt" if path.endswith(".pdf") else path + ".txt"
        body = "\n".join(["RISK REPORT — " + host + " — " + when, ""] + [s_ for s_ in summary if s_] + ["",
                          risk_overview_text(cfg, results, rows, profile, now)])
        _write_private(txt, body + "\n")
        return txt
    W = A4[0] - 72
    ink, mute, rule_c = colors.HexColor("#0f172a"), colors.HexColor("#475569"), colors.HexColor("#cbd5e1")
    st_h1 = ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=16, leading=20, textColor=ink, spaceAfter=4)
    st_h2 = ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=11.5, leading=15, textColor=ink, spaceBefore=10, spaceAfter=4)
    st_b = ParagraphStyle("b", fontName="Helvetica", fontSize=9, leading=12.5, textColor=ink)
    st_s = ParagraphStyle("s", fontName="Helvetica", fontSize=7.5, leading=10, textColor=mute)
    st_c = ParagraphStyle("c", fontName="Helvetica", fontSize=7.5, leading=9.5, textColor=ink)

    def esc(x):
        return str(x).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    def table(head, data, widths, extra=()):
        t_ = Table([[Paragraph(f"<b>{esc(h)}</b>", st_c) for h in head]] + [[Paragraph(esc(c), st_c) for c in row] for row in data],
                   colWidths=widths, repeatRows=1)
        t_.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, rule_c), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef2f7")),
                                ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 3),
                                ("BOTTOMPADDING", (0, 0), (-1, -1), 3)] + list(extra)))
        return t_
    story = [Paragraph("Risk report — this computer", st_h1),
             Paragraph(esc(f"Host {host} · {when} · CyberShield DFIR {__version__} · appetite {level} · window {RISK_WINDOW_DAYS} days"), st_s),
             Paragraph("Educational self-assessment of one computer: not an audit, insurance assessment or certification. "
                       "Every number can be checked with cybershield --risk-centre and --controls.", st_s),
             Paragraph("Executive summary", st_h2)]
    story += [Paragraph(esc(x), st_b) for x in summary if x]
    story.append(Paragraph("Heat map (residual position; inherent in brackets)", st_h2))
    cells = {}
    for sc, r in rows:
        code = sc["id"].replace("RSK-", "")[:2]
        cells.setdefault((r["l1"], r["i1"]), []).append(code)
        cells.setdefault((r["l0"], r["i0"]), []).append(f"({code.lower()})")
    grid = [["Impact"] + [f"L{lk}" for lk in range(1, 6)]]
    style = [("GRID", (0, 0), (-1, -1), 0.4, rule_c), ("FONT", (0, 0), (-1, -1), "Helvetica", 8), ("ALIGN", (0, 0), (-1, -1), "CENTER"),
             ("VALIGN", (0, 0), (-1, -1), "MIDDLE")]
    for row_i, i in enumerate(range(5, 0, -1), 1):
        grid.append([f"I{i}"] + [" ".join(cells.get((lk, i), [])) for lk in range(1, 6)])
        for lk in range(1, 6):
            style.append(("BACKGROUND", (lk, row_i), (lk, row_i), colors.HexColor(RISK_LEVEL_COLOURS[risk_level(i * lk)])))
    hm = Table(grid, colWidths=[40] + [80] * 5, rowHeights=[16] + [26] * 5)
    hm.setStyle(TableStyle(style))
    story += [hm, Paragraph(esc("Codes: " + ", ".join(f"{sc['id'].replace('RSK-', '')[:2]} = {sc['title']}" for sc, _ in rows)
                                + ". L = likelihood, I = impact (1-5); risk = L x I: Low <= 4, Medium <= 9, High <= 16, Critical above."), st_s)]
    story.append(Paragraph("Risk register", st_h2))
    story.append(table(["Scenario", "Inherent", "Residual", "Appetite", "Evidence (queued alerts)"],
                       [[f"{sc['id']} {sc['title']}", f"{r['inherent']} {risk_level(r['inherent'])}", f"{r['residual']} {risk_level(r['residual'])}",
                         "within" if within_appetite(r["residual"], level) else "ABOVE",
                         ", ".join(f"{k} x{v}" for k, v in r.get("by_rule", {}).items()) or "none"] for sc, r in rows],
                       [W * 0.36, W * 0.12, W * 0.12, W * 0.1, W * 0.3]))
    story.append(Paragraph("Treatment plan", st_h2))
    story.append(table(["Scenario", "Decision", "Owner", "Dates", "Reason"],
                       [[sc["id"], (tre.get(sc["id"]) or {}).get("option", "no decision"), (tre.get(sc["id"]) or {}).get("owner", "-"),
                         " ".join(x for x in (f"decided {tre[sc['id']]['decided']}" if sc["id"] in tre else "",
                                              f"due {tre[sc['id']].get('due')}" if tre.get(sc["id"], {}).get("due") else "",
                                              f"review {tre[sc['id']].get('review_by')}" if tre.get(sc["id"], {}).get("review_by") else "") if x) or "-",
                         (tre.get(sc["id"]) or {}).get("reason", "")] for sc, _ in rows],
                       [W * 0.18, W * 0.12, W * 0.12, W * 0.2, W * 0.38]))
    story.append(Paragraph("Key risk indicators", st_h2))
    story.append(table(["Indicator", "Value", "Status", "Why it matters"], [[n, v, s_, why] for n, v, s_, why in kris],
                       [W * 0.26, W * 0.22, W * 0.08, W * 0.44]))
    story.append(Paragraph("Controls and their evidence", st_h2))
    rows_c = []
    for c, st_, ev in results:
        last, due, overdue = control_next_test(c, hist, now)
        rows_c.append([f"{c['id']} {c['title']}", c.get("type", ""), st_, f"{last or 'never'} / {due}" + (" (due)" if overdue else ""),
                       f"{str(ev)[:150]} [sha256 {hashlib.sha256(str(ev).encode()).hexdigest()[:12]}]"])
    story.append(table(["Control", "Type", "Status", "Tested / next", "Evidence"], rows_c,
                       [W * 0.25, W * 0.1, W * 0.12, W * 0.15, W * 0.38]))
    story.append(Paragraph("Business impact analysis (ISO 22301:2019 8.2.2)", st_h2))
    story.append(table(["Asset", "MTPD", "RTO / achieved", "RPO / achieved", "MBCO", "Status"],
                       [[f"{a['id']} {a['title']}", _hours(v["mtpd_h"]), f"{_hours(v['rto_h'])} / {_hours(v['achieved_rto_h'])}",
                         f"{_hours(v['rpo_h'])} / {_hours(v['achieved_rpo_h'])}", v["mbco"], st_]
                        for a, v, st_, _ in bia_rows(profile=profile)],
                       [W * 0.2, W * 0.08, W * 0.14, W * 0.14, W * 0.32, W * 0.12]))
    story.append(Paragraph(esc("MTPD: longest tolerable disruption. RTO: when it must be back (inside the MTPD). RPO: how much data "
                               "can be lost. MBCO: what must work first (ISO 22300:2021). 'Achieved' is what you measured."), st_s))
    story.append(Paragraph("Gap analysis (ISO/IEC 27001:2022 6.1.3 c))", st_h2))
    grows = []
    for fw in GAP_FRAMEWORKS:
        g = gap_analysis(results, fw)
        assessed = [x for x in g if x[3] != "not assessed"]
        pct = round(100 * sum(1 if x[3] == "met" else 0.5 if x[3] == "partly" else 0 for x in assessed) / len(assessed)) if assessed else None
        gaps = [load_references()["refs"][x[0]]["provision"] for x in g if x[3] in ("gap", "partly")]
        grows.append([GAP_FRAMEWORKS[fw][1], f"{len(g)} mapped, {len(assessed)} assessed", f"{pct if pct is not None else '-'}%",
                      ", ".join(gaps[:8]) + (" ..." if len(gaps) > 8 else "") or "none"])
    story.append(table(["Framework", "Items", "Met", "Gaps (partly or not met)"], grows, [W * 0.24, W * 0.18, W * 0.08, W * 0.5]))
    story.append(Paragraph("Covers the items CyberShield's controls map to, not every item of each framework; not a statement of "
                           "compliance.", st_s))
    story.append(Paragraph("Risk in euros (FAIR, Monte Carlo)", st_h2))
    freg, ftot = fair_register(results, rows, profile)
    if freg:
        story.append(table(["Scenario", "Events a year (min / likely / max)", "One loss (min / likely / max)", "Expected a year",
                            "Bad year (P90)", "Without controls"],
                           [[f"{sc['id']} {sc['title']}" + (" *" if f["source"] == "your estimate" else ""),
                             " / ".join(f"{x:g}" for x in f["lef"]), " / ".join(_eur(x) for x in f["loss"]),
                             _eur(f["residual"]["ale"]), _eur(f["residual"]["p90"]), _eur(f["inherent"]["ale"])]
                            for sc, f in sorted(freg, key=lambda x: -x[1]["residual"]["ale"])]
                           + [["TOTAL (same simulated years)", "", "", _eur(ftot["residual"]["ale"]), _eur(ftot["residual"]["p90"]),
                               _eur(ftot["inherent"]["ale"])]],
                           [W * 0.28, W * 0.15, W * 0.19, W * 0.12, W * 0.12, W * 0.14]))
        story.append(Paragraph(esc(f"{FAIR_YEARS} simulated years per scenario, beta-PERT ranges and Poisson events, reproducible seed. "
                                   "Expected = mean yearly loss; bad year = 90th percentile (€0 when fewer than 1 year in 10 has a loss: rare, "
                                   "costly risks show in P95, cybershield --fair RSK-ID). * your own estimate. Estimates to compare "
                                   "risks and controls, not a valuation (FAIR; ISO/IEC 27005:2022 7.3.2)."), st_s))
    ins = insurance_readiness(results)
    story.append(Paragraph("Insurance readiness and third parties", st_h2))
    story.append(table(["Area", "Ready", "Open items"],
                       [[label_, f"{ins['score'][k] if ins['score'][k] is not None else '-'}%",
                         ", ".join(f"{c['id']} [{st_}]" for c, st_, _ in ins[k] if st_ != "PASS") or "none"]
                        for k, label_ in (("cyber", "Cyber insurance (proposal form)"), ("property", "Home contents (claim)"))]
                       + [[f"{tp['id']} {tp['name']}", st_, ", ".join(gaps) or "-"] for tp, _, st_, gaps in third_party_rows(profile=profile)],
                       [W * 0.32, W * 0.14, W * 0.54]))
    story.append(Paragraph(esc("Insurance transfers money, not your data (ISO 31000:2018 6.5.2). Third parties: ISO/IEC 27001:2022 "
                               "A.5.19-A.5.23, NIST CSF 2.0 GV.SC-04 and GV.SC-07. Not an underwriting opinion."), st_s))
    story.append(Paragraph("Standards applied (clause and item)", st_h2))
    rt = load_references()
    story.append(table(["Step of the risk process", "Clauses", "In CyberShield"],
                       [[step, "; ".join(ref_label(r, rt) for r in ids if r in rt["refs"]), where] for step, ids, where in RISK_PROCESS],
                       [W * 0.25, W * 0.47, W * 0.28]))
    story += [Paragraph("Method and limits", st_h2),
              Paragraph("Method: ISO 31000:2018 and ISO/IEC 27005:2022 (risk as likelihood and consequence), NIST SP 800-30 Rev. 1 "
                        "for the scenario structure. Likelihood starts from CyberShield's estimate for a home computer and rises with "
                        "queued alerts not closed as benign; controls in place lower likelihood or impact by stated amounts (half for "
                        "PARTIAL). Declared answers are weaker evidence than checks. The scales and amounts are judgements shown so they "
                        "can be challenged. The euro figures (FAIR) are ranges simulated over many years, also editable.", st_b),
              Spacer(1, 6), Paragraph("MIT License · no warranty · CyberShield DFIR", st_s)]

    def footer(canv, doc_):
        canv.saveState()
        canv.setFont("Helvetica", 7)
        canv.setFillColor(mute)
        canv.drawString(36, 24, f"Risk report · {host} · {stamp}")
        canv.drawRightString(A4[0] - 36, 24, f"Page {doc_.page}")
        canv.restoreState()
    doc = SimpleDocTemplate(path, pagesize=A4, leftMargin=36, rightMargin=36, topMargin=40, bottomMargin=44,
                            title=f"Risk report {host} {stamp}", author=_acting_user(), creator=f"CyberShield DFIR {__version__}")
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return path


def export_risk_report(cfg, path=None, results=None, rows=None):
    """Assesses (unless given), writes the PDF, its SHA-256 sidecar, and seals it when run as root. Returns (ok, message)."""
    results = results if results is not None else assess_controls()
    rows = rows if rows is not None else risk_register(results, detections_by_rule(cfg))
    try:
        out = risk_report_pdf(cfg, results, rows, load_risk_profile(), path)
    except (RuntimeError, OSError) as e:
        return False, f"Risk report not written: {e}"
    digest = write_report_digest(out)
    msg = f"[OK] Risk report: {out}\n     SHA-256 {digest} (sidecar {os.path.basename(out)}.sha256)"
    if os.geteuid() == 0:
        ok, m = seal_report(out, cfg)
        msg += "\n     " + m
    else:
        msg += f"\n     Seal it in the audit vault: sudo cybershield --seal-report '{out}'"
    return True, msg
