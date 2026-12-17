

# --------------------------------------------------------------------------- business impact analysis and gap analysis (v5.2)
# BIA (ISO 22301:2019 8.2.2; terms in ISO 22300:2021; method in ISO/TS 22317:2021 and NIST SP 800-34 Rev. 1, 3.2): for each
# thing you depend on, how long you can be without it (MTPD), when it must be back (RTO, inside the MTPD), how much data
# you can afford to lose (RPO), and the minimum that must work first (MBCO). What you can achieve today is compared with
# those targets: the difference is a continuity gap. The gap analysis compares the controls in place with what each
# framework item asks (ISO/IEC 27001:2022 6.1.3 c) and d), ISO/IEC 27005:2022 8.4 and 8.5).

BIA_FIELDS = ("rto_h", "rpo_h", "mtpd_h", "achieved_rto_h", "achieved_rpo_h")
GAP_FRAMEWORKS = {"CIS": ("CIS-", "CIS Controls v8.1 Safeguards"), "ISO27001": ("ISO27001-A.", "ISO/IEC 27001:2022 Annex A controls"),
                  "CSF": ("CSF-", "NIST CSF 2.0 subcategories")}


def _hours(v):
    if v is None:
        return "-"
    v = float(v)
    return f"{v / 24:g} d" if v >= 48 and v % 24 == 0 else f"{v:g} h"


def bia_rows(data=None, profile=None):
    """[(asset, values, status, notes)]: targets (yours or the suggested ones), what you can achieve, and the gaps."""
    data, profile = data or load_controls(), profile if profile is not None else load_risk_profile()
    mine = profile.get("bia") or {}
    out = []
    for a in data.get("assets", []):
        v = {"rto_h": a["rto_h"], "rpo_h": a.get("rpo_h") if a.get("has_rpo") else None, "mtpd_h": a["mtpd_h"], "mbco": a["mbco"],
             "achieved_rto_h": None, "achieved_rpo_h": None, "own": False}
        for k, val in (mine.get(a["id"]) or {}).items():
            if k in BIA_FIELDS + ("mbco",) and val is not None:
                v[k], v["own"] = val, True
        if not a.get("has_rpo"):
            v["rpo_h"] = v["achieved_rpo_h"] = None
        notes, status = [], "OK"
        if v["rto_h"] > v["mtpd_h"]:
            status = "INCONSISTENT"
            notes.append(f"the RTO ({_hours(v['rto_h'])}) is longer than the MTPD ({_hours(v['mtpd_h'])}): recovery would come too late")
        for k, name, fix in (("rto_h", "RTO", a.get("measure_rto") or "test a restore or a rebuild and time it (CTL-RESTORE); write the steps down"),
                             ("rpo_h", "RPO", a.get("measure_rpo") or "back up more often, automatically, with one copy offline (CTL-BACKUP, CTL-OFFLINE)")):
            target, got = v[k], v["achieved_" + k]
            if target is None:
                continue
            if got is None:
                status = "NOT MEASURED" if status == "OK" else status
                notes.append(f"{name} achieved not measured yet: {fix}")
            elif float(got) > float(target):
                status = "GAP" if status in ("OK", "NOT MEASURED") else status
                notes.append(f"{name} gap: {_hours(got)} achievable against a target of {_hours(target)} ({_hours(float(got) - float(target))} "
                             f"short): {fix}")
        out.append((a, v, status, notes))
    return out


def set_bia(aid, values, path=None, data=None, now=None):
    """Records your own BIA values for an asset (hours, and the MBCO text). Returns (ok, message)."""
    data = data or load_controls()
    assets = {a["id"]: a for a in data.get("assets", [])}
    aid = str(aid or "").upper()
    if aid not in assets:
        return False, f"No asset {aid!r}: {', '.join(assets)}"
    clean = {}
    for k, val in values.items():
        if val is None or val == "":
            continue
        if k == "mbco":
            clean[k] = sanitize_field(val, 300)
            continue
        try:
            num = float(val)
        except (TypeError, ValueError):
            return False, f"{k} must be a number of hours."
        if num < 0 or num > 24 * 366:
            return False, f"{k} must be between 0 and 8784 hours."
        if k in ("rpo_h", "achieved_rpo_h") and not assets[aid].get("has_rpo"):
            return False, f"{aid} holds no data of its own: it has no RPO."
        clean[k] = num
    profile = load_risk_profile(path)
    bia = dict(profile.get("bia") or {})
    rec = dict(bia.get(aid) or {})
    rec.update(clean)
    rec["updated"] = datetime.fromtimestamp(now or time.time(), timezone.utc).strftime("%Y-%m-%d")
    rto, mtpd = rec.get("rto_h", assets[aid]["rto_h"]), rec.get("mtpd_h", assets[aid]["mtpd_h"])
    if rto > mtpd:
        return False, f"The RTO ({_hours(rto)}) cannot be longer than the MTPD ({_hours(mtpd)}): it must come back before the damage is unacceptable."
    bia[aid] = rec
    save_risk_profile(None, path, extra={"bia": bia})
    return True, f"[OK] {aid} {assets[aid]['title']}: " + ", ".join(f"{k}={v}" for k, v in clean.items())


def bia_text(rows):
    out = ["BUSINESS IMPACT ANALYSIS — what you depend on, how long you can be without it, and what you can achieve today",
           "MTPD maximum tolerable period of disruption · RTO recovery time objective (inside the MTPD) · RPO recovery point",
           "objective (how much data you can lose) · MBCO minimum business continuity objective (what must work first)", "",
           f"{'Asset':<40} {'MTPD':>7} {'RTO':>7} {'got':>7} {'RPO':>7} {'got':>7}  Status"]
    for a, v, st, _ in rows:
        out.append(f"{a['id'] + ' ' + a['title']:<40.40} {_hours(v['mtpd_h']):>7} {_hours(v['rto_h']):>7} {_hours(v['achieved_rto_h']):>7} "
                   f"{_hours(v['rpo_h']):>7} {_hours(v['achieved_rpo_h']):>7}  {st}")
    out.append("")
    for a, v, st, notes in rows:
        out += [f"{a['id']}  {a['title']} ({'your values' if v['own'] else 'suggested values: change them with --bia-set'})",
                f"  What: {a['what']}", f"  MBCO: {v['mbco']}",
                f"  Threatened by: {', '.join(a['scenarios'])}; recovered by: {', '.join(a['controls'])}"]
        out += [f"  - {n}" for n in notes] or ["  - targets met by what you can achieve today"]
        out.append("")
    out += ["Set yours: cybershield --bia-set AST-FILES --rto 48 --rpo 24 --mtpd 168 --achieved-rto 6 --achieved-rpo 168",
            "  (hours; 'achieved' = what you measured: the age of your last backup copy, the time a restore test took)",
            refs_block(["ISO22301-8.2.2", "ISO22300-3", "ISO22317-BIA", "SP80034-3.2", "ISO27001-A.5.30", "CSF-ID.AM-05"]),
            "Educational self-assessment: not an audit, insurance or certification opinion."]
    return "\n".join(out)


def gap_analysis(results, framework="CIS", data=None):
    """[(reference id, label, title, status, controls)] for every item of the framework the controls map to; status
    met / partly / gap / not assessed. Covers the items these controls map to, not the whole framework."""
    prefix = GAP_FRAMEWORKS[framework][0]
    table = load_references()
    by_ref = {}
    for c, st, _ in results:
        for r in c.get("refs", []):
            if r.startswith(prefix) and r in table["refs"]:
                by_ref.setdefault(r, []).append((c["id"], st))
    out = []
    natural = lambda lbl: [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", lbl)]   # noqa: E731 (11.2 after 2.2)
    for r, ctls in sorted(by_ref.items(), key=lambda x: natural(ref_label(x[0], table))):
        sts = {st for _, st in ctls}
        status = ("not assessed" if sts <= {"UNKNOWN"} else "met" if sts - {"UNKNOWN"} == {"PASS"} else
                  "gap" if sts - {"UNKNOWN"} == {"FAIL"} else "partly")
        out.append((r, ref_label(r, table), table["refs"][r]["title"], status, ctls))
    return out


def gap_text(results, framework="ALL", rows=None, profile=None, cfg=None):
    fws = list(GAP_FRAMEWORKS) if framework == "ALL" else [framework]
    out = ["GAP ANALYSIS — the controls in place against what each framework item asks (ISO/IEC 27001:2022 6.1.3 c) and d),",
           "ISO/IEC 27005:2022 8.4 and 8.5). It covers the items CyberShield's controls map to, not every item of each framework.", ""]
    for fw in fws:
        g = gap_analysis(results, fw)
        assessed = [x for x in g if x[3] != "not assessed"]
        score = round(100 * sum(1 if x[3] == "met" else 0.5 if x[3] == "partly" else 0 for x in assessed) / len(assessed)) if assessed else None
        out.append(f"{GAP_FRAMEWORKS[fw][1].upper()}: {len(g)} items mapped, {len(assessed)} assessed, "
                   f"{score if score is not None else '-'}% met (partly counts half)")
        for rid, label, title, st, ctls in g:
            out.append(f"  [{st:<12}] {label} — {title}")
            out.append("                 controls: " + ", ".join(f"{c} {s}" for c, s in ctls))
        out.append("")
    if rows is not None:
        b = [x for x in bia_rows(profile=profile) if x[2] != "OK"]
        out.append("CONTINUITY GAPS (business impact analysis, ISO 22301:2019 8.2.2)")
        out += [f"  {a['id']} {a['title']}: {st}; " + "; ".join(n) for a, _, st, n in b] or ["  none: every target is met"]
        out.append("")
        prof = profile if profile is not None else load_risk_profile()
        tre = prof.get("treatments") or {}
        missing = [sc["id"] for sc, r in rows if sc["id"] not in tre and not within_appetite(r["residual"], appetite(prof))]
        out.append("PROCESS GAPS")
        out.append("  Risks above appetite without an owner's decision (ISO/IEC 27001:2022 6.1.3 f)): " + (", ".join(missing) or "none"))
        hist = control_history()[0]
        due = [c["id"] for c, _, _ in results if control_next_test(c, hist)[2]]
        out.append("  Control tests overdue (ISO/IEC 27001:2022 9.1): " + (", ".join(due) or "none"))
        out.append("")
    out.append("Mappings show what each control supports; they are not a statement of compliance. Statement of Applicability: "
               "for each item, whether it applies and why; this list is where you start it.")
    return "\n".join(out)


def alert_risks(rule_id, data=None):
    """The scenarios a rule feeds (for the Learn bridge)."""
    return [sc for sc in (data or load_controls()).get("scenarios", []) if rule_id in sc.get("rules", [])]


def risk_profile_interactive(data=None, ask=input, out=print, path=None):
    """Asks the questions only you can answer (backups kept offline, restore tested, two-factor sign-in, incident contacts)."""
    data, path = data or load_controls(), path or risk_profile_path()
    prev = load_risk_profile(path).get("answers", {})
    answers = dict(prev)
    out("Questions only you can answer. They are stored in your home folder (" + path + "), never sent anywhere.\n"
        "Answer yes, partly or no (Enter keeps the previous answer).\n")
    for key, _, question in profile_questions(data):
        out(f"{key}: {question}")
        a = ask(f"  [{prev.get(key, '-')}] > ").strip().lower()
        if a in ("y", "yes", "s", "sim"):
            a = "yes"
        elif a in ("p", "partly", "partially", "parcialmente"):
            a = "partly"
        elif a in ("n", "no", "nao", "não"):
            a = "no"
        if a in DECLARED_ANSWERS:
            answers[key] = a
    save_risk_profile(answers, path)
    out("\n[OK] Saved. See the result: cybershield --controls")
    return 0
