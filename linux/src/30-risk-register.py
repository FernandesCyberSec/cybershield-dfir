

# --------------------------------------------------------------------------- risk register (v4.31)

RISK_WINDOW_DAYS = 90
RISK_LEVELS = ((4, "Low"), (9, "Medium"), (16, "High"), (25, "Critical"))      # likelihood x impact, 5 x 5


def risk_level(score):
    return next(label for top, label in RISK_LEVELS if score <= top)


def detections_by_rule(cfg, days=RISK_WINDOW_DAYS, now=None):
    """{rule: (alerts in the triage queue, of which confirmed true positive)} in the window. Only what reached the
    queue counts (v5.0): below-threshold, excepted and explained detections are evidence but cannot be triaged, so
    they must not raise a risk you cannot act on. Alerts closed as false positive or benign do not count either; a
    burst of the same rule in the same second counts once."""
    now = now or time.time()
    try:
        states = alert_states(cfg)
    except OSError:
        states = {}
    rows = [a for a in all_alerts(cfg) if a.get("id") and 0 <= now - _utc_epoch(a.get("timestamp")) <= days * 86400 + 300]
    for a in rows:
        a.setdefault("rule_id", a.get("id"))
    out = {}
    for r in aggregate_detections(rows, states):
        verdicts = {states.get(d, {}).get("verdict") for d in r.get("digests", [])}
        if verdicts and verdicts <= {"fp", "benign"}:
            continue
        n, tp = out.get(r["rule_id"], (0, 0))
        out[r["rule_id"]] = (n + 1, tp + (1 if "tp" in verdicts else 0))
    return out


def risk_register(results, detections, data=None):
    """[(scenario, row)] with likelihood and impact before and after the controls, the score, its level, the evidence
    and the treatments that would reduce it most. Transparent arithmetic on a 5 x 5 scale (ISO/IEC 27005 style)."""
    data = data or load_controls()
    status = {c["id"]: s for c, s, _ in results}
    rows = []
    for sc in data.get("scenarios", []):
        seen = sum(detections.get(r, (0, 0))[0] for r in sc.get("rules", []))
        confirmed = sum(detections.get(r, (0, 0))[1] for r in sc.get("rules", []))
        l0 = min(5, sc["likelihood"] + (1 if seen else 0) + (1 if confirmed else 0))
        i0 = sc["impact"]
        red = {"likelihood": 0.0, "impact": 0.0}
        gaps = []
        for c in sc.get("controls", []):
            st = status.get(c["id"], "UNKNOWN")
            credit = CONTROL_CREDIT.get(st, 0.0)
            red[c["on"]] += c["by"] * credit
            if credit < 1:
                gaps.append((c["by"] * (1 - credit), c["id"], st, c["on"]))
        l1 = max(1, round(l0 - red["likelihood"] + 1e-9))
        i1 = max(1, round(i0 - red["impact"] + 1e-9))
        gaps.sort(key=lambda g: -g[0])
        by_rule = {r: detections[r][0] for r in sc.get("rules", []) if detections.get(r, (0, 0))[0]}
        rows.append((sc, {"l0": l0, "i0": i0, "inherent": l0 * i0, "l1": l1, "i1": i1, "residual": l1 * i1,
                          "seen": seen, "confirmed": confirmed, "gaps": gaps, "by_rule": by_rule}))
    rows.sort(key=lambda x: (-x[1]["residual"], -x[1]["inherent"]))
    return rows


def risk_text(rows, results, days=RISK_WINDOW_DAYS):
    titles = {c["id"]: c["title"] for c, _, _ in results}
    out = ["RISK REGISTER — this computer (educational self-assessment; not an audit, insurance or certification opinion)",
           "Likelihood and impact on a 1-5 scale; risk = likelihood x impact (Low <= 4, Medium <= 9, High <= 16, Critical above).",
           f"Inherent: before controls (raised by queued alerts of the last {days} days that are not closed as benign). Residual: after the controls in place "
           "(cybershield --controls).", "",
           f"{'Scenario':<40} {'Inherent':>12}   {'Residual':>12}"]
    for sc, r in rows:
        out.append(f"{sc['title'][:40]:<40} {r['inherent']:>3} {risk_level(r['inherent']):<8}   {r['residual']:>3} {risk_level(r['residual']):<8}")
    out.append("")
    for sc, r in rows:
        out += [f"{sc['id']}  {sc['title']}", f"  Threat: {sc['threat']}",
                f"  Likelihood {r['l0']} -> {r['l1']}, impact {r['i0']} -> {r['i1']}: risk {r['inherent']} ({risk_level(r['inherent'])})"
                f" -> {r['residual']} ({risk_level(r['residual'])})"]
        out.append(f"  Evidence: {r['seen']} queued alert(s) in {days} days not closed as false positive or benign"
                   + (f", {r['confirmed']} confirmed true positive" if r["confirmed"] else "")
                   + (f": {', '.join(f'{k} ×{v}' for k, v in sorted(r['by_rule'].items(), key=lambda x: -x[1]))}" if r.get("by_rule")
                      else (f" (rules watched: {', '.join(sc['rules'])})" if sc.get("rules") else " (no rule observes this scenario)")))
        if r.get("by_rule"):
            out.append("  Triage them to keep this honest: cybershield --list 50 (close the benign ones with a note)")
        if r["gaps"]:
            out.append("  Treat: " + "; ".join(f"{cid} {titles.get(cid, '')} [{st}] lowers {on}" for _, cid, st, on in r["gaps"][:3]))
        else:
            out.append("  Treat: every related control is in place; accept, or transfer (insurance) what remains.")
        out.append("")
    out += ["Clauses and items of each standard behind every step: cybershield --risk-standards",
            "Method: ISO 31000:2018 and ISO/IEC 27005:2022 (risk = likelihood and consequence); the scales, the starting values",
            "and how much each control lowers them are CyberShield's judgement for a home computer, shown so you can disagree.",
            "Treatments: reduce (controls), avoid, transfer (insurance) or accept (ISO 31000 6.5). MIT License | no warranty."]
    return "\n".join(out)
