

# --------------------------------------------------------------------------- top N and ATT&CK actor hypotheses (v4.15)

def recent_detections(cfg, hours=24, now=None):
    """Detections (all scores) of the last `hours`, from the group-readable SIEM export."""
    now = now or time.time()
    out = []
    try:
        with open(vault_paths(cfg)["siem"], "r", encoding="utf-8") as f:
            for line in f:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if not r.get("rule_id") or r.get("severity") in RECORD_SEVERITIES or r.get("severity") == "HEARTBEAT":
                    continue
                try:
                    ts = datetime.strptime(r["timestamp"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
                except (KeyError, ValueError):
                    continue
                if -300 <= now - ts <= hours * 3600:          # a few minutes of clock skew tolerated
                    out.append(r)
    except FileNotFoundError:
        pass
    return out


def fmt_hours(hours):
    """24.0 -> '24', 0.15 -> '0.15' (for titles and file names)."""
    return f"{float(hours):g}"


TOP_TEXT = {
    "EN": {"title": "Top {n} detections of the last {h} h (most severe first; ×N = the same rule N times in the same second):",
           "none": "No detections in the last {h} h.", "mixed": "mixed"},
}


def _lang(cfg):
    return "EN"                                       # international English only (v4.17)


def aggregate_detections(rows, states=None):
    """One row per rule and second (a log reload or a burst writes the same rule many times at once), with `count`,
    every `digests` and a combined `state` (the state shared by all, or 'mixed')."""
    states = states or {}
    groups, order = {}, []
    for r in rows:
        key = (r.get("rule_id"), r.get("timestamp"))
        g = groups.get(key)
        if g is None:
            g = groups[key] = dict(r, count=0, digests=[], _states=set())
            order.append(key)
        g["count"] += 1
        g["digests"].append(r.get("entry_digest"))
        g["_states"].add(states.get(r.get("entry_digest"), {}).get("state", "new"))
    out = []
    for k in order:
        g = groups[k]
        sts = g.pop("_states")
        g["state"] = sts.pop() if len(sts) == 1 else "mixed"
        out.append(g)
    return out


def top_rows(cfg, n=10, hours=24, now=None):
    """The N most severe aggregated detections of the last H hours (score, then newest)."""
    try:
        states = alert_states(cfg)
    except OSError:
        states = {}
    rows = aggregate_detections(recent_detections(cfg, hours, now), states)
    rows.sort(key=lambda r: (float(r.get("cvss") or 0), r.get("timestamp", "")), reverse=True)
    return rows[:max(1, n)]


def top_report(cfg, n=10, hours=24, now=None):
    """The N most severe detections of the last H hours, repeats in the same second shown once as ×N."""
    t = TOP_TEXT[_lang(cfg)]
    rows = top_rows(cfg, n, hours, now)
    if not rows:
        return t["none"].format(h=fmt_hours(hours))
    lines = [t["title"].format(n=len(rows), h=fmt_hours(hours))]
    queued = {a.get("entry_digest") for a in all_alerts(cfg)}
    notes = set()
    for r in rows:
        st = t["mixed"] if r["state"] == "mixed" else t.get("states", {}).get(r["state"], r["state"])
        title = r.get("title", "")
        for mark, label in ((" [explained: ", "explained"), (" [excepted by ", "excepted")):
            if mark in title:
                title, st = title.split(mark, 1)[0], label
                notes.add(label)
                break
        else:
            if not any(d in queued for d in r.get("digests", [])):
                st = "not queued"
                notes.add(st)
        mult = f"×{r['count']}" if r["count"] > 1 else ""
        lines.append(f"  {float(r.get('cvss') or 0):>4.1f} {severity_band(r.get('cvss'))[0]:<8} {r.get('timestamp', '?')}  "
                     f"{r.get('rule_id', '?'):<11} {mult:<4} {st:<12} {title}")
    legend = {"explained": "explained = coincided with an authorised activity (cybershield --explained shows why)",
              "excepted": "excepted = matched an active exception (cybershield --exceptions)",
              "not queued": "not queued = scored below the queue threshold (min_cvss): recorded, not for triage, not in the risk register"}
    if notes:
        lines += [""] + [f"  {legend[k]}" for k in ("explained", "excepted", "not queued") if k in notes]
    return "\n".join(lines)


def explained_report(cfg, hours=24 * 30, now=None):
    """Detections marked as explained, with the explanation and how to check it yourself."""
    data = {e["id"]: e for e in load_explanations().get("explanations", [])}
    rows = [r for r in aggregate_detections(recent_detections(cfg, hours, now)) if " [explained: " in r.get("title", "")]
    if not rows:
        return f"No explained detections in the last {fmt_hours(hours)} h."
    out = [f"Explained detections of the last {fmt_hours(hours)} h (recorded and sealed; kept out of the queue and the risk register):", ""]
    for r in reversed(rows):
        title, rest = r["title"].split(" [explained: ", 1)
        eid = rest.split(" ", 1)[0]
        e = data.get(eid, {})
        out += [f"{r.get('timestamp')}  {r.get('rule_id')}{' ×' + str(r['count']) if r['count'] > 1 else ''}  {title}",
                f"  Explanation: {eid} {e.get('title', '')}", f"  Seen: {rest.rstrip(']').split('; ', 1)[-1]}"]
        if e:
            out += [f"  Why it is benign: {e['why']}", f"  Check it yourself: {e['check']}"]
        out.append("")
    out.append("If one of these looks wrong, it is still evidence: cybershield --verify proves it was not altered, and the "
               "SIEM export keeps the original line.")
    return "\n".join(out)


def load_groups(paths=None):
    for p in paths or GROUPS_PATHS:
        try:
            with open(p, "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            continue
    return {"actors": []}


def actor_hypotheses(techniques, data=None, top=5, min_techniques=3):
    """ATT&CK groups and campaigns whose documented techniques overlap the observed ones, weighted by rarity
    (a technique used by few actors says more than one used by many: idf = ln((N+1)/(n+1))).
    Returns (weights, hypotheses); hypotheses is empty below `min_techniques` distinct observed techniques.
    A hypothesis to investigate, never an attribution."""
    import math
    data = data if data is not None else load_groups()
    actors = data.get("actors", [])
    observed = sorted({t for t in techniques if t and t != "-"})
    sets = [(a, set(a["techniques"]), {t.split(".")[0] for t in a["techniques"]}) for a in actors]
    n_all = len(sets)

    def uses(a_set, a_parents, t):
        if t in a_set:
            return 1.0
        if "." not in t and t in a_parents:          # observed a technique, actor documented one of its sub-techniques
            return 1.0
        if "." in t and t.split(".")[0] in a_set:     # observed a sub-technique, actor documented only the parent
            return 0.5
        return 0.0
    weights = {}
    for t in observed:
        used_by = sum(1 for _, s, p in sets if uses(s, p, t) > 0)
        weights[t] = {"used_by": used_by, "of": n_all, "weight": math.log((n_all + 1) / (used_by + 1))}
    if len(observed) < min_techniques or not n_all:
        return weights, []
    total = sum(w["weight"] for w in weights.values()) or 1.0
    hyps = []
    for a, s, p in sets:
        matched = [t for t in observed if uses(s, p, t) > 0]
        if len(matched) < 2:
            continue
        score = sum(weights[t]["weight"] * uses(s, p, t) for t in matched) / total
        hyps.append({"id": a["id"], "name": a["name"], "kind": a["kind"], "url": a.get("url", ""), "score": round(score, 2),
                     "matched": matched, "not_matched": [t for t in observed if t not in matched]})
    hyps.sort(key=lambda h: (-h["score"], h["id"]))
    return weights, hyps[:top]


CLUSTER_GAP_SEC = 30 * 60      # detections on the same machine with no more than 30 min between them form one activity
MIN_TECHNIQUES = 3


def detection_technique(r, rules=None):
    """'T1234.001' from a SIEM record (its own mitre field, else the rule's), or None."""
    m = str(r.get("mitre") or (rules or {}).get(r.get("rule_id"), {}).get("mitre", "-")).split()
    return m[0] if m and re.match(r"T\d{4}(\.\d{3})?$", m[0]) else None


def activity_clusters(rows, rules=None, gap=CLUSTER_GAP_SEC):
    """Detections grouped into activities: same host, at most `gap` seconds between consecutive detections.
    Attribution hypotheses are computed per activity, so unrelated tests hours apart are not mixed. Newest first."""
    def ts(r):
        try:
            return datetime.strptime(r["timestamp"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
        except (KeyError, ValueError):
            return None
    dated = sorted(((ts(r), r) for r in rows if ts(r) is not None), key=lambda x: (str(x[1].get("host", "")), x[0]))
    clusters, current = [], {}
    for when, r in dated:
        host = str(r.get("host", ""))
        c = current.get(host)
        if c is None or when - c["_last"] > gap:
            c = {"host": host, "first": r["timestamp"], "rows": [], "techniques": [], "rules": []}
            clusters.append(c)
            current[host] = c
        c["rows"].append(r)
        c["last"], c["_last"] = r["timestamp"], when
        tech = detection_technique(r, rules)
        if tech and tech not in c["techniques"]:
            c["techniques"].append(tech)
        if r.get("rule_id") not in c["rules"]:
            c["rules"].append(r.get("rule_id"))
    for c in clusters:
        c.pop("_last", None)
        c["id"] = "ACT-" + c["first"][:16].replace("-", "").replace(":", "").replace("T", "-")
        c["max_score"] = max(float(r.get("cvss") or 0) for r in c["rows"])
    clusters.sort(key=lambda c: c["last"], reverse=True)
    return clusters


ACTOR_TEXT = {
    "EN": {"title": "ATT&CK actor hypotheses for the detections of the last {h} h",
           "few": "Only {n} distinct technique(s) observed: at least {m} are needed before comparing with known groups "
                  "(with fewer, dozens of groups match and the list means nothing).",
           "observed": "Techniques observed and how rare they are (used by n of {all} groups and campaigns):",
           "hyp": "Groups and campaigns with the most similar documented behaviour:",
           "caveat": "READ THIS FIRST: shared techniques do not prove who attacked. These are hypotheses to investigate, "
                     "not an attribution. Real attribution needs infrastructure, malware and context; also consider an "
                     "ordinary or automated attacker, an internal test, or a legitimate tool.",
           "why": "Why these groups? Each technique weighs ln((N+1)/(n+1)): rare techniques count a lot, common ones almost nothing. "
                  "Score = weight of the shared techniques / weight of all observed ones. "
                  "Rare in ATT&CK reports is not rare on your machine: sudo (T1548.003) weighs a lot because few reports "
                  "name it, yet every administrator uses it. Weigh each technique against what is normal here.",
           "per": "Compared per activity: detections on the same machine with no more than {g} min between them. A whole day of "
                  "unrelated tests mixes techniques and always favours the groups with the most documented techniques.",
           "activity": "Activity {id}: {first} → {last} | {n} detection(s) | {k} technique(s) | rules: {rules}",
           "small": "Activity {id} ({first} → {last}): {k} technique(s), too few to compare ({tech}).",
           "none": "No activity in this period has {m} or more distinct techniques: nothing to compare with known groups.",
           "layer": "ATT&CK Navigator layer written: {path} (open it at https://mitre-attack.github.io/attack-navigator/)",
           "notfound": "Activity {id} not found in the last {h} h.",
           "shared": "shared", "not_doc": "not documented", "group": "group", "campaign": "campaign", "weight": "weight"},
}


def _hypothesis_lines(t, weights, hyps):
    out = [t["observed"].format(all=next(iter(weights.values()))["of"])]
    for tech, w in sorted(weights.items(), key=lambda kv: -kv[1]["weight"]):
        out.append(f"  {tech:<10} {w['used_by']:>4}  {t['weight']} {w['weight']:.2f}")
    out += ["", t["hyp"]]
    for h in hyps:
        out.append(f"  {round(h['score'] * 100):>3}%  {h['id']:<6} {h['name']} ({t[h['kind']]})")
        out.append(f"        {t['shared']}: {', '.join(h['matched'])}" + (f" | {t['not_doc']}: {', '.join(h['not_matched'])}" if h["not_matched"] else ""))
        if h["url"]:
            out.append(f"        {h['url']}")
    return out


def _all_rules():
    return {r["id"]: r for r in load_sigma_rules("linux") + load_sigma_rules("windows")}


def actors_report(cfg, hours=24, now=None, data=None, activity=None, max_detail=3):
    """Hypotheses per activity (newest first); `activity` limits the report to one ACT-... id."""
    t = ACTOR_TEXT[_lang(cfg)]
    rules = _all_rules()
    clusters = activity_clusters(recent_detections(cfg, hours, now), rules)
    if activity:
        clusters = [c for c in clusters if c["id"] == activity]
        if not clusters:
            return t["notfound"].format(id=activity, h=fmt_hours(hours))
    data = data if data is not None else load_groups()
    out = [t["title"].format(h=fmt_hours(hours)) + f" (MITRE ATT&CK® {data.get('attack_version', '?')})", "", t["caveat"], "",
           t["per"].format(g=CLUSTER_GAP_SEC // 60), ""]
    big = [c for c in clusters if len(c["techniques"]) >= MIN_TECHNIQUES]
    if not big:
        n = max((len(c["techniques"]) for c in clusters), default=0)
        out.append(t["few"].format(n=n, m=MIN_TECHNIQUES))
    for c in big[:max_detail]:
        weights, hyps = actor_hypotheses(c["techniques"], data, min_techniques=MIN_TECHNIQUES)
        out.append(t["activity"].format(id=c["id"], first=c["first"], last=c["last"], n=len(c["rows"]),
                                        k=len(c["techniques"]), rules=", ".join(c["rules"])))
        out += ["  " + l if l else l for l in _hypothesis_lines(t, weights, hyps)] + [""]
    for c in clusters:
        if len(c["techniques"]) < MIN_TECHNIQUES and c["techniques"]:
            out.append(t["small"].format(id=c["id"], first=c["first"], last=c["last"], k=len(c["techniques"]),
                                         tech=", ".join(c["techniques"])))
    out += ["", t["why"]]
    return "\n".join(out)


def activity_layer(cluster, hyps=None, data=None):
    """ATT&CK Navigator layer (v4.5) of one activity: observed techniques in red; techniques documented for the best
    hypothesis but not observed in grey, as places to look next."""
    observed = cluster["techniques"]
    techniques = [{"techniqueID": t, "score": 2, "color": "#d32f2f", "enabled": True, "showSubtechniques": False,
                   "comment": "observed: " + ", ".join(sorted({r.get('rule_id', '?') for r in cluster['rows']
                                                                if detection_technique(r) == t or str(r.get('mitre', '')).startswith(t)}))}
                  for t in observed]
    legend = [{"label": "Observed in this activity", "color": "#d32f2f"}]
    if hyps:
        best = hyps[0]
        actor = next((a for a in (data or load_groups()).get("actors", []) if a["id"] == best["id"]), None)
        if actor:
            for t in actor["techniques"]:
                if t not in observed:
                    techniques.append({"techniqueID": t, "score": 1, "color": "#9e9e9e", "enabled": True, "showSubtechniques": False,
                                       "comment": f"documented for {best['id']} {best['name']}; not observed: worth checking"})
            legend.append({"label": f"Documented for {best['id']} {best['name']} (hypothesis), not observed", "color": "#9e9e9e"})
    return {"name": f"CyberShield activity {cluster['id']}", "versions": {"attack": "20", "navigator": "5.3.2", "layer": "4.5"},
            "domain": "enterprise-attack",
            "description": f"{cluster['first']} → {cluster['last']} on {cluster['host'] or 'this host'}. Generated by CyberShield DFIR "
                           f"{__version__}. Hypotheses, not attribution. MIT License, educational and lab use only, no warranty. "
                           "MITRE ATT&CK® and ATT&CK® are registered trademarks of The MITRE Corporation. " + ATTACK_DESIGNATION,
            "filters": {"platforms": ["Linux", "Windows"]}, "sorting": 3,
            "layout": {"layout": "side", "showID": True, "showName": True, "expandedSubtechniques": "annotated"},
            "hideDisabled": False, "legendItems": legend, "techniques": techniques,
            "metadata": [{"name": "source", "value": "https://github.com/FernandesCyberSec/cybershield-dfir"}]}


def write_activity_layer(cfg, path, hours=24, activity=None, now=None, data=None):
    """Writes the Navigator layer of an activity (default: the newest with techniques). Returns (ok, message)."""
    t = ACTOR_TEXT[_lang(cfg)]
    clusters = [c for c in activity_clusters(recent_detections(cfg, hours, now), _all_rules()) if c["techniques"]]
    if activity:
        clusters = [c for c in clusters if c["id"] == activity]
    if not clusters:
        return False, t["notfound"].format(id=activity or "-", h=fmt_hours(hours))
    data = data if data is not None else load_groups()
    c = clusters[0]
    _, hyps = actor_hypotheses(c["techniques"], data, min_techniques=MIN_TECHNIQUES)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(activity_layer(c, hyps, data), f, indent=2, ensure_ascii=False)
    return True, t["layer"].format(path=path)


_REF_CACHE = {}


def load_references(paths=None):
    """The verified reference table (rules/references.json): documents, editions, provisions and titles."""
    for p in paths or REFERENCE_PATHS:
        if p in _REF_CACHE:
            return _REF_CACHE[p]
        try:
            with open(p, "r", encoding="utf-8") as f:
                _REF_CACHE[p] = json.load(f)
                return _REF_CACHE[p]
        except (OSError, ValueError):
            continue
    return {"docs": {}, "refs": {}}


def jurisdiction(cfg):
    j = str((cfg or {}).get("jurisdiction", "EU")).upper()
    return j if j in JURISDICTIONS else "EU"


def ref_label(rid, table=None):
    table = table or load_references()
    ref = table["refs"].get(rid)
    if not ref:
        return rid
    return f"{table['docs'][ref['doc']]['short']} {ref['provision']}".replace(" —", "")


def related_provisions(ids, juris="EU", table=None):
    """[(label, title, note, rid)] for reference ids; with a national jurisdiction, each EU provision is followed by the
    national provision that transposes or implements it (e.g. PT: RJC Art. 42(1) after NIS2 Art. 23(4)(a))."""
    table = table or load_references()
    out, seen = [], set()
    for rid in ids or []:
        for r in [rid] + (table["refs"].get(rid, {}).get("national", {}).get(juris, []) if juris != "EU" else []):
            if r in seen or r not in table["refs"]:
                continue
            seen.add(r)
            ref = table["refs"][r]
            out.append((ref_label(r, table), ref["title"], ref.get("note", ""), r))
    return out


def reference_rows(ids, table=None):
    """Annex rows: (provision, document and edition, source URL) for every id, grouped by document."""
    table = table or load_references()
    rows, last = [], None
    for r in ids:
        ref = table["refs"].get(r)
        if not ref:
            continue
        doc = table["docs"][ref["doc"]]
        same = ref["doc"] == last
        rows.append((f"{ref_label(r, table)} — {ref['title']}", "" if same else f"{doc['name']} — {doc['edition']}\n{doc['url']}"))
        last = ref["doc"]
    return rows


def load_learn(paths=None):
    """Teaching cards per rule (rules/learn/linux.json): what, why, attacker, investigation steps, lab, references."""
    for p in paths or LEARN_PATHS:
        try:
            with open(p, "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            continue
    return {}


def explain_rule(rid, lang="EN", learn=None, rules=None, juris="EU"):
    """Plain-text teaching card for one rule, in the console's step format. Never part of the evidence."""
    lang = "EN"
    t = UI[lang]
    card = (learn if learn is not None else load_learn()).get(rid)
    rule = next((r for r in (rules if rules is not None else load_sigma_rules("linux") + load_sigma_rules("windows"))
                 if r.get("id") == rid), {})
    head = f"{rid} — {rule.get('title', '?')}"
    if rule:
        mitre = rule.get("mitre", "-")
        head += f"\nScore {rule.get('cvss', '?')} ({rule.get('severity', '?')}) | MITRE ATT&CK®: {mitre if mitre != '-' else REPORT_TEXT['EN']['no_technique']}"
    if not card:
        return f"{head}\n\n{t['l_none']}"
    out = [head, "", t["l_what"], "  " + card["what"], "", t["l_why"], "  " + card["why"], "",
           t["l_attacker"], "  " + card["attacker"], ""]
    for n, step in enumerate(card.get("steps", []), 1):
        cmd, note = fill_step(step, {"rule": rid}, from_alert=False)
        out += [t["l_step"].format(n=n, title=step["title"])] + ([f"  {note}"] if note else [])
        out += ["  $ " + cmd.replace("\n", "\n  $ "), ""]
    lab = card.get("lab")
    if lab:
        out += [t["l_lab"], "  $ " + lab["cmd"], "  -> " + t["l_expect"].format(rid=lab["expect"])]
        if lab.get("cleanup"):
            out += ["  " + t["l_undo"], "  $ " + lab["cleanup"]]
        out.append("")
    if rule.get("refs"):
        out += [t["l_provisions"]] + cards_text(citation_cards("rule", rule, rule["refs"], juris=juris)) + [""]
    if card.get("refs"):
        out += [t["l_refs"]] + ["  " + r for r in card["refs"]] + [""]
    out.append(t["l_note"] + " " + "MIT License | Educational & lab use only (no warranties).")
    return "\n".join(out)


def coverage_report(rules=None, layer_paths=None):
    """Text table of MITRE ATT&CK coverage: technique, tactic, rules, platforms and how each was validated.

    Rules come from the installed sigma_rules.json; validation comes from the ATT&CK Navigator layer generated by
    tools/attack_layer.py (installed next to the rules). Without the layer, validation shows as 'unknown'."""
    if rules is None:
        rules = load_sigma_rules("linux") + load_sigma_rules("windows")
    layer, layer_path = {}, None
    for lp in layer_paths or LAYER_PATHS:
        try:
            with open(lp, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            continue
        layer_path = lp
        for t in data.get("techniques", []):
            if t.get("comment"):
                layer[(t["techniqueID"], t.get("tactic", ""))] = t["comment"].split(" | ")[2]
        break
    rows = {}
    for r in rules:
        m = re.match(r"^(T\d{4}(?:\.\d{3})?)\s+(.*)$", str(r.get("mitre", "")))
        if not m:
            continue                                          # context rules (mitre "-") map to no technique
        tactics = [t.split(".", 1)[1] for t in r.get("tags", []) if t.startswith("attack.") and not re.match(r"attack\.t\d", t)]
        for tac in tactics or ["-"]:
            row = rows.setdefault((tac, m.group(1)), {"name": m.group(2), "rules": []})
            row["rules"].append(r["id"])
    lines = [f"MITRE ATT&CK® coverage: {len({k[1] for k in rows})} techniques, {len(rules)} rules",
             f"{'Tactic':<21} {'Technique':<10} {'Name':<34} {'Rules':<36} Validation"]
    order = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation",
             "stealth", "defense-impairment", "credential-access", "discovery", "lateral-movement", "collection",
             "command-and-control", "exfiltration", "impact"]  # ATT&CK v20 matrix order
    for (tac, tech), row in sorted(rows.items(), key=lambda kv: (order.index(kv[0][0]) if kv[0][0] in order else 99, kv[0][1])):
        name = row["name"] if len(row["name"]) <= 34 else row["name"][:33] + "…"
        lines.append(f"{tac:<21} {tech:<10} {name:<34} {', '.join(sorted(row['rules'])):<36} "
                     f"{layer.get((tech, tac), 'unknown (layer not installed)')}")
    lines.append("")
    lines.append("Full matrix: https://mitre-attack.github.io/attack-navigator/ -> Open Existing Layer -> Upload from local -> "
                 + (layer_path or "integrations/attack/cybershield_layer.json"))
    lines.append("MITRE ATT&CK® and ATT&CK® are registered trademarks of The MITRE Corporation. " + ATTACK_DESIGNATION)
    return "\n".join(lines)
