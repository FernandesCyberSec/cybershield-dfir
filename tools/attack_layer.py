#!/usr/bin/env python3
"""
Generate CyberShield's MITRE ATT&CK coverage from the compiled rules, so the coverage view never drifts from them.

Outputs
  integrations/attack/cybershield_layer.json   ATT&CK Navigator layer (open it at https://mitre-attack.github.io/attack-navigator/)
  docs/attack-coverage.svg                     the same coverage as a picture for the README

Each technique is coloured by how its detection was *validated*, not just whether a rule names it:
  emulated  a rule for it fired when an Atomic Red Team (or custom) test was executed (emulation/results/*.md)
  samples   a rule for it is proven on labelled real log lines (tests/samples/*.jsonl) but no emulation ran yet
  untested  a rule names it, nothing proves it fires
A technique takes the best level of its rules. Tagging a rule with a technique it does not detect gives false
coverage, so the mapping is only as good as the rules' tags.

Usage:
  python3 tools/attack_layer.py           write both files
  python3 tools/attack_layer.py --check   exit 1 if either file is out of date
"""
import argparse
import glob
import json
import os
import re
import sys
from xml.sax.saxutils import escape

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES = os.path.join(ROOT, "rules", "sigma_rules.json")
SAMPLES = os.path.join(ROOT, "tests", "samples")
RESULTS = os.path.join(ROOT, "emulation", "results")
LAYER = os.path.join(ROOT, "integrations", "attack", "cybershield_layer.json")
SVG = os.path.join(ROOT, "docs", "attack-coverage.svg")
ATTACK_DESIGNATION = "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."
ATTACK_LICENSE_NOTE = "Licensed under the ATT&CK Terms of Use (non-exclusive, royalty-free; https://attack.mitre.org/resources/legal-and-branding/terms-of-use/)."

ATTACK_VERSION = "20"
NAVIGATOR_VERSION = "5.3.2"
LAYER_VERSION = "4.5"

# Enterprise ATT&CK v20 tactics, matrix order (v19 split Defense Evasion into Stealth and Defense Impairment).
TACTICS = [
    ("reconnaissance", "Reconnaissance"), ("resource-development", "Resource Development"),
    ("initial-access", "Initial Access"), ("execution", "Execution"), ("persistence", "Persistence"),
    ("privilege-escalation", "Privilege Escalation"), ("stealth", "Stealth"),
    ("defense-impairment", "Defense Impairment"), ("credential-access", "Credential Access"),
    ("discovery", "Discovery"), ("lateral-movement", "Lateral Movement"), ("collection", "Collection"),
    ("command-and-control", "Command and Control"), ("exfiltration", "Exfiltration"), ("impact", "Impact"),
]
TACTIC_NAMES = dict(TACTICS)
LEVELS = {  # level -> (score, colour, legend)
    "emulated": (3, "#2e7d32", "Detected when the attack was emulated (Atomic Red Team)"),
    "samples": (2, "#f9a825", "Proven on labelled real log lines; not emulated yet"),
    "untested": (1, "#9e9e9e", "Rule exists; nothing proves it fires"),
}
TECH_RE = re.compile(r"^(T\d{4}(?:\.\d{3})?)\s+(.*)$")


def load_rules():
    with open(RULES, "r", encoding="utf-8") as f:
        return json.load(f)


def sample_counts():
    counts = {}
    for path in sorted(glob.glob(os.path.join(SAMPLES, "*.jsonl"))):
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    rid = json.loads(line).get("expect")
                    if rid:
                        counts[rid] = counts.get(rid, 0) + 1
    return counts


def emulated_rules():
    """Rule ids that fired in a DETECTED row of any emulation results table, with the test ids."""
    fired = {}
    for path in sorted(glob.glob(os.path.join(RESULTS, "*.md"))):
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                cells = [c.strip() for c in line.strip().strip("|").split("|")]
                if len(cells) >= 5 and "DETECTED" in cells[4]:
                    test = cells[0].split(" ")[0]
                    for rid in re.findall(r"cs-(?:lin|win)-[0-9a-z]+", cells[3]):
                        fired.setdefault(rid, []).append(test)
    return fired


def rule_level(rid, samples, emulated):
    if rid in emulated:
        return "emulated"
    if samples.get(rid):
        return "samples"
    return "untested"


def coverage(rules=None):
    """{(technique, tactic): {...}} plus the technique names, from the rules and the validation evidence."""
    rules = rules if rules is not None else load_rules()
    samples, emulated = sample_counts(), emulated_rules()
    cells = {}
    for r in rules:
        if r.get("mitre") == "-":
            continue                      # context rule (e.g. cs-lin-010): deliberately mapped to no technique
        m = TECH_RE.match(r.get("mitre", ""))
        if not m:
            raise SystemExit(f"[ERROR] {r['id']}: mitre field must start with a technique id, got {r.get('mitre')!r}")
        tech, name = m.groups()
        tactics = [t.split(".", 1)[1] for t in r.get("tags", []) if t.startswith("attack.") and t.split(".", 1)[1] in TACTIC_NAMES]
        if not tactics:
            raise SystemExit(f"[ERROR] {r['id']}: no ATT&CK tactic tag (attack.<tactic>)")
        level = rule_level(r["id"], samples, emulated)
        for tac in tactics:
            c = cells.setdefault((tech, tac), {"technique": tech, "name": name, "tactic": tac, "rules": [], "level": "untested",
                                               "platforms": {}, "samples": 0, "tests": set()})
            c["rules"].append(r["id"])
            plat = r["platform"].capitalize()
            if LEVELS[level][0] > LEVELS[c["platforms"].get(plat, "untested")][0] or plat not in c["platforms"]:
                c["platforms"][plat] = level
            c["samples"] += samples.get(r["id"], 0)
            c["tests"].update(emulated.get(r["id"], []))
            if LEVELS[level][0] > LEVELS[c["level"]][0]:
                c["level"] = level
    return cells


def platform_summary(c):
    """'Linux: emulated, Windows: samples' — a green cell must not hide an unvalidated platform."""
    return ", ".join(f"{p}: {lvl}" for p, lvl in sorted(c["platforms"].items()))


def short_name(name):
    """Sub-technique part of 'Technique: Sub-technique' (the id already says which technique)."""
    return name.split(": ", 1)[1] if ": " in name else name


def build_layer(cells):
    techniques, parents = [], set()
    for (tech, tac), c in sorted(cells.items()):
        score, colour, _ = LEVELS[c["level"]]
        comment = (f"{c['name']} | rules: {', '.join(sorted(c['rules']))} | {platform_summary(c)} | "
                   f"labelled samples: {c['samples']}" + (f" | emulated: {', '.join(sorted(c['tests']))}" if c["tests"] else ""))
        techniques.append({"techniqueID": tech, "tactic": tac, "score": score, "color": colour, "comment": comment,
                           "enabled": True, "showSubtechniques": False,
                           "metadata": [{"name": "validation", "value": c["level"]},
                                        {"name": "rules", "value": ", ".join(sorted(c["rules"]))}]})
        if "." in tech:
            parents.add((tech.split(".")[0], tac))
    for parent, tac in sorted(parents):  # expand the parent so the coloured sub-technique is visible
        own = next((t for t in techniques if t["techniqueID"] == parent and t["tactic"] == tac), None)
        if own:
            own["showSubtechniques"] = True
        else:
            techniques.append({"techniqueID": parent, "tactic": tac, "enabled": True, "showSubtechniques": True})
    return {
        "name": "CyberShield DFIR detection coverage",
        "versions": {"attack": ATTACK_VERSION, "navigator": NAVIGATOR_VERSION, "layer": LAYER_VERSION},
        "domain": "enterprise-attack",
        "description": ("GENERATED by tools/attack_layer.py from rules/sigma_rules.json, tests/samples and emulation/results: "
                        "do not edit. Colour = how the detection was validated, not only whether a rule names the technique. "
                        "Built with AI assistance (Claude, by Anthropic) under the author's direction. Educational tool, MIT License, no warranty. "
                        "MITRE ATT&CK® and ATT&CK® are registered trademarks of The MITRE Corporation. " + ATTACK_DESIGNATION
                        + " " + ATTACK_LICENSE_NOTE),
        "filters": {"platforms": ["Linux", "Windows", "PRE"]},
        "sorting": 3,
        "layout": {"layout": "side", "aggregateFunction": "max", "showID": True, "showName": True,
                   "showAggregateScores": False, "countUnscored": False, "expandedSubtechniques": "annotated"},
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {"colors": ["#ffffff", "#2e7d32"], "minValue": 0, "maxValue": 3},
        "legendItems": [{"label": legend, "color": colour} for _, colour, legend in LEVELS.values()],
        "metadata": [{"name": "source", "value": "https://github.com/FernandesCyberSec/cybershield-dfir"}],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#0f172a",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
        "selectVisibleTechniques": False,
    }


def _wrap(text, width):
    words, lines, cur = text.split(), [], ""
    for w in words:
        if len(cur) + len(w) + (1 if cur else 0) > width:
            lines.append(cur)
            cur = w
        else:
            cur = f"{cur} {w}".strip()
    if cur:
        lines.append(cur)
    return lines


def build_svg(cells):
    col_w, gap, head_h, cell_h, pad = 118, 6, 46, 76, 16
    by_tactic = {t: sorted((c for c in cells.values() if c["tactic"] == t), key=lambda c: c["technique"]) for t, _ in TACTICS}
    rows = max(1, max(len(v) for v in by_tactic.values()))
    width = pad * 2 + len(TACTICS) * col_w + (len(TACTICS) - 1) * gap
    legend_y = pad + 44 + head_h + rows * (cell_h + gap) + 14
    height = legend_y + 30
    covered = len({c["technique"] for c in cells.values()})
    emulated = len({c["technique"] for c in cells.values() if c["level"] == "emulated"})
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" '
           'font-family="Segoe UI, Helvetica, Arial, sans-serif" role="img" '
           f'aria-label="CyberShield DFIR MITRE ATT&amp;CK v{ATTACK_VERSION} coverage">',
           f'<rect width="{width}" height="{height}" fill="#ffffff"/>',
           f'<text x="{pad}" y="{pad + 16}" font-size="17" font-weight="700" fill="#0f172a">CyberShield DFIR — MITRE ATT&amp;CK&#174; v{ATTACK_VERSION} '
           f'Enterprise coverage</text>',
           f'<text x="{pad}" y="{pad + 34}" font-size="12" fill="#475569">{covered} techniques covered by '
           f'{len({r for c in cells.values() for r in c["rules"]})} rules; {emulated} confirmed by emulating the attack. '
           'Empty columns are gaps, not omissions. Generated by tools/attack_layer.py. MITRE ATT&amp;CK&#174; is a registered trademark of '
           'The MITRE Corporation.</text>',
           f'<text x="{pad}" y="{pad + 50}" font-size="10" fill="#64748b">&#169; 2026 The MITRE Corporation. This work is reproduced and '
           'distributed with the permission of The MITRE Corporation. ATT&amp;CK Terms of Use: '
           'attack.mitre.org/resources/legal-and-branding/terms-of-use</text>']
    top = pad + 60
    for i, (tac, tname) in enumerate(TACTICS):
        x = pad + i * (col_w + gap)
        out.append(f'<rect x="{x}" y="{top}" width="{col_w}" height="{head_h}" rx="4" fill="#0f172a"/>')
        for j, line in enumerate(_wrap(tname, 16)):
            out.append(f'<text x="{x + col_w / 2}" y="{top + 18 + j * 14}" font-size="11" font-weight="700" fill="#ffffff" '
                       f'text-anchor="middle">{escape(line)}</text>')
        items = by_tactic[tac]
        if not items:
            y = top + head_h + gap
            out.append(f'<rect x="{x}" y="{y}" width="{col_w}" height="{cell_h}" rx="4" fill="#f8fafc" stroke="#e2e8f0" '
                       'stroke-dasharray="4 3"/>')
            out.append(f'<text x="{x + col_w / 2}" y="{y + cell_h / 2 + 4}" font-size="11" fill="#94a3b8" text-anchor="middle">'
                       'no detection</text>')
        for k, c in enumerate(items):
            y = top + head_h + gap + k * (cell_h + gap)
            _, colour, _ = LEVELS[c["level"]]
            ink = "#ffffff" if c["level"] == "emulated" else "#0f172a"
            out.append(f'<rect x="{x}" y="{y}" width="{col_w}" height="{cell_h}" rx="4" fill="{colour}"/>')
            out.append(f'<text x="{x + 7}" y="{y + 15}" font-size="11" font-weight="700" fill="{ink}">{c["technique"]}</text>')
            for j, line in enumerate(_wrap(short_name(c["name"]), 19)[:2]):
                out.append(f'<text x="{x + 7}" y="{y + 30 + j * 12}" font-size="10" fill="{ink}">{escape(line)}</text>')
            for j, (plat, lvl) in enumerate(sorted(c["platforms"].items())):
                out.append(f'<text x="{x + 7}" y="{y + cell_h - 19 + j * 11}" font-size="9" fill="{ink}" opacity="0.9">'
                           f'{plat}: {lvl}</text>')
    x = pad
    for level, (_, colour, legend) in LEVELS.items():
        out.append(f'<rect x="{x}" y="{legend_y}" width="14" height="14" rx="3" fill="{colour}"/>')
        out.append(f'<text x="{x + 20}" y="{legend_y + 11}" font-size="11" fill="#334155">{escape(legend)}</text>')
        x += 30 + len(legend) * 6
    out.append("</svg>")
    return "\n".join(out) + "\n"


def render():
    cells = coverage()
    return json.dumps(build_layer(cells), indent=2, ensure_ascii=False) + "\n", build_svg(cells)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true", help="exit 1 if the layer or the SVG is out of date")
    a = ap.parse_args(argv)
    layer, svg = render()
    if a.check:
        stale = []
        for path, text in ((LAYER, layer), (SVG, svg)):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    if f.read() != text:
                        stale.append(path)
            except FileNotFoundError:
                stale.append(path)
        if stale:
            print("[ERROR] out of date: " + ", ".join(os.path.relpath(p, ROOT) for p in stale) + "; run python3 tools/attack_layer.py")
            return 1
        print(f"[OK] ATT&CK layer and SVG match {len(json.loads(layer)['techniques'])} layer entries.")
        return 0
    for path, text in ((LAYER, layer), (SVG, svg)):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
    print(f"[OK] wrote {os.path.relpath(LAYER, ROOT)} and {os.path.relpath(SVG, ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
