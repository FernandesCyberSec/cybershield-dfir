#!/usr/bin/env python3
"""Extracts, from the official MITRE ATT&CK® Enterprise STIX data, which techniques each threat group and campaign
is documented to use: integrations/attack/attack_groups.json, read offline by `cybershield --actors`.

Usage:
  python3 tools/attack_groups.py enterprise-attack-20.1.json     # writes integrations/attack/attack_groups.json
  (STIX data: https://github.com/mitre-attack/attack-stix-data, enterprise-attack/enterprise-attack-20.1.json)

MITRE ATT&CK® is a registered trademark of The MITRE Corporation; the data is used under the ATT&CK Terms of Use
(https://attack.mitre.org/resources/legal-and-branding/terms-of-use/), see NOTICE.
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "integrations", "attack", "attack_groups.json")
DESIGNATION = "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."
LICENSE = ("The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® for research, "
           "development, and commercial purposes. Any copy you make for such purposes is authorized provided that you reproduce "
           "MITRE's copyright designation and this license in any such copy.")


def ext_id(obj):
    return next((r["external_id"] for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)


def ext_url(obj):
    return next((r.get("url", "") for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"), "")


def build(stix):
    objs = {o["id"]: o for o in stix["objects"]}
    live = lambda o: not o.get("revoked") and not o.get("x_mitre_deprecated")  # noqa: E731
    version = next((o.get("x_mitre_version") for o in stix["objects"] if o.get("type") == "x-mitre-collection"), "?")
    actors = {}
    for rel in stix["objects"]:
        if rel.get("type") != "relationship" or rel.get("relationship_type") != "uses" or not live(rel):
            continue
        src, dst = objs.get(rel["source_ref"]), objs.get(rel["target_ref"])
        if not src or not dst or src["type"] not in ("intrusion-set", "campaign") or dst["type"] != "attack-pattern":
            continue
        if not live(src) or not live(dst):
            continue
        sid = ext_id(src)
        a = actors.setdefault(sid, {"id": sid, "name": src["name"], "kind": "group" if src["type"] == "intrusion-set" else "campaign",
                                    "aliases": sorted(set(src.get("aliases", [])) - {src["name"]})[:6], "url": ext_url(src),
                                    "techniques": set()})
        a["techniques"].add(ext_id(dst))
    out = []
    for a in sorted(actors.values(), key=lambda x: x["id"]):
        a["techniques"] = sorted(a["techniques"])
        out.append(a)
    return {"attack_version": version, "source": "MITRE ATT&CK Enterprise (STIX 2.1), 'uses' relationships",
            "notice": "MITRE ATT&CK® is a registered trademark of The MITRE Corporation. " + DESIGNATION,
            "license": LICENSE + " Full terms: LICENSE-ATTACK.txt", "actors": out}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print(__doc__)
        return 2
    with open(argv[0], encoding="utf-8") as f:
        data = build(json.load(f))
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, separators=(",", ":"))
        f.write("\n")
    print(f"[OK] {len(data['actors'])} groups and campaigns (ATT&CK {data['attack_version']}) -> {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
