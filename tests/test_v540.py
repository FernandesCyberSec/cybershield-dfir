"""v5.4: risk in euros (FAIR, Monte Carlo), physical and property risk, insurance readiness, third parties."""
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

DATA = cs.load_controls()
SC = {s["id"]: s for s in DATA["scenarios"]}


def test_pert_and_poisson_behave():
    rng = random.Random(1)
    draws = [cs._pert(rng, 10, 20, 100) for _ in range(5000)]
    assert min(draws) >= 10 and max(draws) <= 100
    assert abs(sum(draws) / len(draws) - (10 + 4 * 20 + 100) / 6) < 1.5          # PERT mean (a + 4m + b) / 6
    assert cs._pert(rng, 5, 5, 5) == 5
    assert abs(sum(cs._poisson(rng, 0.3) for _ in range(20000)) / 20000 - 0.3) < 0.02
    assert cs._poisson(rng, 0) == 0 and cs._poisson(rng, 100) > 50


def test_simulation_is_reproducible_and_right_on_a_fixed_case():
    a = cs.fair_simulate([1, 1, 1], [100, 100, 100], years=4000, seed="x")
    assert a == cs.fair_simulate([1, 1, 1], [100, 100, 100], years=4000, seed="x")
    s = cs.fair_stats(a)
    assert abs(s["ale"] - 100) < 5 and s["p90"] >= s["p50"] and 0.6 < s["p_any"] < 0.66      # 1 - e^-1 = 0.63


def test_controls_lower_the_euros_and_what_ifs_work():
    sc = SC["RSK-RANSOMWARE"]
    fail = {c["id"]: "FAIL" for c in DATA["controls"]}
    ok = {c["id"]: "PASS" for c in DATA["controls"]}
    bad = cs.fair_scenario(sc, fail, {}, years=3000)
    good = cs.fair_scenario(sc, ok, {}, years=3000)
    assert bad["residual"]["ale"] == bad["inherent"]["ale"] and good["residual"]["ale"] < 0.3 * good["inherent"]["ale"]
    what_if = cs.fair_scenario(sc, fail, {}, years=3000, override={"CTL-OFFLINE": "PASS"})
    assert what_if["residual"]["ale"] < bad["residual"]["ale"]
    raised = cs.fair_scenario(sc, fail, {}, seen=3, years=3000)
    assert raised["inherent"]["ale"] > bad["inherent"]["ale"] and raised["seen"]
    vals = cs.fair_control_value(sc, fail, {}, years=1500)
    assert vals[0][0] == "CTL-OFFLINE" and all(v[2] == 0 for v in vals) and vals[0][3] > 0       # nothing saved yet, most to gain


def test_your_own_estimate_is_validated_and_used(tmp_path):
    path = str(tmp_path / "p.json")
    assert not cs.set_fair("RSK-NOPE", "1,2,3", path=path)[0]
    assert not cs.set_fair("RSK-THEFT", lef="1,0.5,2", path=path)[0]
    assert not cs.set_fair("RSK-THEFT", loss="a,b,c", path=path)[0]
    assert cs.set_fair("RSK-THEFT", loss="900,1200,3000", path=path)[0]
    prof = cs.load_risk_profile(path)
    lef, loss, src = cs.fair_inputs(SC["RSK-THEFT"], prof)
    assert loss == [900, 1200, 3000] and lef == SC["RSK-THEFT"]["fair"]["lef"] and src == "your estimate"
    assert cs.set_fair("RSK-THEFT", reset=True, path=path)[0]
    assert cs.fair_inputs(SC["RSK-THEFT"], cs.load_risk_profile(path))[2] == "CyberShield's starting values"


def test_fair_text_and_register_cover_every_scenario():
    results = [(c, "PARTIAL", "x") for c in DATA["controls"]]
    rows = cs.risk_register(results, {})
    reg, total = cs.fair_register(results, rows, {}, years=1500)
    assert {sc["id"] for sc, _ in reg} == set(SC) and total["residual"]["ale"] < total["inherent"]["ale"]
    assert abs(total["residual"]["ale"] - sum(f["residual"]["ale"] for _, f in reg)) < 1
    text = cs.fair_text(results, rows, {})
    assert "TOTAL" in text and "Bad year" in text and "FAIR Loss Event Frequency" in text
    detail = cs.fair_text(results, rows, {}, "RSK-FIREWATER")
    assert "What each control is worth" in detail and "CTL-OFFLINE" in detail and "--fair-set RSK-FIREWATER" in detail
    sc, r = next((s, x) for s, x in rows if s["id"] == "RSK-POWERHW")
    qa = dict(cs.scenario_qa(sc, r, results, {}))
    assert "What could it cost in a year?" in qa and "Expected €" in qa["What could it cost in a year?"]


def test_physical_scenarios_and_controls_are_complete():
    for sid in ("RSK-FIREWATER", "RSK-POWERHW", "RSK-THEFT"):
        assert SC[sid]["fair"]["lef"] and SC[sid]["fair"]["loss"] and SC[sid]["fair"]["loss_why"]
    ctl = {c["id"]: c for c in DATA["controls"]}
    for cid in ("CTL-DISKHEALTH", "CTL-UPS", "CTL-FIRESAFE", "CTL-INVENTORY", "CTL-HOMEINS"):
        assert ctl[cid]["domain"] == "property"
    assert {"CTL-INVENTORY", "CTL-HOMEINS"} <= {c["id"] for c in SC["RSK-THEFT"]["controls"]}
    assert "RSK-FIREWATER" in next(a for a in DATA["assets"] if a["id"] == "AST-FILES")["scenarios"]
    steps = [s for s, _, _ in cs.RISK_PROCESS]
    assert {"Quantitative analysis in euros (FAIR)", "Physical and environmental risks", "Risk transfer and insurance readiness",
            "Third parties and suppliers"} <= set(steps)


def test_disk_health_check(tmp_path):
    def probe(files, out, euid=0):
        root = tmp_path / str(len(list(tmp_path.iterdir())))
        for f in files:
            p = root / f.lstrip("/")
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("")
        root.mkdir(exist_ok=True)
        return cs.HostProbe(root=str(root), runner=lambda c: out.get(" ".join(c[:2]) if c[0] == "systemctl" else " ".join(c), ""),
                            euid=euid)
    ctl = {"id": "CTL-DISKHEALTH"}
    assert cs._ctl_smart(probe([], {}), ctl)[0] == "FAIL"
    assert cs._ctl_smart(probe(["/usr/sbin/smartctl"], {}, euid=1000), ctl)[0] == "UNKNOWN"
    scan = {"smartctl --scan": "/dev/nvme0 -d nvme # /dev/nvme0, NVMe device\n"}
    ok = dict(scan, **{"smartctl -H /dev/nvme0": "SMART overall-health self-assessment test result: PASSED"})
    assert cs._ctl_smart(probe(["/usr/sbin/smartctl"], ok), ctl)[0] == "PARTIAL"                   # smartd not running
    ok["systemctl is-active"] = "active"
    st, ev = cs._ctl_smart(probe(["/usr/sbin/smartctl"], ok), ctl)
    assert st == "PASS" and "smartd watches" in ev
    bad = dict(scan, **{"smartctl -H /dev/nvme0": "SMART overall-health self-assessment test result: FAILED!"})
    assert cs._ctl_smart(probe(["/usr/sbin/smartctl"], bad), ctl)[0] == "FAIL"


def test_insurance_readiness_splits_cyber_and_property():
    results = [(c, "PASS" if c["id"] in ("CTL-BACKUP", "CTL-INVENTORY") else "FAIL", "x") for c in DATA["controls"]]
    ins = cs.insurance_readiness(results)
    assert {c["id"] for c, _, _ in ins["property"]} == {"CTL-DISKHEALTH", "CTL-UPS", "CTL-FIRESAFE", "CTL-INVENTORY", "CTL-HOMEINS"}
    assert "CTL-BACKUP" in {c["id"] for c, _, _ in ins["cyber"]} and ins["score"]["property"] == 20
    text = cs.insurance_text(results)
    assert "CYBER INSURANCE" in text and "HOME CONTENTS" in text and "Fix:" in text and "$ " in text and "ISO 31000:2018 6.5.2" in text


def test_third_parties(tmp_path):
    path = str(tmp_path / "p.json")
    assert not cs.set_third_party("TP-NOPE", {"mfa": "yes"}, path=path)[0]
    assert not cs.set_third_party("TP-EMAIL", {"mfa": "maybe"}, path=path)[0]
    assert cs.set_third_party("TP-EMAIL", {"mfa": "yes", "recovery": "yes", "copy": "yes", "fallback": "yes"}, path=path)[0]
    assert cs.set_third_party("TP-BANK", {"mfa": "yes", "recovery": "no"}, path=path)[0]
    assert cs.set_third_party("TP-CODE", {"used": "no"}, path=path)[0]
    rows = {tp["id"]: (st, gaps) for tp, _, st, gaps in cs.third_party_rows(profile=cs.load_risk_profile(path))}
    assert rows["TP-EMAIL"] == ("OK", []) and rows["TP-BANK"][0] == "GAPS" and "recovery" in rows["TP-BANK"][1]
    assert rows["TP-CODE"][0] == "NOT USED" and rows["TP-CLOUD"][0] == "NOT ANSWERED"
    text = cs.third_parties_text(profile=cs.load_risk_profile(path))
    assert "If it is compromised" in text and "ISO/IEC 27001:2022 A.5.19" in text and "--third-party-set TP-CLOUD" in text


def test_cli_flags():
    src = open(os.path.join(os.path.dirname(__file__), "..", "linux", "cybershield_linux.py"), encoding="utf-8").read()
    for flag in ('"--fair"', '"--fair-set"', '"--insurance"', '"--third-parties"', '"--third-party-set"', '"--lef"', '"--loss"'):
        assert flag in src
