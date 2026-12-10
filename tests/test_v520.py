"""v5.2: standards with clause and item behind the risk questions, business impact analysis (MTPD, RTO, RPO, MBCO) and
gap analysis against CIS Controls, ISO/IEC 27001 Annex A and NIST CSF 2.0."""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

DATA = cs.load_controls()


def test_assets_are_valid_and_validated():
    refs, rules = cs.load_references(), [r["id"] for r in cs.load_sigma_rules("linux")]
    assert cs.control_problems(DATA, refs, rules) == []
    assert {a["id"] for a in DATA["assets"]} == {"AST-FILES", "AST-STUDY", "AST-ACCOUNTS", "AST-COMPUTER"}
    bad = {**DATA, "assets": [dict(DATA["assets"][0], rto_h=500, mtpd_h=10), dict(DATA["assets"][1], scenarios=["RSK-NOPE"])]}
    text = " | ".join(cs.control_problems(bad, refs, rules))
    assert "rto_h <= mtpd_h" in text and "unknown scenarios" in text


def test_bia_targets_achieved_and_gaps():
    rows = {a["id"]: (v, st, n) for a, v, st, n in cs.bia_rows(DATA, {})}
    assert all(st == "NOT MEASURED" for _, st, _ in rows.values())
    assert rows["AST-ACCOUNTS"][0]["rpo_h"] is None                       # no data of its own: no RPO
    prof = {"bia": {"AST-FILES": {"achieved_rto_h": 6, "achieved_rpo_h": 168}, "AST-STUDY": {"achieved_rto_h": 2, "achieved_rpo_h": 1},
                    "AST-COMPUTER": {"rto_h": 400}}}
    rows = {a["id"]: (v, st, n) for a, v, st, n in cs.bia_rows(DATA, prof)}
    assert rows["AST-FILES"][1] == "GAP" and "RPO gap: 7 d achievable against a target of 24 h" in " ".join(rows["AST-FILES"][2])
    assert rows["AST-STUDY"][1] == "OK" and rows["AST-STUDY"][0]["own"]
    assert rows["AST-COMPUTER"][1] == "INCONSISTENT"
    text = cs.bia_text(cs.bia_rows(DATA, prof))
    for part in ("MTPD", "RTO", "RPO", "MBCO", "ISO 22301:2019 8.2.2", "ISO 22300:2021 clause 3", "NIST SP 800-34r1 3.2"):
        assert part in text, part


def test_set_bia_validates_and_keeps_other_answers(tmp_path):
    p = str(tmp_path / "p.json")
    cs.save_risk_profile({"CTL-MFA": "yes"}, p)
    assert not cs.set_bia("AST-NOPE", {"rto_h": 1}, p, DATA)[0]
    assert "cannot be longer than the MTPD" in cs.set_bia("AST-FILES", {"rto_h": 500}, p, DATA)[1]
    assert "no RPO" in cs.set_bia("AST-ACCOUNTS", {"rpo_h": 1}, p, DATA)[1]
    assert "number of hours" in cs.set_bia("AST-FILES", {"rto_h": "soon"}, p, DATA)[1]
    ok, _ = cs.set_bia("AST-FILES", {"achieved_rpo_h": "24", "mbco": "ID readable", "rto_h": ""}, p, DATA)
    prof = cs.load_risk_profile(p)
    assert ok and prof["bia"]["AST-FILES"]["achieved_rpo_h"] == 24.0 and prof["answers"] == {"CTL-MFA": "yes"}


def test_gap_analysis_statuses_and_order():
    res = [(c, {"CTL-BACKUP": "FAIL", "CTL-REMOTE": "PASS", "CTL-ENCRYPTION": "FAIL", "CTL-PRIVATEDATA": "PASS"}.get(c["id"], "UNKNOWN"), "x")
           for c in DATA["controls"]]
    g = {rid: st for rid, _, _, st, _ in cs.gap_analysis(res, "CIS")}
    assert g["CIS-11.2"] == "gap" and g["CIS-4.8"] == "met" and g["CIS-3.6"] == "partly" and g["CIS-11.5"] == "not assessed"
    labels = [lbl for _, lbl, _, _, _ in cs.gap_analysis(res, "CIS")]
    assert labels.index("CIS Controls v8.1 2.2") < labels.index("CIS Controls v8.1 11.2")      # natural order
    assert cs.gap_analysis(res, "ISO27001") and cs.gap_analysis(res, "CSF")
    rows = cs.risk_register(res, {}, DATA)
    t = cs.gap_text(res, "ALL", rows, {}, {})
    for part in ("CIS CONTROLS V8.1 SAFEGUARDS", "ISO/IEC 27001:2022 ANNEX A CONTROLS", "NIST CSF 2.0 SUBCATEGORIES",
                 "CONTINUITY GAPS", "PROCESS GAPS", "6.1.3 f)", "not a statement of compliance", "Statement of Applicability"):
        assert part in t, part


def test_scenario_asks_how_long_you_can_live_without_it():
    res = [(c, "PASS", "x") for c in DATA["controls"]]
    rows = cs.risk_register(res, {}, DATA)
    sc, r = next((sc, r) for sc, r in rows if sc["id"] == "RSK-DATALOSS")
    qa = dict(cs.scenario_qa(sc, r, res, {}, None, DATA))
    a = qa["How long can I live without it?"]
    assert "Personal files and photos: MTPD 7 d, RTO 3 d, RPO 24 h" in a and "MBCO:" in a and "ISO 22301:2019 8.2.2" in a


def test_standards_cover_bia_gap_and_continuity():
    t = cs.risk_standards_text()
    for part in ("BUSINESS IMPACT ANALYSIS (MTPD, RTO, RPO, MBCO)", "GAP ANALYSIS AND STATEMENT OF APPLICABILITY",
                 "CONTINUITY STRATEGIES, PLANS AND EXERCISES", "ISO/IEC 27001:2022 6.1.3 c)", "ISO 22301:2019 8.5",
                 "ISO/IEC 27001:2022 A.5.30", "ISO/TS 22317:2021"):
        assert part in t, part


def test_report_has_bia_and_gap_sections(tmp_path, monkeypatch):
    pytest.importorskip("reportlab")
    monkeypatch.setattr(cs, "risk_history_path", lambda user=None: str(tmp_path / "h.jsonl"))
    monkeypatch.setattr(cs, "control_tests_path", lambda user=None: str(tmp_path / "t.jsonl"))
    res = [(c, "FAIL", "x") for c in DATA["controls"]]
    out = cs.risk_report_pdf({"vault_log": str(tmp_path / "a.log")}, res, cs.risk_register(res, {}, DATA), {}, str(tmp_path / "r.pdf"))
    txt = os.popen(f"pdftotext -layout '{out}' - 2>/dev/null").read()
    if txt:
        for part in ("Business impact analysis", "Gap analysis", "MBCO", "Standards applied"):
            assert part in txt, part


def test_cli_flags():
    h = os.popen(f"{sys.executable} {cs.__file__} --help").read()
    for f in ("--bia", "--bia-set", "--gap-analysis", "--risk-standards", "--achieved-rpo", "--mbco"):
        assert f in h, f


# ---------------------------------------------------------------- decoys, daily check, sudo MFA, bulk close

def test_fim_never_opens_a_decoy(tmp_path):
    decoy, other = tmp_path / "id_ed25519_backup", tmp_path / "id_ed25519"
    decoy.write_text("k")
    other.write_text("k")
    opened = []
    orig = cs.file_attributes
    try:
        cs.file_attributes = lambda p: opened.append(p) or ""
        cs.attr_snapshot((str(tmp_path / "*"),), decoys=[str(decoy)])
    finally:
        cs.file_attributes = orig
    assert str(other) in opened and str(decoy) not in opened


def test_security_layers_checked_only_when_installed():
    def run(cmd):
        if cmd[:2] == ["systemctl", "list-unit-files"]:
            return "suricata.service enabled enabled\nopensnitch.service enabled enabled\nufw.service disabled enabled\n"
        if cmd[1] == "is-active":
            return {"suricata.service": "failed", "opensnitch.service": "active", "ufw.service": "inactive"}[cmd[2]]
        return {"suricata.service": "enabled", "opensnitch.service": "enabled", "ufw.service": "disabled"}[cmd[2]]
    res = {name: (st, d) for st, name, d in cs.security_layer_checks(run)}
    assert res["Layer network intrusion detection (Suricata)"][0] == "FAIL"
    assert res["Layer outbound application firewall (OpenSnitch)"][0] == "OK"
    assert res["Layer inbound firewall (UFW)"][0] == "WARN" and "off on purpose" in res["Layer inbound firewall (UFW)"][1]
    assert not any("Wazuh" in n for n in res)                              # not installed: not checked
    lines = cs.doctor_health_lines([(st, n, d) for n, (st, d) in res.items()], host="oem")
    assert len(lines) == 1 and "LAYER_FAIL" in lines[0] and "Suricata" in lines[0]
    rules = cs.load_sigma_rules("linux")
    assert [a["id"] for a in cs.evaluate_sigma_alerts(lines[0], rules, cs.HEALTH_LOG)] == ["cs-lin-040"]


def test_installer_schedules_the_daily_check():
    root = os.path.join(os.path.dirname(__file__), "..")
    inst = open(os.path.join(root, "linux", "install-linux.sh"), encoding="utf-8").read()
    unin = open(os.path.join(root, "linux", "uninstall-linux.sh"), encoding="utf-8").read()
    assert "ExecStart=/usr/local/bin/cybershield --doctor-daily" in inst and "Persistent=true" in inst
    assert "systemctl enable --now cybershield-doctor.timer" in inst and "cybershield-doctor.timer" in unin


def test_sudo_mfa_control(tmp_path):
    ctl = next(c for c in DATA["controls"] if c["id"] == "CTL-SUDOMFA")
    pam = tmp_path / "etc" / "pam.d"
    pam.mkdir(parents=True)
    probe = cs.HostProbe(root=str(tmp_path))
    (pam / "sudo").write_text("#%PAM-1.0\n@include common-auth\n")
    assert cs._ctl_sudomfa(probe, ctl)[0] == "FAIL"
    (pam / "sudo").write_text("@include common-auth\n# auth required pam_u2f.so\nauth required pam_google_authenticator.so\n")
    assert cs._ctl_sudomfa(probe, ctl)[0] == "PARTIAL"
    (pam / "sudo").write_text("@include common-auth\nauth required pam_u2f.so cue\n")
    st, ev = cs._ctl_sudomfa(probe, ctl)
    assert st == "PASS" and "security key" in ev
    assert any(c["id"] == "CTL-SUDOMFA" for sc in DATA["scenarios"] for c in sc["controls"])


def test_close_rule_closes_each_with_a_note(tmp_path, monkeypatch):
    import json
    cfg = {"vault_log": str(tmp_path / "audit.log")}
    with open(tmp_path / "cybershield-alerts.jsonl", "w") as f:
        for i, ts in enumerate(("2026-12-09T10:00:00Z", "2026-12-09T11:00:00Z", "2026-12-10T11:00:00Z")):
            f.write(json.dumps({"id": "cs-lin-024", "entry_digest": f"{i:064x}", "timestamp": ts}) + "\n")
        f.write(json.dumps({"id": "cs-lin-019", "entry_digest": "f" * 64, "timestamp": "2026-12-09T10:00:00Z"}) + "\n")
    monkeypatch.setattr(cs.os, "geteuid", lambda: 0)
    calls = []
    monkeypatch.setattr(cs, "triage_alert", lambda c, ref, act, v, n: calls.append((ref, act, v, n)) or (True, ""))
    assert "at least 15" in cs.close_rule_alerts(cfg, "cs-lin-024", "benign", "short")[1]
    assert "verdict" in cs.close_rule_alerts(cfg, "cs-lin-024", "maybe", "a long enough note here")[1]
    ok, msg = cs.close_rule_alerts(cfg, "cs-lin-024", "benign", "file integrity monitor opened the SSH decoy (fixed in 5.2)",
                                   before="2026-12-10T00:00:00Z")
    assert ok and len(calls) == 2 and all(c[1:3] == ("close", "benign") for c in calls) and "Closed 2 of 2" in msg
    monkeypatch.setattr(cs.os, "geteuid", lambda: 1000)
    assert "needs root" in cs.close_rule_alerts(cfg, "cs-lin-024", "benign", "a long enough note here")[1]
