"""v6.5.2: the chain of custody records what, from where, when, with which tool, by whom, the SHA-256 and where the
evidence is kept (NIST SP 800-86 §3.1.2; ISO/IEC 27037:2012 6.1), and every later movement of a case."""
import os
import stat
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402


def fake_run(cmd):
    if cmd[0] == "findmnt" and "UUID,FSTYPE" in cmd:
        return "5986aa33-586e-4a4a-b9e0-fccba8a12961 ext4\n"
    if cmd[0] == "findmnt":
        return "/dev/sda1 ext4\n"
    if cmd[0] == "lsblk" and "-sno" in cmd:
        return "sda1\n└─sda\n"
    if cmd[0] == "lsblk":
        return "Example SSD  S3Z5NB0K123456\n"
    return ""


def make_case(tmp_path, monkeypatch, name="CASE-manual-1"):
    monkeypatch.setattr(cs, "run_safe", lambda cmd, *a, **k: "line\n")
    root = tmp_path / "ev" / name
    master = root / "01_IMMUTABLE_MASTER"
    master.mkdir(parents=True)
    acq = cs.Acquisition(str(master), "mint@oem", stored="test disk")
    acq.take("volatile_network_sockets.txt", ["ss", "-tunap"])
    acq.take("volatile_kernel_modules.txt", ["read", "/proc/modules"])
    return root, master, acq


def cfg_for(tmp_path):
    (tmp_path / "vault").mkdir(exist_ok=True)
    (tmp_path / "vault" / ".vault.key").write_text("a" * 64)
    return {"vault_log": str(tmp_path / "vault" / "audit.log")}


def test_storage_label_names_folder_filesystem_and_disk(tmp_path):
    label = cs.storage_label(str(tmp_path), runner=fake_run)
    assert label.startswith(str(tmp_path)) and "file system UUID 5986aa33-586e-4a4a-b9e0-fccba8a12961 (ext4)" in label
    assert "disk sda: Example SSD S3Z5NB0K123456" in label


def test_every_row_says_from_where_with_which_tool_and_where_kept(tmp_path, monkeypatch):
    _, master, acq = make_case(tmp_path, monkeypatch)
    r1, r2 = acq.rows
    assert r1["source"].endswith("kernel socket tables (netlink)") and r1["tool"] == "ss"
    assert r2["tool"].startswith("CyberShield DFIR") and r2["tool_sha256"] == ""
    assert r1["stored_on"] == "test disk" and r1["collector"] == "mint@oem"
    head, line = (master / "ACQUISITION.log").read_text().splitlines()[:2]
    cols = head.split(" | ", 1)[1].split("\t")
    assert cols[:7] == ["exhibit", "utc", "file", "bytes", "sha256", "command", "collected_by"]    # old columns unchanged
    assert dict(zip(cols, line.split("\t")))["source"] == r1["source"]


def test_exhibit_is_read_only_once_hashed(tmp_path, monkeypatch):
    _, master, _ = make_case(tmp_path, monkeypatch)
    assert stat.S_IMODE(os.stat(master / "volatile_network_sockets.txt").st_mode) == 0o444


def test_a_capture_records_its_period(tmp_path):
    (tmp_path / "volatile_capture.pcap").write_bytes(b"x")
    acq = cs.Acquisition(str(tmp_path), "mint@oem", stored="s")
    row = acq.add("volatile_capture.pcap", ["timeout", "20", "tcpdump", "-w", "x.pcap"], started="2026-12-18T16:44:46.000Z")
    assert row["started_utc"] == "2026-12-18T16:44:46.000Z" and row["tool"] == "tcpdump"


def test_transfer_copies_checks_and_records(tmp_path, monkeypatch):
    root, master, _ = make_case(tmp_path, monkeypatch)
    cfg = cfg_for(tmp_path)
    dest = tmp_path / "nas"
    dest.mkdir()
    ok, lines = cs.custody_transfer(cfg, str(root), str(dest), "Copy to the NAS for analysis", runner=fake_run)
    assert ok and lines[0].startswith("[OK] CASE-manual-1:")
    copy = dest / "CASE-manual-1"
    assert (copy / "01_IMMUTABLE_MASTER" / "volatile_network_sockets.txt").read_text() == "line\n"
    src_log = (root / cs.CUSTODY_LOG).read_text().splitlines()
    assert src_log == (copy / cs.CUSTODY_LOG).read_text().splitlines()
    row = dict(zip(cs.CUSTODY_COLUMNS, src_log[1].split("\t")))
    assert row["purpose"] == "Copy to the NAS for analysis" and row["result"].startswith("OK")
    assert "5986aa33" in row["from"] and row["to"].startswith(str(copy))
    manifest = next(copy.glob("TRANSFER-*.sha256"))
    assert row["manifest_sha256"] == cs.sha256_file(str(manifest))
    assert "Custody transfer: CASE-manual-1 FILES:" in open(cfg["vault_log"]).read()
    assert cs.check_vault(cfg)[0] == 0


def test_transfer_refuses_changed_evidence_and_says_so_in_the_vault(tmp_path, monkeypatch):
    root, master, _ = make_case(tmp_path, monkeypatch)
    cfg = cfg_for(tmp_path)
    f = master / "volatile_network_sockets.txt"
    os.chmod(f, 0o644)
    f.write_text("changed\n")
    dest = tmp_path / "nas"
    dest.mkdir()
    ok, lines = cs.custody_transfer(cfg, str(root), str(dest), "Copy to the NAS", runner=fake_run)
    assert not ok and "1 changed" in lines[0] and not (dest / "CASE-manual-1").exists()
    assert "Custody check failed: CASE-manual-1 CHANGED:1" in open(cfg["vault_log"]).read()


def test_transfer_needs_a_purpose_and_never_overwrites(tmp_path, monkeypatch):
    root, _, _ = make_case(tmp_path, monkeypatch)
    cfg = cfg_for(tmp_path)
    dest = tmp_path / "nas"
    (dest / "CASE-manual-1").mkdir(parents=True)
    assert "purpose" in cs.custody_transfer(cfg, str(root), str(dest), "", runner=fake_run)[1][0]
    assert "already exists" in cs.custody_transfer(cfg, str(root), str(dest), "Second copy", runner=fake_run)[1][0]
    (root / "x").mkdir()
    assert "inside the case" in cs.custody_transfer(cfg, str(root), str(root / "x"), "Loop copy", runner=fake_run)[1][0]
    assert "not a CyberShield case" in cs.custody_transfer(cfg, str(tmp_path), str(dest), "Wrong folder", runner=fake_run)[1][0]


def test_custody_text_shows_the_whole_chain(tmp_path, monkeypatch):
    root, master, _ = make_case(tmp_path, monkeypatch)
    cfg = cfg_for(tmp_path)
    dest = tmp_path / "nas"
    dest.mkdir()
    monkeypatch.setattr(cs, "command_output", fake_run)
    cs.custody_transfer(cfg, str(root), str(dest), "Copy to the NAS for analysis")
    code, text = cs.custody_text(cfg, str(master))
    assert code == 0 and "CHAIN OF CUSTODY: CASE-manual-1" in text and "INTEGRITY NOW: 2 of 2" in text
    assert "from " in text and "tool ss" in text and "Copy to the NAS for analysis" in text
    assert "Custody transfer: CASE-manual-1" in text


def test_old_cases_still_read(tmp_path, monkeypatch):
    root = tmp_path / "CASE-old"
    master = root / "01_IMMUTABLE_MASTER"
    master.mkdir(parents=True)
    (master / "a.txt").write_text("x\n")
    (master / "ACQUISITION.sha256").write_text(f"{cs.sha256_file(str(master / 'a.txt'))}  a.txt\n")
    (master / "ACQUISITION.log").write_text("# CyberShield DFIR acquisition log | exhibit\tutc\tfile\tbytes\tsha256\tcommand\t"
                                            "collected_by\nEX-01\t2026-01-01T00:00:00.000Z\ta.txt\t2\tabc\tcat a\tmint@oem\n")
    monkeypatch.setattr(cs, "command_output", fake_run)
    code, text = cs.custody_text({"vault_log": str(tmp_path / "none")}, str(root))
    assert code == 0 and "EX-01" in text and "INTEGRITY NOW: 1 of 1" in text and "none since acquisition" in text


def test_cli_wiring():
    assert cs.SUBCOMMANDS[("custody", "transfer")] == ["--custody-transfer"]
    assert cs.SUBCOMMANDS[("custody", "show")] == ["--custody"]


def test_teaching_texts_follow_the_procedure():
    guide = cs.report_guide_text()
    assert "--custody" in guide and "deviation from procedure" in guide
    assert "where it is kept" in guide and "NIST SP 800-86 3.1.2" in guide
    assert all(cmds[0].startswith("sudo cybershield --volatile") for cmds in cs.VOLATILITY.values())
    assert all(cmds[1] == "ss -tunap" for cmds in cs.VOLATILITY.values())          # network sessions first, by hand too
    ui = cs.UI["EN"]
    assert "c6" in ui and "from where" in ui["cus_obj"] and "7 logs on disk" in ui["vol_obj"]
    import json
    cases = open(os.path.join(os.path.dirname(__file__), "..", "rules", "learn", "cases.json")).read()
    assert "Preserve the reports." not in cases and "--custody-transfer" in cases
    m9 = next(m for m in json.load(open(os.path.join(os.path.dirname(__file__), "..", "rules", "learn", "academy.json")))
              ["modules"] if m["id"] == "M9")
    assert any(c.startswith("What a custody record holds") for c in m9["concept"])
