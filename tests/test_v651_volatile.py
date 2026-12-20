"""v6.5.1: volatile state collected most volatile first (ISO/IEC 27037 6.8; RFC 3227 §2.1 applied to the network),
programs checked against their package, packet capture only when asked, deviations recorded in the report."""
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

FAKE = {"ss": "tcp ESTAB 0 0 192.0.2.10:22 198.51.100.7:51515 users:((\"sshd\",pid=1,fd=3))\n",
        "conntrack": "tcp 6 431999 ESTABLISHED src=192.0.2.10 dst=198.51.100.7\n",
        "ip": "192.0.2.1 dev eth0 lladdr 00:00:5e:00:53:01 REACHABLE\n", "who": "mint tty7 2026-12-18 09:00\n",
        "ps": "root 1 0.0 0.0 init\n", "lsof": "sshd 1 root 3u IPv4 TCP *:22 (LISTEN)\n", "dmesg": "[UFW BLOCK] IN=eth0\n",
        "nft": "table inet filter {}\n", "suricatasc": "{\"return\": \"OK\"}\n"}


def fake_run(cmd, timeout=10):
    if cmd[0] == "read":
        return f"read {' '.join(cmd[1:])}\n"
    if cmd[0] == "dpkg-query":
        return ""
    return FAKE.get(cmd[0], f"[Unavailable: {cmd[0]}]")


def which_all(name):
    return f"/usr/bin/{name}"


def _collect(tmp_path, root=True, pcap=0, which=which_all, popen=None, logs=(), approval=("owner", "own lab")):
    master = tmp_path / "m"
    master.mkdir()
    acq = cs.Acquisition(str(master), "tester@host")
    orig = cs.tool_fingerprints
    cs.tool_fingerprints = lambda names, which=None: {n: {"path": f"/usr/bin/{n}", "real": f"/usr/bin/{n}", "md5": "0" * 32,
                                                          "sha256": "1" * 64} for n in names if which(n)}
    try:
        captured = cs.capture_volatile(str(master), acq, pcap_seconds=pcap, root=root, runner=fake_run, which=which,
                                       popen=popen, disk_logs=logs, info_dir=str(tmp_path / "noinfo"),
                                       preload=str(tmp_path / "nopreload"), pcap_approval=approval)
    finally:
        cs.tool_fingerprints = orig
    return master, acq, captured


def test_order_follows_the_steps(tmp_path):
    master, acq, _ = _collect(tmp_path)
    files = [r["file"] for r in acq.rows]
    assert files[:3] == ["volatile_network_sockets.txt", "volatile_conntrack.txt", "volatile_arp_cache.txt"]
    assert files.index("volatile_routes_ipv4.txt") < files.index("volatile_sessions.txt") < files.index("volatile_processes.txt")
    assert files.index("volatile_processes.txt") < files.index("volatile_kernel_ring.txt") < files.index("volatile_disk_logs.sha256")
    assert files.index("volatile_ids_counters.txt") < files.index("volatile_open_files.txt") < files.index("volatile_disk_logs.sha256")
    assert files[-1] == "volatile_tool_check.txt"
    assert [n for n, _, _ in acq.steps] == [1, 2, 3, 4, 5, 6, 7]
    log = (master / "ACQUISITION.sha256").read_text().splitlines()
    assert [x.split("  ", 1)[1] for x in log] == files                  # each file hashed when it was written


def test_user_skips_root_items_and_says_so(tmp_path):
    _, acq, captured = _collect(tmp_path, root=False)
    assert "volatile_kernel_ring.txt" not in captured and "volatile_network_sockets.txt" in captured
    assert any("dmesg" not in n and "volatile_kernel_ring.txt skipped, it needs root" in n for n in acq.notes)


def test_missing_optional_program_is_a_deviation(tmp_path):
    _, acq, captured = _collect(tmp_path, which=lambda n: None if n in ("conntrack", "suricatasc") else f"/usr/bin/{n}")
    assert "volatile_conntrack.txt" not in captured
    assert any("conntrack is not installed" in n for n in acq.notes)


def test_no_pcap_unless_asked(tmp_path):
    _, acq, _ = _collect(tmp_path)
    assert any("NIST SP 800-86 §6.3.1" in n for n in acq.notes)
    assert not any(r["file"] == "volatile_capture.pcap" for r in acq.rows)


def test_pcap_runs_headers_only_and_is_hashed(tmp_path):
    seen = {}

    class P:
        def __init__(self, cmd, **kw):
            seen["cmd"] = cmd
            open(cmd[-1], "wb").write(b"\xd4\xc3\xb2\xa1")

        def communicate(self, timeout=None):
            return "", "42 packets captured\n"

    _, acq, _ = _collect(tmp_path, pcap=30, popen=P)
    cmd = seen["cmd"]
    assert cmd[:2] == ["timeout", "30"] and "-s" in cmd and cmd[cmd.index("-s") + 1] == str(cs.PCAP_SNAPLEN)
    assert cmd[-1].endswith(".pcap")
    assert any(r["file"] == "volatile_capture.pcap" for r in acq.rows)
    assert any("42 packets captured" in n for n in acq.notes)


def test_disk_logs_are_hashed_not_copied(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("x\n")
    master, _, captured = _collect(tmp_path, logs=(str(log), str(tmp_path / "missing.log")))
    text = captured["volatile_disk_logs.sha256"]
    assert f"{cs.sha256_file(str(log))}  {log}" in text and "missing.log" not in text
    assert not (master / "auth.log").exists()


def test_tool_check_flags_modified_program(tmp_path):
    info = tmp_path / "info"
    info.mkdir()
    (info / "procps.md5sums").write_text("aaaa  usr/bin/ps\n")
    fps = {"ps": {"path": "/usr/bin/ps", "real": "/usr/bin/ps", "md5": "bbbb", "sha256": "c" * 64}}
    text, warns = cs.tool_check_text(fps, runner=lambda c: "procps: /usr/bin/ps\n", info_dir=str(info),
                                     preload=str(tmp_path / "none"), environ={})
    assert "MODIFIED: differs from package procps" in text and warns
    fps["ps"]["md5"] = "aaaa"
    text, warns = cs.tool_check_text(fps, runner=lambda c: "procps: /usr/bin/ps\n", info_dir=str(info),
                                     preload=str(tmp_path / "none"), environ={})
    assert "OK: matches package procps" in text and not warns


def test_merged_usr_paths_are_found(tmp_path):
    info = tmp_path / "info"
    info.mkdir()
    (info / "iproute2.md5sums").write_text("dddd  bin/ss\n")
    calls = []

    def run(c):
        calls.append(c[-1])
        return "iproute2: /bin/ss\n" if c[-1] == "/bin/ss" else ""
    assert cs.dpkg_md5(["/usr/bin/ss"], runner=run, info_dir=str(info)) == ("iproute2", "dddd")
    assert calls[:2] == ["/usr/bin/ss", "/bin/ss"]


def test_preload_is_a_warning(tmp_path):
    pre = tmp_path / "ld.so.preload"
    pre.write_text("/lib/x86_64-linux-gnu/libhide.so\n")
    w = cs.preload_warnings(str(pre), environ={"LD_PRELOAD": "/tmp/evil.so"})
    assert len(w) == 2 and "libhide.so" in w[0] and "untrusted" in w[0]
    pre.write_text("# nothing\n")
    assert cs.preload_warnings(str(pre), environ={}) == []


def test_read_needs_no_program(tmp_path):
    f = tmp_path / "modules"
    f.write_text("ext4 1 0 - Live\n")
    assert cs.run_safe(["read", str(f)]) == "ext4 1 0 - Live\n"
    assert cs.run_safe(["read", str(tmp_path / "nope")]).startswith("[Unavailable")


def test_cli_refuses_missing_dir_and_bad_pcap(tmp_path):
    ok, lines = cs.volatile_cli({}, str(tmp_path / "nope"))
    assert not ok and "not found" in lines[0]
    ok, lines = cs.volatile_cli({}, str(tmp_path), pcap=9999)
    assert not ok and "--pcap" in lines[0]


def test_cli_passes_pcap_and_dir(tmp_path):
    got = {}

    def action(kind, alert, cfg, base_dir=None):
        got.update(kind=kind, pcap=cfg["volatile_pcap_seconds"], base=base_dir)
        return str(tmp_path / "r.pdf")
    ok, lines = cs.volatile_cli({}, str(tmp_path), pcap=20, runner=lambda c: "", action=action, approved_by="owner",
                                approval_ref="own lab")
    assert ok and got == {"kind": "volatile", "pcap": 20, "base": str(tmp_path)}
    assert any("--memory-image" in x for x in lines)


def test_learning_and_references(tmp_path):
    refs = json.load(open(os.path.join(os.path.dirname(__file__), "..", "rules", "references.json")))["refs"]
    for step, ids in cs.METHOD_REFS:
        assert all(i in refs for i in ids), step
    acad = json.load(open(os.path.join(os.path.dirname(__file__), "..", "rules", "learn", "academy.json")))
    m9 = next(m for m in acad["modules"] if m["id"] == "M9")
    text = "\n".join(m9["concept"])
    for n in range(1, 8):
        assert f"  {n}. " in text
    gl = {t["term"] for t in json.load(open(os.path.join(os.path.dirname(__file__), "..", "rules", "learn",
                                                         "glossary.json")))["terms"]}
    assert {"ARP cache", "NetFlow", "Packet capture", "Trusted tools"} <= gl and set(m9["terms"]) <= gl


def test_subcommand_and_help():
    assert cs.SUBCOMMANDS[("host", "volatile")] == ["--volatile"]
    out = subprocess.run([sys.executable, cs.__file__, "--help"], capture_output=True, text=True).stdout
    assert "--volatile" in out and "--pcap" in out


def test_read_only_disk_is_a_clear_error(tmp_path):
    class V:
        f_flag = os.ST_RDONLY
    assert "read-only" in cs.read_only_problem(str(tmp_path), statvfs=lambda p: V())
    assert cs.read_only_problem(str(tmp_path)) is None
    orig = cs.read_only_problem
    cs.read_only_problem = lambda d: "[ERROR] ro"
    try:
        assert cs.volatile_cli({}, str(tmp_path)) == (False, ["[ERROR] ro"])
        ok, lines = cs.memory_image({}, str(tmp_path), avml=__file__)
        assert not ok
    finally:
        cs.read_only_problem = orig


def test_one_huge_line_still_makes_a_pdf(tmp_path, monkeypatch):
    (tmp_path / "vault").mkdir()
    (tmp_path / "vault" / ".vault.key").write_text("a" * 64)
    cfg = {"lang": "EN", "min_cvss": 0.0, "vault_log": str(tmp_path / "vault" / "audit.log"), "tlp": "TLP:AMBER"}
    monkeypatch.setattr(cs, "tool_fingerprints", lambda names, which=None: {
        n: {"path": f"/usr/bin/{n}", "real": f"/usr/bin/{n}", "md5": "0" * 32, "sha256": "1" * 64} for n in names})
    big = json.dumps({"message": {f"counter_{i}": i for i in range(20000)}}) + "\n"
    monkeypatch.setattr(cs, "run_safe", lambda argv, **k: big if argv[0] == "suricatasc" else "line\n")
    monkeypatch.setattr(cs.os, "geteuid", lambda: 0)
    monkeypatch.setattr(cs, "seal_acquisition", lambda *a, **k: [])
    monkeypatch.setattr(cs, "finish_report", lambda *a, **k: [])
    path = cs.execute_forensic_action("volatile", {"id": "manual", "title": "t"}, cfg, base_dir=str(tmp_path / "ev"))
    assert os.path.getsize(path) > 0
    master = next((tmp_path / "ev").glob("CASE-*/01_IMMUTABLE_MASTER"))
    assert (master / "volatile_ids_counters.txt").read_text() == big            # the exhibit is whole


def test_excerpt_cuts_long_lines_only():
    t = cs.REPORT_TEXT["EN"]
    _, body = cs._excerpt(t, "f", "short\n" + "x" * 1000 + "\n")
    first, second = body.split("\n")
    assert first == "short" and second.startswith("x" * cs.EXCERPT_LINE_CHARS) and "760 more characters" in second


def test_a_pdf_failure_falls_back_to_a_text_report(tmp_path, monkeypatch, capsys):
    (tmp_path / "vault").mkdir()
    (tmp_path / "vault" / ".vault.key").write_text("a" * 64)
    cfg = {"lang": "EN", "min_cvss": 0.0, "vault_log": str(tmp_path / "vault" / "audit.log"), "tlp": "TLP:AMBER"}
    monkeypatch.setattr(cs, "run_safe", lambda argv, **k: "line\n")
    monkeypatch.setattr(cs, "seal_acquisition", lambda *a, **k: [])
    monkeypatch.setattr(cs, "finish_report", lambda *a, **k: [])

    def boom(model, path):
        open(path, "w").write("half")
        raise RuntimeError("layout")
    monkeypatch.setattr(cs, "render_report_pdf", boom)
    path = cs.execute_forensic_action("volatile", {"id": "manual", "title": "t"}, cfg, base_dir=str(tmp_path / "ev"))
    assert path.endswith(".txt") and "Deviations from procedure" in open(path).read()
    assert not os.path.exists(path[:-4] + ".pdf") and "written as text" in capsys.readouterr().err


def test_a_packaged_link_does_not_hide_the_real_file(tmp_path):
    """As root, which('ip') is /usr/sbin/ip, a link; dpkg owns /sbin/ip as a link (no MD5) and /bin/ip as the file."""
    info = tmp_path / "info"
    info.mkdir()
    (info / "iproute2.md5sums").write_text("3f1defbcd564f9bf003cbec6decc020b  bin/ip\n")
    owned = {"/bin/ip": "iproute2: /bin/ip\n", "/sbin/ip": "iproute2: /sbin/ip\n"}
    assert cs.dpkg_md5(["/usr/sbin/ip", "/usr/bin/ip"], runner=lambda c: owned.get(c[-1], ""),
                       info_dir=str(info)) == ("iproute2", "3f1defbcd564f9bf003cbec6decc020b")
    assert cs.dpkg_md5(["/usr/sbin/ip"], runner=lambda c: owned.get(c[-1], "") if c[-1] != "/bin/ip" else "",
                       info_dir=str(info)) == ("iproute2", None)


def test_capture_needs_approval_at_the_cli(tmp_path):
    ran = []
    ok, lines = cs.volatile_cli({}, str(tmp_path), pcap=20, action=lambda *a, **k: ran.append(1))
    assert not ok and "NIST SP 800-86 §6.3.1" in lines[0] and "--approved-by" in lines[0] and not ran
    ok, lines = cs.volatile_cli({}, str(tmp_path), pcap=20, action=lambda *a, **k: ran.append(1), approved_by="owner")
    assert not ok and "--approval-ref" in lines[0] and not ran
    assert cs.capture_approval_problem("x" * 121, "ref")                    # bounded fields
    assert cs.capture_approval_problem("Duty manager", "INC-42") is None


def test_no_approval_no_capture_and_said_so(tmp_path):
    started = []
    _, acq, captured = _collect(tmp_path, pcap=30, popen=lambda *a, **k: started.append(1), approval=None)
    assert not started and "volatile_capture_approval.txt" not in captured
    assert any("Step 3: no packet capture: Recording traffic needs approval" in n for n in acq.notes)


def test_approval_is_an_exhibit_written_before_the_capture(tmp_path):
    class P:
        def __init__(self, cmd, **kw):
            open(cmd[-1], "wb").write(b"x")

        def communicate(self, timeout=None):
            return "", "1 packet captured\n"
    master, acq, captured = _collect(tmp_path, pcap=10, popen=P, approval=("Duty manager", "INC-42"))
    files = [r["file"] for r in acq.rows]
    assert files.index("volatile_capture_approval.txt") < files.index("volatile_capture.pcap")
    text = (master / "volatile_capture_approval.txt").read_text()
    assert "approved_by\tDuty manager" in text and "approval_ref\tINC-42" in text and "96 bytes" in text and "10 s" in text
    assert "does not verify" in text


def test_approval_reaches_the_report_and_the_vault(tmp_path, monkeypatch):
    (tmp_path / "vault").mkdir()
    (tmp_path / "vault" / ".vault.key").write_text("a" * 64)
    cfg = {"lang": "EN", "min_cvss": 0.0, "vault_log": str(tmp_path / "vault" / "audit.log"), "tlp": "TLP:AMBER",
           "volatile_pcap_seconds": 15, "volatile_pcap_approval": ("Duty manager", "INC-42")}
    monkeypatch.setattr(cs, "run_safe", lambda argv, **k: "line\n")
    monkeypatch.setattr(cs.os, "geteuid", lambda: 0)
    monkeypatch.setattr(cs, "seal_acquisition", lambda *a, **k: [])
    seen = {}
    monkeypatch.setattr(cs, "finish_report", lambda model, *a, **k: seen.update(model=model) or [])
    monkeypatch.setattr(cs, "_chattr", lambda *a, **k: True)
    cs.execute_forensic_action("volatile", {"id": "manual", "title": "t"}, cfg, base_dir=str(tmp_path / "ev"))
    model = seen["model"]
    assert any(k.startswith("Approval to record traffic") and "Duty manager" in v for k, v in model["facts"])
    vault = open(cfg["vault_log"]).read()
    assert "Capture approved: " in vault and "BY:Duty_manager REF:INC-42" in vault and "SECONDS:15" in vault
