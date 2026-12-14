"""v5.6.3: the small model answers without its 'thinking' mode (it spent the whole token budget thinking), a cut answer
is reported as such, the review shows progress and timing, and the model uses the physical performance cores."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

CONF = {"model": "/m.gguf", "model_sha256": "ab" * 32, "url": "http://127.0.0.1:8085"}


def fake(content, finish="stop", seen=None):
    def http(url, path, body=None, timeout=0):
        if seen is not None:
            seen.append(body)
        return {"choices": [{"message": {"content": content}, "finish_reason": finish}]}
    return http


def test_thinking_is_off_and_think_blocks_are_removed():
    seen = []
    content, finish = cs.assistant_chat(CONF, [{"role": "user", "content": "x"}], fake("<think>long</think>{}", seen=seen),
                                        max_tokens=50, json_object=True)
    assert content == "{}" and finish == "stop"
    assert seen[0]["chat_template_kwargs"] == {"enable_thinking": False} and seen[0]["response_format"] == {"type": "json_object"}
    assert cs.assistant_chat(CONF, [], fake("<think>never closed"))[0] == ""


def test_a_cut_or_empty_answer_is_said_plainly(tmp_path):
    f = tmp_path / "a.sh"
    f.write_text("#!/bin/sh\necho hi\n")
    _, note = cs.review_file(str(f), http=fake('{"findings": [{"line": 2, "quo', "length"), conf=CONF)
    assert "cut at the token limit" in note
    _, note = cs.review_file(str(f), http=fake("I think it is fine."), conf=CONF)
    assert "did not answer in the expected JSON" in note
    _, note = cs.review_file(str(f), http=fake('{"findings": []}'), conf=CONF)
    assert note.startswith("AI: the model found nothing to report [") and note.endswith(" s]")
    ok, text, _ = cs.ask_assistant({}, "q", conf=CONF, sources=[("S1", "t", "x")], http=fake("Partial [S1]", "length"), log=False)
    assert ok and "[the answer was cut at the token limit]" in text


def test_review_shows_progress(tmp_path):
    for n in ("a.sh", "b.sh"):
        (tmp_path / n).write_text("echo\n")
    msgs = []
    cs.review_paths([str(tmp_path)], progress=msgs.append, conf={})
    assert msgs == [f"reviewing 1/2: {tmp_path / 'a.sh'}", f"reviewing 2/2: {tmp_path / 'b.sh'}"]


def test_threads_are_the_physical_performance_cores(tmp_path):
    cpu = tmp_path / "sys/devices/system/cpu"
    for c in range(24):                                     # 8 P-cores with 2 threads each (0-15), 8 E-cores (16-23)
        t = cpu / f"cpu{c}" / "topology"
        t.mkdir(parents=True)
        (t / "core_id").write_text(str(c // 2 if c < 16 else c))
        (t / "physical_package_id").write_text("0")
    (tmp_path / "sys/devices/cpu_core").mkdir(parents=True)
    (tmp_path / "sys/devices/cpu_core/cpus").write_text("0-15\n")
    assert cs.assistant_threads(str(tmp_path)) == 8
    (tmp_path / "sys/devices/cpu_core/cpus").unlink()
    n = os.cpu_count() or 4                                  # no hybrid list: the physical cores of every CPU
    assert cs.assistant_threads(str(tmp_path)) == min(16, len({c // 2 if c < 16 else c for c in range(n)}))
    assert tuple(map(int, cs.__version__.split("."))) >= (5, 6, 3) and json.dumps({"ok": True})


def test_the_service_also_switches_thinking_off(tmp_path, monkeypatch):
    monkeypatch.setattr(cs.os, "geteuid", lambda: 1000)
    model, server = tmp_path / "q.gguf", tmp_path / "llama-server"
    model.write_bytes(b"GGUF")
    server.write_text("#!/bin/sh\n")
    server.chmod(0o755)
    ok, _ = cs.assistant_setup(str(model), str(server), None, runner=lambda c: type("R", (), {"returncode": 0})(),
                               path=str(tmp_path / "a.json"), unit_dir=str(tmp_path / "u"))
    unit = (tmp_path / "u" / "cybershield-slm.service").read_text()
    assert ok and "--reasoning-budget 0" in unit and f"--threads {cs.assistant_threads()}" in unit
