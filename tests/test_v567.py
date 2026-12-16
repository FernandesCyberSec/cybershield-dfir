"""v5.6.7: the assistant tabs answer the quick questions at once, say exactly what is missing (tutor mode), show the
seconds while the CPU works, never hang on an error; the time limit reaches the HTTP call."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402


def test_input_problems_name_the_missing_field():
    assert cs.assistant_input_problem("What is it?") is None
    assert "Write a question first" in cs.assistant_input_problem("  ")
    assert "first write YOUR hypothesis" in cs.assistant_input_problem("What is it?", True, "")
    assert "holds the question itself" in cs.assistant_input_problem("Explain the rule card.", True,
                                                                     "Explain the rule card")
    assert cs.assistant_input_problem("What is it?", True, "I ran a test script myself") is None
    assert cs.assistant_input_problem("What is it?", False, "x") is None      # tutor off: the box is ignored


def test_wait_text_counts_seconds_and_sets_expectations():
    t = cs.assistant_wait_text(42.7)
    assert "42 s" in t and "1 to 2 minutes" in t and "Nothing leaves" in t


def test_time_limit_reaches_the_http_call(monkeypatch):
    seen = {}

    def fake(url, path, body=None, timeout=0):
        seen["timeout"] = timeout
        return {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]}
    monkeypatch.setattr(cs, "assistant_http", fake)
    assert cs.assistant_chat({"url": "http://127.0.0.1:8085"}, [], timeout=123) == ("ok", "stop")
    assert seen["timeout"] == 123
    cs.assistant_chat({}, [])
    assert seen["timeout"] == cs.ASSISTANT_TIMEOUT


def test_a_custom_http_without_timeout_still_works():
    def http(url, path, body=None):
        return {"choices": [{"message": {"content": "x"}}]}
    assert cs.assistant_chat({}, [], http=http) == ("x", "")
