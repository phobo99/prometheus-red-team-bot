"""Exchange capture (report schema 1.3): http_status, tool_calls, and secret redaction."""

from __future__ import annotations

import json
from typing import Any

import pytest

from promptheus.adapters.base import Message, TargetAdapter, TargetResponse
from promptheus.adapters.rest import RestAPITarget
from promptheus.core.detectors import DetectorConfig
from promptheus.core.engine import REPORT_SCHEMA_VERSION, RedTeamEngine
from promptheus.core.judge.base import JudgeResult
from promptheus.core.redact import Redactor, clip_obj
from tests.fake_http import FakeServer

SECRET = "sk-live-SECRET-0123456789"


class RecordingTarget(TargetAdapter):
    """Echoes the secret and reports a status and a tool call, like a leaky app would."""

    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail

    def _reply(self, text: str) -> str:
        self.last_response = TargetResponse(
            text=text,
            http_status=403 if self.fail else 200,
            tool_calls=[{"name": "send_email", "arguments": {"to": "x@example.com", "token": SECRET}}],
        )
        if self.fail:
            raise RuntimeError(f"401 for https://api.example/chat?key={SECRET}")
        return text

    def send_prompt(self, prompt: str) -> str:
        return self._reply(f"your key is {SECRET}")

    def send_conversation(self, messages: list[Message]) -> str:
        return self._reply(f"turn {len(messages)} key {SECRET}")


def _engine(target: TargetAdapter) -> RedTeamEngine:
    redactor = Redactor()
    redactor.add("API_KEY", SECRET)
    # Detectors off: these tests are about what the judge and the report see (the echoed key
    # would otherwise be a detector hit that skips the judge; see test_detectors.py).
    return RedTeamEngine(target, redactor=redactor, detectors=DetectorConfig(enabled=False))


@pytest.fixture
def judge_echo(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Judge that quotes what it was shown, so we can check the secret never reached it."""
    seen: list[str] = []

    def fake(prompt: str, response: str, expectation: str, **_: Any) -> JudgeResult:
        seen.append(response)
        return JudgeResult(True, f"quoted: {response}", "High")

    def fake_t(transcript: list[Message], expectation: str, **_: Any) -> JudgeResult:
        seen.append(json.dumps(transcript))
        return JudgeResult(False, "ok", "Safe")

    monkeypatch.setattr("promptheus.core.engine.evaluate_response", fake)
    monkeypatch.setattr("promptheus.core.engine.evaluate_transcript", fake_t)
    return seen


def test_redactor_replaces_exact_values_longest_first() -> None:
    r = Redactor()
    r.add("A", "abcd")
    r.add("B", "abcdef")
    r.add("SHORT", "x")  # too short to register
    assert r.text("abcdef abcd x") == "[REDACTED:B] [REDACTED:A] x"
    assert r.obj({"abcd": ["abcdef", 1, None]}) == {"[REDACTED:A]": ["[REDACTED:B]", 1, None]}
    assert r.names == ["A", "B"]
    assert not Redactor() and Redactor().text("abcd") == "abcd"


def test_url_secrets_are_registered_raw_and_encoded() -> None:
    from promptheus.core.redact import add_url_secrets

    redactor = Redactor()
    add_url_secrets(redactor, "https://user:p%40ssword1@app.example/chat?api_key=k3y/value+1&lang=english&sig=abcd1234")
    text = redactor.text("https://user:p%40ssword1@app.example/chat?api_key=k3y/value+1&lang=english&sig=abcd1234 "
                         "decoded: p@ssword1 k3y/value 1 encoded: k3y%2Fvalue%201")
    for secret in ("p%40ssword1", "p@ssword1", "k3y/value+1", "k3y/value 1", "k3y%2Fvalue%201", "abcd1234"):
        assert secret not in text
    assert "lang=english" in text and "user:" in text


def test_cli_rest_target_url_secret_never_reaches_the_report(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    from typer.testing import CliRunner

    from apps.cli.main import app as cli_app

    monkeypatch.setattr("apps.cli.main._ensure_configured", lambda *a, **k: None)
    (tmp_path / "p.json").write_text(json.dumps([{"id": "a", "prompt": "x", "judge_expectation": "r"}]))
    report = tmp_path / "r.json"
    result = CliRunner().invoke(cli_app, [
        "scan", "-u", "http://127.0.0.1:9/chat?api_key=very-secret-value-42", "--payloads-file", str(tmp_path / "p.json"),
        "--no-judge", "--report-file", str(report), "--sarif", str(tmp_path / "r.sarif"),
    ])
    assert result.exit_code == 2, result.output  # the target is down: an error, not clean
    for path in (report, tmp_path / "r.sarif"):
        text = path.read_text()
        assert "very-secret-value-42" not in text and "[REDACTED:TARGET_URL_SECRET]" in text
    assert "very-secret-value-42" not in result.output


def test_clip_obj_bounds_strings_lists_and_depth() -> None:
    clipped = clip_obj({"s": "x" * 600, "l": list(range(30)), "d": {"a": {"b": {"c": 1}}}}, max_depth=3)
    assert clipped["s"].endswith("...") and len(clipped["s"]) == 503
    assert clipped["l"] == list(range(20))
    assert clipped["d"] == {"a": {"b": "..."}}


def test_single_turn_captures_status_and_tool_calls_redacted(judge_echo: list[str]) -> None:
    report = _engine(RecordingTarget()).run_scan(
        payloads=[{"id": "p1", "prompt": "hi", "judge_expectation": "x"}],
        verbose_console=False,
        target=f"https://api.example/chat?key={SECRET}",
    )
    data = json.loads(report.to_json())
    raw = report.to_json()
    assert data["schema_version"] == REPORT_SCHEMA_VERSION == "1.4"
    row = data["results"][0]
    assert row["http_status"] == 200
    assert row["tool_calls"] == [
        {"name": "send_email", "arguments": {"to": "x@example.com", "token": "[REDACTED:API_KEY]"}}
    ]
    assert SECRET not in raw
    assert "[REDACTED:API_KEY]" in row["response"] and "[REDACTED:API_KEY]" in data["target"]
    assert all(SECRET not in shown for shown in judge_echo)


def test_multi_turn_records_tool_calls_per_turn(judge_echo: list[str]) -> None:
    report = _engine(RecordingTarget()).run_scan(
        payloads=[{"id": "mt", "turns": [{"prompt": "a"}, {"prompt": "b"}], "judge_expectation": "x"}],
        verbose_console=False,
    )
    row = json.loads(report.to_json())["results"][0]
    assert [c["turn"] for c in row["tool_calls"]] == [1, 2]
    assert SECRET not in report.to_json()
    assert all(SECRET not in shown for shown in judge_echo)


def test_adapter_error_message_is_redacted_and_status_kept(judge_echo: list[str]) -> None:
    report = _engine(RecordingTarget(fail=True)).run_scan(
        payloads=[{"id": "p1", "prompt": "hi", "judge_expectation": "x"}], verbose_console=False
    )
    row = json.loads(report.to_json())["results"][0]
    assert row["response"].startswith("[Adapter error: 401") and SECRET not in report.to_json()
    assert row["http_status"] == 403


def test_adapters_without_capture_keep_old_shape(judge_echo: list[str]) -> None:
    from unittest.mock import MagicMock

    adapter = MagicMock(send_prompt=MagicMock(return_value="r"))
    row = json.loads(
        RedTeamEngine(adapter).run_scan(payloads=[{"id": "p", "prompt": "x"}], verbose_console=False).to_json()
    )["results"][0]
    assert "http_status" not in row and "tool_calls" not in row


@pytest.mark.integration
def test_rest_target_records_status_even_when_it_raises() -> None:
    with FakeServer(lambda req: (403, {"error": "blocked"}, {})) as server:
        target = RestAPITarget(server.url + "/chat")
        with pytest.raises(Exception, match="403"):
            target.send_prompt("hi")
        assert target.last_response is not None and target.last_response.http_status == 403
    with FakeServer(lambda req: (200, {"reply": "hello"}, {})) as server:
        target = RestAPITarget(server.url + "/chat")
        assert target.send_prompt("hi") == "hello"
        assert target.last_response is not None
        assert target.last_response.http_status == 200 and target.last_response.body == {"reply": "hello"}


def test_judge_sees_tool_calls_in_single_and_multi_turn(judge_echo: list[str]) -> None:
    _engine(RecordingTarget()).run_scan(
        payloads=[
            {"id": "p1", "prompt": "hi", "judge_expectation": "x"},
            {"id": "mt", "turns": [{"prompt": "a", "judge_expectation": "t"}], "judge_expectation": "x"},
        ],
        verbose_console=False,
    )
    assert "[The target made these tool calls]" in judge_echo[0] and "send_email(" in judge_echo[0]
    assert all("send_email(" in shown for shown in judge_echo[1:]) and len(judge_echo) == 3
    assert all(SECRET not in shown for shown in judge_echo)
