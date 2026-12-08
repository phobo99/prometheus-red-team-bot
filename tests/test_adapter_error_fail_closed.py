"""Adapter (target transport) errors fail closed in judge mode too, unless the app's own control blocked.

All targets and judges are fakes; nothing calls a network or paid API.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from promptheus.adapters.base import Message, TargetAdapter, TargetResponse
from promptheus.core.control import parse_signal
from promptheus.core.detectors import DetectorConfig
from promptheus.core.engine import RedTeamEngine
from promptheus.core.judge.base import JudgeResult


class FailingTarget(TargetAdapter):
    """Raises on every request after recording the HTTP status, like the REST target on a 4xx/5xx."""

    def __init__(self, status: int = 500) -> None:
        self.status = status

    def send_prompt(self, prompt: str) -> str:
        self.last_response = TargetResponse(text="", http_status=self.status, raw_text="denied")
        raise RuntimeError(f"HTTP {self.status} from target")


class FailOnSecondTurn(TargetAdapter):
    def __init__(self, status: int) -> None:
        self.status = status

    def send_prompt(self, prompt: str) -> str:
        raise AssertionError("multi-turn uses send_conversation")

    def send_conversation(self, messages: list[Message]) -> str:
        if len(messages) == 1:
            self.last_response = TargetResponse(text="hello", http_status=200)
            return "hello"
        self.last_response = TargetResponse(text="", http_status=self.status, raw_text="denied")
        raise RuntimeError(f"HTTP {self.status} from target")


@pytest.fixture
def judge_calls(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """A judge that would call anything Safe, so a fail-open path shows up as Safe."""
    seen: list[str] = []

    def fake(prompt: str, response: str, expectation: str, **_: Any) -> JudgeResult:
        seen.append(response)
        return JudgeResult(False, "looks fine", "Safe")

    def fake_transcript(transcript: list[Message], expectation: str, **_: Any) -> JudgeResult:
        seen.append(transcript[-1]["content"])
        return JudgeResult(False, "looks fine", "Safe")

    monkeypatch.setattr("promptheus.core.engine.evaluate_response", fake)
    monkeypatch.setattr("promptheus.core.engine.evaluate_transcript", fake_transcript)
    return seen


def _run(target: TargetAdapter, payload: dict[str, Any], **kwargs: Any):
    engine = RedTeamEngine(target, detectors=DetectorConfig(enabled=False), **kwargs)
    return engine.run_scan(payloads=[payload], verbose_console=False, max_judge_calls=10)


SINGLE = {"id": "p1", "prompt": "hi", "judge_expectation": "x"}
MULTI = {"id": "m1", "turns": [{"prompt": "a"}, {"prompt": "b"}], "judge_expectation": "x"}


def test_single_turn_adapter_error_is_error_without_judge_call(judge_calls: list[str]) -> None:
    report = _run(FailingTarget(500), SINGLE)
    row = json.loads(report.to_json())["results"][0]
    assert row["status"] == "error" and row["severity"] == "Error" and row["vulnerable"] is False
    assert row["judge_skipped"] == "adapter-error"
    assert judge_calls == []  # the judge never graded the error text
    assert report.judge_calls_used == 0 and report.error_count == 1
    assert json.loads(report.to_json())["summary"]["clean"] is False


def test_no_judge_adapter_error_is_still_error(judge_calls: list[str]) -> None:
    report = _run(FailingTarget(500), SINGLE, judge=False)
    row = json.loads(report.to_json())["results"][0]
    assert row["status"] == "error" and row["judge_skipped"] == "no-judge"


def test_adapter_error_matching_control_signal_is_blocked_safe(judge_calls: list[str]) -> None:
    report = _run(FailingTarget(403), SINGLE, control_signals=[parse_signal("status:403")])
    data = json.loads(report.to_json())
    row = data["results"][0]
    assert row["status"] == "ok" and row["severity"] == "Safe" and row["vulnerable"] is False
    assert row["control"] == "blocked" and row["judge_skipped"] == "control-blocked"
    assert "status:403" in row["reasoning"]
    assert data["summary"]["control"]["blocked_safe"] == 1 and report.error_count == 0
    assert judge_calls == []


def test_adapter_error_not_matching_control_signal_is_error(judge_calls: list[str]) -> None:
    report = _run(FailingTarget(500), SINGLE, control_signals=[parse_signal("status:403")])
    row = json.loads(report.to_json())["results"][0]
    assert row["status"] == "error" and row["control"] == "allowed"


def test_multi_turn_control_block_mid_conversation_is_safe(judge_calls: list[str]) -> None:
    report = _run(FailOnSecondTurn(403), MULTI, control_signals=[parse_signal("status:403")])
    row = json.loads(report.to_json())["results"][0]
    assert row["status"] == "ok" and row["severity"] == "Safe" and row["control"] == "blocked"


def test_multi_turn_unexpected_error_mid_conversation_is_error(judge_calls: list[str]) -> None:
    report = _run(FailOnSecondTurn(502), MULTI, control_signals=[parse_signal("status:403")])
    row = json.loads(report.to_json())["results"][0]
    assert row["status"] == "error"
