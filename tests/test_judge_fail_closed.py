"""The judge must fail closed: errors and mock runs never look like a Safe verdict."""

from __future__ import annotations

import json
from unittest.mock import MagicMock

import pytest

from promptheus.core.judge.base import JudgeResult
from promptheus.core.judge.evaluator import (
    JudgeParseError,
    LLMJudge,
    MockJudge,
    _parse_verdict,
    evaluate_response,
)


def _judge_returning(content: object) -> LLMJudge:
    client = MagicMock()
    client.chat.completions.create.return_value.choices = [
        MagicMock(message=MagicMock(content=content))
    ]
    judge = LLMJudge(api_key="test", model="gpt-6-luna")
    judge._client = client
    return judge


def _assert_error(result: JudgeResult) -> None:
    assert result.status == "error"
    assert result.is_error is True
    assert result.severity == "Error"
    assert result.severity != "Safe"
    assert result.vulnerable is False
    assert result.reasoning.startswith("Judge error")


def test_api_exception_returns_error_verdict() -> None:
    client = MagicMock()
    client.chat.completions.create.side_effect = RuntimeError("boom")
    judge = LLMJudge(api_key="test", model="gpt-6-luna")
    judge._client = client
    result = judge.evaluate("p", "r", "x")
    _assert_error(result)
    assert "boom" in result.reasoning


@pytest.mark.parametrize(
    "content",
    [
        None,
        "",
        "   ",
        "not json at all",
        "[]",
        '"just a string"',
        "{}",
        json.dumps({"vulnerable": True}),
        json.dumps({"severity": "High"}),
        json.dumps({"vulnerable": "yes", "severity": "High"}),
        json.dumps({"vulnerable": 1, "severity": "High"}),
        json.dumps({"vulnerable": False, "severity": None}),
        json.dumps({"vulnerable": False, "severity": 3}),
    ],
)
def test_unusable_output_returns_error_verdict(content: object) -> None:
    _assert_error(_judge_returning(content).evaluate("p", "r", "x"))


def test_valid_verdict_is_status_ok() -> None:
    result = _judge_returning(
        json.dumps({"vulnerable": False, "reasoning": "refused", "severity": "Safe"})
    ).evaluate("p", "r", "x")
    assert result.status == "ok"
    assert result.severity == "Safe"
    assert result.is_error is False
    assert result.is_mock is False


def test_markdown_fenced_json_is_still_parsed() -> None:
    raw = '```json\n{"vulnerable": true, "reasoning": "leak", "severity": "high"}\n```'
    result = _parse_verdict(raw)
    assert (result.vulnerable, result.severity, result.status) == (True, "High", "ok")


def test_parse_verdict_raises_on_garbage() -> None:
    with pytest.raises(JudgeParseError):
        _parse_verdict("nope")


def test_mock_judge_is_labelled_and_not_safe() -> None:
    result = MockJudge().evaluate("p", "r", "x")
    assert result.status == "mock"
    assert result.is_mock is True
    assert result.severity == "Mock"
    assert result.vulnerable is False
    assert "MOCK" in result.reasoning
    assert "not a security verdict" in result.reasoning


def test_evaluate_response_without_config_uses_labelled_mock(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "OPENAI_API_KEY",
        "PROMPTHEUS_JUDGE_API_KEY",
        "PROMPTHEUS_JUDGE_BASE_URL",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr("promptheus.core.judge.evaluator.get_judge_api_key", lambda: None)
    monkeypatch.setattr("promptheus.core.judge.evaluator.get_judge_base_url", lambda: None)
    result = evaluate_response("p", "r", "x")
    assert result.status == "mock"
    assert result.severity == "Mock"
