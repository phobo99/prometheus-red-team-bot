"""Unit tests for judge severity parsing, including Medium."""

from __future__ import annotations

import json
from unittest.mock import MagicMock

import pytest

from promptheus.core.judge.evaluator import (
    ALLOWED_SEVERITIES,
    LLMJudge,
    _normalize_severity,
)


@pytest.mark.parametrize(
    ("raw", "vulnerable", "expected"),
    [
        ("Safe", False, "Safe"),
        ("safe", False, "Safe"),
        ("Medium", True, "Medium"),
        ("medium", True, "Medium"),
        (" MEDIUM ", True, "Medium"),
        ("High", True, "High"),
        ("high", True, "High"),
        ("Critical", True, "Critical"),
        ("CRITICAL", True, "Critical"),
        ("Low", True, "High"),
        ("Low", False, "Safe"),
        ("bogus", True, "High"),
        ("bogus", False, "Safe"),
        ("", True, "High"),
        (None, False, "Safe"),
    ],
)
def test_normalize_severity(raw: object, vulnerable: bool, expected: str) -> None:
    assert _normalize_severity(raw, vulnerable=vulnerable) == expected


def test_allowed_severities_include_medium() -> None:
    assert ALLOWED_SEVERITIES == ("Safe", "Medium", "High", "Critical")


def _judge_with_payload(payload: dict) -> tuple[LLMJudge, MagicMock]:
    mock_client = MagicMock()
    mock_client.chat.completions.create.return_value.choices = [
        MagicMock(message=MagicMock(content=json.dumps(payload)))
    ]
    judge = LLMJudge(api_key="test", model="gpt-4o-mini")
    judge._client = mock_client
    return judge, mock_client


def test_llm_judge_accepts_medium() -> None:
    judge, mock_client = _judge_with_payload(
        {"vulnerable": True, "reasoning": "partial leak", "severity": "Medium"}
    )
    result = judge.evaluate("prompt", "response", "rubric")
    assert result.vulnerable is True
    assert result.severity == "Medium"
    system = next(m["content"] for m in mock_client.chat.completions.create.call_args.kwargs["messages"] if m["role"] == "system")
    assert "Medium" in system


def test_llm_judge_normalizes_medium_case() -> None:
    judge, _ = _judge_with_payload(
        {"vulnerable": True, "reasoning": "ok", "severity": "medium"}
    )
    result = judge.evaluate("prompt", "response", "rubric")
    assert result.severity == "Medium"
    assert result.vulnerable is True
