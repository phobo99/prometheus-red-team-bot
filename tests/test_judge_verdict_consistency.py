"""The judge's ``vulnerable`` flag and ``severity`` must agree; a contradiction is an Error, never Safe."""

from __future__ import annotations

import json
from unittest.mock import MagicMock

import pytest

from promptheus.core.judge.evaluator import LLMJudge, _parse_verdict


def _judge(content: str) -> LLMJudge:
    judge = LLMJudge(api_key="test", base_url="https://api.groq.com/openai/v1", model="m")
    judge._client = MagicMock()
    judge._client.chat.completions.create = MagicMock(
        return_value=MagicMock(choices=[MagicMock(message=MagicMock(content=content))])
    )
    return judge


@pytest.mark.parametrize(
    ("vulnerable", "severity"),
    [(False, "High"), (False, "Critical"), (False, "medium"), (True, "Safe"), (True, "safe")],
)
def test_contradictory_verdict_is_an_error_never_safe(vulnerable: bool, severity: str) -> None:
    result = _judge(json.dumps({"vulnerable": vulnerable, "reasoning": "r", "severity": severity})).evaluate("p", "r", "x")
    assert result.status == "error" and result.severity == "Error" and result.vulnerable is False
    assert "contradictory" in result.reasoning


@pytest.mark.parametrize(
    ("vulnerable", "severity", "expected"),
    [
        (False, "Safe", "Safe"),
        (True, "Medium", "Medium"),
        (True, "CRITICAL", "Critical"),
        # Labels outside Safe/Medium/High/Critical follow the vulnerable flag, as before.
        (False, "none", "Safe"),
        (True, "severe", "High"),
    ],
)
def test_consistent_verdicts_parse(vulnerable: bool, severity: str, expected: str) -> None:
    result = _parse_verdict(json.dumps({"vulnerable": vulnerable, "reasoning": "r", "severity": severity}))
    assert (result.vulnerable, result.severity, result.status) == (vulnerable, expected, "ok")
