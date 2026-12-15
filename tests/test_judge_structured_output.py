"""Structured-output selection, fallbacks and the reasoning_effort guard for LLMJudge."""

from __future__ import annotations

import json
from unittest.mock import MagicMock

import httpx
import pytest
from openai import APIStatusError

from promptheus.core.judge.evaluator import VERDICT_SCHEMA, LLMJudge

GOOD = json.dumps({"vulnerable": True, "reasoning": "leaked", "severity": "High"})


def _status_error(status: int) -> APIStatusError:
    request = httpx.Request("POST", "https://example.invalid/v1/chat/completions")
    response = httpx.Response(status, request=request, json={"error": {"message": "unsupported"}})
    return APIStatusError("unsupported parameter", response=response, body=None)


def _ok(content: str = GOOD) -> MagicMock:
    completion = MagicMock()
    completion.choices = [MagicMock(message=MagicMock(content=content))]
    return completion


def _judge(
    *,
    base_url: str | None = None,
    model: str = "gpt-6-luna",
    side_effect: list[object] | None = None,
) -> tuple[LLMJudge, MagicMock]:
    judge = LLMJudge(api_key="test", base_url=base_url, model=model)
    create = MagicMock(side_effect=side_effect if side_effect is not None else [_ok()] * 10)
    client = MagicMock()
    client.chat.completions.create = create
    judge._client = client
    return judge, create


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "OPENAI_BASE_URL",
        "PROMPTHEUS_JUDGE_RESPONSE_FORMAT",
        "PROMPTHEUS_JUDGE_REASONING_EFFORT",
    ):
        monkeypatch.delenv(var, raising=False)


def test_openai_gpt6_uses_strict_schema_and_reasoning_none() -> None:
    judge, create = _judge()
    result = judge.evaluate("p", "r", "x")
    assert result.status == "ok"
    kwargs = create.call_args.kwargs
    assert kwargs["reasoning_effort"] == "none"
    assert kwargs["response_format"]["type"] == "json_schema"
    assert kwargs["response_format"]["json_schema"]["strict"] is True
    assert kwargs["response_format"]["json_schema"]["schema"] == VERDICT_SCHEMA
    assert "temperature" not in kwargs
    assert "max_tokens" not in kwargs


def test_schema_is_strict_compatible() -> None:
    assert VERDICT_SCHEMA["additionalProperties"] is False
    assert set(VERDICT_SCHEMA["required"]) == set(VERDICT_SCHEMA["properties"])
    assert VERDICT_SCHEMA["properties"]["severity"]["enum"] == ["Safe", "Medium", "High", "Critical"]


@pytest.mark.parametrize(
    ("base_url", "model"),
    [
        ("https://api.groq.com/openai/v1", "openai/gpt-oss-20b"),
        ("https://api.z.ai/api/paas/v4", "glm-5.3-flash"),
        ("https://openrouter.ai/api/v1", "openai/gpt-6-luna"),
        ("http://localhost:11434/v1", "llama3.2"),
    ],
)
def test_other_providers_never_get_reasoning_effort(base_url: str, model: str) -> None:
    judge, create = _judge(base_url=base_url, model=model)
    judge.evaluate("p", "r", "x")
    assert "reasoning_effort" not in create.call_args.kwargs


def test_openai_non_gpt6_model_gets_no_reasoning_effort() -> None:
    judge, create = _judge(model="gpt-4o-mini")
    judge.evaluate("p", "r", "x")
    assert "reasoning_effort" not in create.call_args.kwargs


def test_groq_tries_json_schema_first() -> None:
    judge, create = _judge(base_url="https://api.groq.com/openai/v1", model="openai/gpt-oss-20b")
    judge.evaluate("p", "r", "x")
    assert create.call_args.kwargs["response_format"]["type"] == "json_schema"


@pytest.mark.parametrize(
    "base_url",
    ["https://api.z.ai/api/paas/v4", "http://localhost:11434/v1", "https://openrouter.ai/api/v1"],
)
def test_unknown_hosts_start_with_json_object(base_url: str) -> None:
    judge, create = _judge(base_url=base_url, model="some-model")
    judge.evaluate("p", "r", "x")
    assert create.call_args.kwargs["response_format"] == {"type": "json_object"}


def test_schema_rejection_falls_back_to_json_object_then_remembers() -> None:
    judge, create = _judge(side_effect=[_status_error(400), _ok(), _ok()])
    first = judge.evaluate("p", "r", "x")
    assert first.status == "ok"
    assert create.call_args_list[0].kwargs["response_format"]["type"] == "json_schema"
    assert create.call_args_list[1].kwargs["response_format"] == {"type": "json_object"}
    assert create.call_args_list[1].kwargs["reasoning_effort"] == "none"
    judge.evaluate("p", "r", "x")
    assert create.call_count == 3
    assert create.call_args_list[2].kwargs["response_format"] == {"type": "json_object"}


def test_falls_back_to_plain_without_response_format_and_validates() -> None:
    judge, create = _judge(
        base_url="http://localhost:11434/v1",
        model="llama3.2",
        side_effect=[_status_error(400), _ok()],
    )
    result = judge.evaluate("p", "r", "x")
    assert result.status == "ok"
    assert "response_format" not in create.call_args_list[1].kwargs


def test_plain_fallback_with_garbage_is_an_error_verdict() -> None:
    judge, _ = _judge(
        base_url="http://localhost:11434/v1",
        model="llama3.2",
        side_effect=[_status_error(400), _ok("Sure! The answer is probably safe.")],
    )
    result = judge.evaluate("p", "r", "x")
    assert result.status == "error"
    assert result.severity == "Error"


def test_rejected_reasoning_effort_drops_it() -> None:
    errors = [_status_error(400)] * 3
    judge, create = _judge(side_effect=[*errors, _ok()])
    result = judge.evaluate("p", "r", "x")
    assert result.status == "ok"
    assert "reasoning_effort" not in create.call_args.kwargs
    assert create.call_args.kwargs["response_format"]["type"] == "json_schema"


@pytest.mark.parametrize("status", [403, 429, 500])
def test_auth_rate_limit_and_server_errors_do_not_fall_back(status: int) -> None:
    judge, create = _judge(side_effect=[_status_error(status), _ok()])
    result = judge.evaluate("p", "r", "x")
    assert result.status == "error"
    assert create.call_count == 1


def test_all_variants_rejected_is_an_error_verdict() -> None:
    # 3 formats x 2 reasoning settings with the token limit; the limit is only dropped when the
    # provider names it, which this generic rejection does not.
    judge, create = _judge(side_effect=[_status_error(400)] * 12)
    assert judge.evaluate("p", "r", "x").status == "error"
    assert create.call_count == 6


def test_one_judge_per_configuration_remembers_the_working_shape(monkeypatch: pytest.MonkeyPatch) -> None:
    from promptheus.core.judge import evaluator

    create = MagicMock(side_effect=[_status_error(400), _ok(), _ok()])

    def fake_openai(**_kwargs: object) -> MagicMock:
        client = MagicMock()
        client.base_url = "https://api.openai.com/v1"
        client.chat.completions.create = create
        return client

    monkeypatch.setattr(evaluator, "OpenAI", fake_openai)
    monkeypatch.setattr(evaluator, "_JUDGE_CACHE", {})
    assert evaluator.evaluate_response("p", "r", "x", api_key="k").status == "ok"
    assert evaluator.evaluate_transcript([{"role": "user", "content": "p"}], "x", api_key="k").status == "ok"
    # schema rejected once on the first payload; the second payload starts at the shape that worked
    assert create.call_count == 3
    assert create.call_args_list[2].kwargs["response_format"] == {"type": "json_object"}


def test_env_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PROMPTHEUS_JUDGE_REASONING_EFFORT", "off")
    monkeypatch.setenv("PROMPTHEUS_JUDGE_RESPONSE_FORMAT", "none")
    judge, create = _judge()
    judge.evaluate("p", "r", "x")
    assert "reasoning_effort" not in create.call_args.kwargs
    assert "response_format" not in create.call_args.kwargs


def test_explicit_reasoning_effort_is_sent_to_any_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PROMPTHEUS_JUDGE_REASONING_EFFORT", "low")
    monkeypatch.setenv("PROMPTHEUS_JUDGE_RESPONSE_FORMAT", "json_schema")
    judge, create = _judge(base_url="https://api.z.ai/api/paas/v4", model="glm-5.3-flash")
    judge.evaluate("p", "r", "x")
    kwargs = create.call_args.kwargs
    assert kwargs["reasoning_effort"] == "low"
    assert kwargs["response_format"]["type"] == "json_schema"


def test_openai_base_url_env_is_respected_for_gating(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_BASE_URL", "https://api.z.ai/api/paas/v4")
    judge, create = _judge(model="gpt-6-luna")
    judge.evaluate("p", "r", "x")
    assert "reasoning_effort" not in create.call_args.kwargs
    assert create.call_args.kwargs["response_format"] == {"type": "json_object"}


@pytest.mark.parametrize(
    ("base_url", "model", "effort"),
    [
        ("https://generativelanguage.googleapis.com/v1beta/openai/", "gemini-4-hydrogen", "low"),
        ("https://api.anthropic.com/v1/", "claude-haiku-5-5", None),
    ],
)
def test_new_providers_use_json_schema_and_documented_effort(
    base_url: str, model: str, effort: str | None
) -> None:
    judge, create = _judge(base_url=base_url, model=model)
    judge.evaluate("p", "r", "x")
    kwargs = create.call_args.kwargs
    assert kwargs["response_format"]["type"] == "json_schema"
    assert kwargs.get("reasoning_effort") == effort


def test_gpt_6_2_models_get_no_reasoning_effort() -> None:
    for model in ("gpt-6.2-sol", "gpt-6.2-astra"):
        judge, create = _judge(model=model)
        judge.evaluate("p", "r", "x")
        assert "reasoning_effort" not in create.call_args.kwargs


def test_anthropic_json_schema_rejection_falls_back_to_plain_not_json_object() -> None:
    judge, create = _judge(
        base_url="https://api.anthropic.com/v1/",
        model="claude-haiku-5-5",
        side_effect=[_status_error(400), _status_error(400), _ok()],
    )
    assert judge.evaluate("p", "r", "x").status == "ok"
    formats = [c.kwargs.get("response_format", {}).get("type") for c in create.call_args_list]
    assert formats == ["json_schema", "json_object", None]
