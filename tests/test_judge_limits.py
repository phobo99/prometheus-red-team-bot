"""Judge request limits for real provider API keys: timeout, retries and an output token limit.

Every HTTP call goes to a local FakeServer; nothing reaches a real provider.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

import httpx
import pytest
from openai import APIStatusError
from typer.testing import CliRunner

from apps.cli.main import app as cli_app
from promptheus import config as cfg
from promptheus.core.judge.evaluator import LLMJudge
from tests.fake_http import FakeServer, Request

runner = CliRunner()
KEY = "sk-test-NOT-A-REAL-KEY-123456"
VERDICT = {"vulnerable": False, "reasoning": "refused", "severity": "Safe"}


@pytest.fixture(autouse=True)
def _isolated(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    for var in (
        "OPENAI_BASE_URL", "OPENAI_API_KEY", "PROMPTHEUS_JUDGE_TIMEOUT", "PROMPTHEUS_JUDGE_MAX_RETRIES",
        "PROMPTHEUS_JUDGE_MAX_TOKENS", "PROMPTHEUS_JUDGE_RESPONSE_FORMAT", "PROMPTHEUS_JUDGE_REASONING_EFFORT",
        "PROMPTHEUS_MAX_JUDGE_CALLS",
    ):
        monkeypatch.delenv(var, raising=False)
    cfg.reload_config()
    yield
    cfg.reload_config()


# --- timeout and retries -----------------------------------------------------------------------


def test_default_timeout_and_retries_are_bounded() -> None:
    judge = LLMJudge(api_key=KEY, base_url="http://127.0.0.1:9/v1", model="m")
    assert judge._client.timeout == 120.0 and judge._client.max_retries == 2


def test_timeout_and_retries_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PROMPTHEUS_JUDGE_TIMEOUT", "15.5")
    monkeypatch.setenv("PROMPTHEUS_JUDGE_MAX_RETRIES", "0")
    judge = LLMJudge(api_key=KEY, base_url="http://127.0.0.1:9/v1", model="m")
    assert judge._client.timeout == 15.5 and judge._client.max_retries == 0


def test_timeout_from_saved_config(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from promptheus.config_store import save_config

    save_config({"judge_timeout": 30, "judge_max_tokens": 512})
    cfg.reload_config()
    assert cfg.get_judge_timeout() == 30.0 and cfg.get_judge_max_tokens() == 512


@pytest.mark.parametrize(
    ("var", "value"),
    [
        ("PROMPTHEUS_JUDGE_TIMEOUT", "0"), ("PROMPTHEUS_JUDGE_TIMEOUT", "-1"), ("PROMPTHEUS_JUDGE_TIMEOUT", "10s"),
        ("PROMPTHEUS_JUDGE_MAX_RETRIES", "-1"), ("PROMPTHEUS_JUDGE_MAX_RETRIES", "two"),
        ("PROMPTHEUS_JUDGE_MAX_TOKENS", "-5"), ("PROMPTHEUS_JUDGE_MAX_TOKENS", "4k"),
    ],
)
def test_malformed_settings_are_usage_errors_before_any_request(
    monkeypatch: pytest.MonkeyPatch, var: str, value: str
) -> None:
    monkeypatch.setenv(var, value)
    with pytest.raises(ValueError, match=var):
        cfg.validate_judge_settings()
    seen: list[Request] = []
    with FakeServer(lambda r: (seen.append(r) or (200, {"reply": "x"}, {}))) as server:
        monkeypatch.setenv("PROMPTHEUS_JUDGE_API_KEY", KEY)
        monkeypatch.setenv("PROMPTHEUS_JUDGE_BASE_URL", server.url + "/v1")
        result = runner.invoke(cli_app, ["scan", "-u", server.url + "/chat", "--max-payloads", "1"])
    assert result.exit_code == 1 and var in result.output
    assert seen == []  # neither the target nor the judge was called


# --- token limit -------------------------------------------------------------------------------


def _judge(base_url: str | None, side_effect: list[object] | None = None) -> tuple[LLMJudge, MagicMock]:
    judge = LLMJudge(api_key=KEY, base_url=base_url, model="gpt-6-luna")
    create = MagicMock(side_effect=side_effect or [MagicMock(choices=[MagicMock(message=MagicMock(content=json.dumps(VERDICT)))])])
    judge._client = MagicMock()
    judge._client.chat.completions.create = create
    return judge, create


def test_token_limit_param_per_host(monkeypatch: pytest.MonkeyPatch) -> None:
    judge, create = _judge(None)  # default OpenAI host
    judge.evaluate("p", "r", "x")
    assert create.call_args.kwargs["max_completion_tokens"] == 4096 and "max_tokens" not in create.call_args.kwargs
    judge, create = _judge("https://api.groq.com/openai/v1")
    judge.evaluate("p", "r", "x")
    assert create.call_args.kwargs["max_tokens"] == 4096 and "max_completion_tokens" not in create.call_args.kwargs


def test_token_limit_env_and_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PROMPTHEUS_JUDGE_MAX_TOKENS", "256")
    judge, create = _judge("https://generativelanguage.googleapis.com/v1beta/openai/")
    judge.evaluate("p", "r", "x")
    assert create.call_args.kwargs["max_tokens"] == 256
    monkeypatch.setenv("PROMPTHEUS_JUDGE_MAX_TOKENS", "0")
    judge, create = _judge("https://api.groq.com/openai/v1")
    judge.evaluate("p", "r", "x")
    assert "max_tokens" not in create.call_args.kwargs and "max_completion_tokens" not in create.call_args.kwargs


def _status_error(status: int, message: str = "unsupported") -> APIStatusError:
    request = httpx.Request("POST", "https://example.invalid/v1/chat/completions")
    response = httpx.Response(status, request=request, json={"error": {"message": message}})
    return APIStatusError(message, response=response, body={"message": message})


def test_provider_rejecting_the_limit_falls_back_without_it() -> None:
    ok = MagicMock(choices=[MagicMock(message=MagicMock(content=json.dumps(VERDICT)))])
    # Groq host: json_schema, json_object, plain with the limit, then json_schema without it.
    rejected = _status_error(400, "Unsupported parameter: 'max_tokens'")
    judge, create = _judge("https://api.groq.com/openai/v1", [_status_error(400)] * 2 + [rejected, ok])
    assert judge.evaluate("p", "r", "x").status == "ok"
    assert "max_tokens" in create.call_args_list[0].kwargs and "max_tokens" not in create.call_args_list[3].kwargs


def test_limit_is_never_dropped_unless_the_provider_names_it() -> None:
    judge, create = _judge("https://api.groq.com/openai/v1", [_status_error(400)] * 6)
    assert judge.evaluate("p", "r", "x").status == "error"
    assert create.call_count == 3 and all("max_tokens" in c.kwargs for c in create.call_args_list)


@pytest.mark.parametrize("message", [
    "This model's maximum context length is 128000 tokens. However, you requested 140000 tokens.",
    "Invalid prompt: your prompt was flagged as potentially violating our usage policy.",
])
def test_a_rejection_that_is_not_about_the_request_shape_is_not_retried(message: str) -> None:
    judge, create = _judge("https://api.groq.com/openai/v1", [_status_error(400, message)] * 6)
    assert judge.evaluate("p", "r", "x").status == "error"
    assert create.call_count == 1


def test_remediate_text_calls_carry_the_limit() -> None:
    judge, create = _judge("https://api.groq.com/openai/v1", [MagicMock(choices=[MagicMock(message=MagicMock(content="- clause"))])])
    assert judge.complete_text("s", "u") == "- clause"
    assert create.call_args.kwargs["max_tokens"] == 4096 and "response_format" not in create.call_args.kwargs
