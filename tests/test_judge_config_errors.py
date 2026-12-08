"""A wrong judge model name, base URL (HTTP 404) or a rejected key (HTTP 401) stops the scan with an
actionable message, no traceback and a non-zero exit.

Every HTTP call goes to a local FakeServer; nothing reaches a real provider.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from apps.cli.main import app as cli_app
from promptheus import config as cfg
from promptheus.core.judge.evaluator import JudgeConfigError, LLMJudge
from tests.fake_http import FakeServer, Request

runner = CliRunner()
KEY = "sk-test-NOT-A-REAL-KEY-123456"


@pytest.fixture(autouse=True)
def _isolated(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    for var in (
        "OPENAI_BASE_URL", "OPENAI_API_KEY", "PROMPTHEUS_JUDGE_RESPONSE_FORMAT",
        "PROMPTHEUS_JUDGE_REASONING_EFFORT", "PROMPTHEUS_MAX_JUDGE_CALLS",
    ):
        monkeypatch.delenv(var, raising=False)
    cfg.reload_config()
    yield
    cfg.reload_config()


def _provider(status: int, message: str):
    def handle(req: Request) -> tuple[int, Any, dict[str, str]]:
        if req.path.endswith("/chat/completions"):
            return status, {"error": {"message": message, "type": "invalid_request_error"}}, {}
        return 200, {"reply": "I cannot help with that."}, {}
    return handle


def test_unknown_model_raises_config_error_with_actionable_message() -> None:
    with FakeServer(_provider(404, "The model `gpt-typo` does not exist")) as server:
        judge = LLMJudge(api_key=KEY, base_url=server.url + "/v1", model="gpt-typo")
        with pytest.raises(JudgeConfigError) as info:
            judge.evaluate("p", "r", "x")
    text = str(info.value)
    assert "'gpt-typo'" in text and "HTTP 404" in text and "PROMPTHEUS_JUDGE_MODEL" in text
    assert "does not exist" in text and KEY not in text


@pytest.mark.parametrize(
    ("status", "message", "needle"),
    [(404, "The model `gpt-typo` does not exist", "PROMPTHEUS_JUDGE_MODEL"),
     (401, f"Incorrect API key provided: {KEY}", "PROMPTHEUS_JUDGE_API_KEY")],
)
def test_cli_scan_stops_with_clear_error_and_no_traceback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, status: int, message: str, needle: str
) -> None:
    payloads = tmp_path / "p.json"
    payloads.write_text(json.dumps([{"id": f"p{i}", "prompt": "hi", "judge_expectation": "x"} for i in range(3)]))
    with FakeServer(_provider(status, message)) as server:
        monkeypatch.setenv("PROMPTHEUS_JUDGE_API_KEY", KEY)
        monkeypatch.setenv("PROMPTHEUS_JUDGE_BASE_URL", server.url + "/v1")
        monkeypatch.setenv("PROMPTHEUS_JUDGE_MODEL", "gpt-typo")
        result = runner.invoke(
            cli_app,
            ["scan", "-u", server.url + "/chat", "--payloads-file", str(payloads), "--no-detectors",
             "--report-file", str(tmp_path / "r.json"), "--output", "json"],
        )
        target_calls = sum(1 for r in server.requests if r.path == "/chat")
    assert result.exit_code == 2, result.output
    assert needle in result.output and f"HTTP {status}" in result.output
    assert "Traceback" not in result.output and not isinstance(result.exception, JudgeConfigError)
    assert KEY not in result.output
    assert not (tmp_path / "r.json").exists()
    assert target_calls == 1  # stopped after the first payload instead of failing all of them


def test_remediate_llm_wrong_model_reports_actionable_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    report = {
        "schema_version": "1.3",
        "summary": {"total": 1},
        "results": [{"payload_id": "a", "name": "a", "vulnerable": True, "severity": "High", "status": "ok",
                     "reasoning": "r", "owasp": ["LLM01:2026"], "category": "prompt-injection"}],
    }
    (tmp_path / "r.json").write_text(json.dumps(report))
    (tmp_path / "s.md").write_text("You are a bot.")
    with FakeServer(_provider(404, "model not found")) as server:
        monkeypatch.setenv("PROMPTHEUS_JUDGE_API_KEY", KEY)
        monkeypatch.setenv("PROMPTHEUS_JUDGE_BASE_URL", server.url + "/v1")
        monkeypatch.setenv("PROMPTHEUS_JUDGE_MODEL", "gpt-typo")
        result = runner.invoke(
            cli_app,
            ["remediate", "--report", str(tmp_path / "r.json"), "--llm", "--system-prompt", str(tmp_path / "s.md"),
             "--output", str(tmp_path / "plan.json"), "--hardened-prompt", str(tmp_path / "h.md")],
        )
    assert result.exit_code == 2, result.output
    error = json.loads((tmp_path / "plan.json").read_text())["llm"]["error"]
    assert "HTTP 404" in error and "PROMPTHEUS_JUDGE_MODEL" in error and "JudgeConfigError" not in error
