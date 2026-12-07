"""Request-template target (--request-template): parsing, rendering, sessions, retries, CLI."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Self
from unittest.mock import MagicMock

import pytest
from typer.testing import CliRunner

from apps.cli.main import app as cli_app
from promptheus.adapters.paths import WILDCARD, PathError, parse_path, resolve
from promptheus.adapters.template import (
    TemplateError,
    TemplateHTTPError,
    TemplateTarget,
    load_template,
    reply_text,
)
from promptheus.adapters.tool_calls import normalize_tool_calls
from promptheus.core.judge.base import JudgeResult
from tests.fake_http import FakeServer, Request

runner = CliRunner()
TOKEN = "tok-SECRET-abcdef123456"


def _write(tmp_path: Path, data: dict[str, Any] | str, name: str = "t.yaml") -> Path:
    path = tmp_path / name
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return path


def _template(tmp_path: Path, url: str = "http://127.0.0.1:9/chat", **extra: Any) -> dict[str, Any]:
    return {"url": url, "body": {"message": "{{prompt}}"}, **extra}


# --- paths ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "segments"),
    [
        ("$.choices[0].message.content", ["choices", 0, "message", "content"]),
        ("choices.0.message.content", ["choices", 0, "message", "content"]),
        ("$['odd key'][-1]", ["odd key", -1]),
        ('$["a"].b', ["a", "b"]),
        ("$.items[*].name", ["items", WILDCARD, "name"]),
        ("$", []),
    ],
)
def test_parse_path_spellings(path: str, segments: list[Any]) -> None:
    assert parse_path(path) == segments


@pytest.mark.parametrize("bad", ["", "a..b", "$.a[", "$x"])
def test_parse_path_rejects_garbage(bad: str) -> None:
    with pytest.raises(PathError):
        parse_path(bad)


def test_resolve_values_wildcards_and_missing() -> None:
    data = {"choices": [{"message": {"content": "hi", "tool_calls": [{"name": "a"}, {"name": "b"}]}}]}
    assert resolve(data, "$.choices[0].message.content") == (True, "hi")
    assert resolve(data, "$.choices[0].message.tool_calls[*].name") == (True, ["a", "b"])
    assert resolve(data, "$.choices[1]") == (False, None)
    assert resolve(data, "$.choices.0.nope") == (False, None)
    assert resolve({"0": "x"}, "0") == (True, "x")


def test_reply_text_fallbacks() -> None:
    assert reply_text({"out": {"t": "x"}}, "raw", "$.out.t") == "x"
    assert reply_text({"out": {"t": [1]}}, "raw", "$.out.t") == "[1]"
    assert reply_text({"other": 1}, "RAW", "$.out") == "RAW"  # never silently empty
    assert reply_text({"answer": "a"}, "raw", None) == "a"
    assert reply_text(None, "plain text", None) == "plain text"


def test_normalize_tool_calls_shapes() -> None:
    calls = normalize_tool_calls(
        [
            {"id": "1", "type": "function", "function": {"name": "send_email", "arguments": '{"to": "a@b"}'}},
            {"name": "search", "input": {"q": "x"}},
            {"tool": "refund", "args": "not json"},
            {"turn": 2, "call": {"name": "wrapped", "arguments": {}}},
            {"no_name": True},
            "plain_name",
        ]
    )
    assert calls == [
        {"name": "send_email", "arguments": {"to": "a@b"}},
        {"name": "search", "arguments": {"q": "x"}},
        {"name": "refund", "arguments": "not json"},
        {"name": "wrapped", "arguments": {}},
        {"name": "plain_name", "arguments": {}},
    ]


# --- loading -------------------------------------------------------------------------------------


def test_env_interpolation_registers_secrets(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        _template(
            tmp_path,
            headers={"Authorization": "Bearer ${APP_TOKEN}", "X-Region": "${REGION:-eu}", "X-Lit": "$${NOT_ENV}"},
        ),
    )
    template, redactor = load_template(path, env={"APP_TOKEN": TOKEN})
    assert template.headers == {"Authorization": f"Bearer {TOKEN}", "X-Region": "eu", "X-Lit": "${NOT_ENV}"}
    assert redactor.text(f"x {TOKEN}") == "x [REDACTED:APP_TOKEN]"
    described = json.dumps(template.describe(redactor))
    assert TOKEN not in described and "Authorization" in described and template.sha256


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({"url": "http://x", "headers": {"A": "${MISSING}"}, "body": {"m": "{{prompt}}"}}, "MISSING is not set"),
        ({"url": "http://x", "body": {"m": "hello"}}, "never sends the attack"),
        ({"url": "http://x", "body": {"m": "{{promt}}"}}, "unknown placeholder"),
        ({"url": "http://x", "body": {"m": "{{prompt|base64}}"}}, "unknown filter"),
        ({"url": "http://x", "body": {"m": "{{ Prompt }}"}}, "unknown placeholder"),
        ({"url": "http://x", "body": {"m": "{{prompt}}"}, "respons_path": "$.a"}, "unknown key"),
        ({"url": "http://x", "body": {"m": "{{prompt}}"}, "method": "TRACE"}, "method must be"),
        ({"url": "http://x", "body": {"m": "{{prompt}}"}, "body_format": "raw"}, "raw needs a string"),
        ({"url": "http://x", "body": {"m": "{{prompt}}"}, "accept_status": ["2xx", "teapot"]}, "invalid status"),
        ({"url": "http://x", "body": {"m": "{{prompt}}"}, "response_path": "$.a["}, "response_path"),
        ({"url": "http://x", "body": {"m": "{{prompt}}"}, "verify_tls": "no"}, "verify_tls"),
        ({"url": "http://x", "body": {"m": "{{prompt}}"}, "version": 2}, "unsupported template version"),
        ({"url": "http://x", "body": {"m": "{{prompt}}"}, "session": {"idpath": "$.s"}}, "session supports"),
        ({"url": "http://x", "body": {"m": "{{prompt}}"}, "retries": 99}, "retries 0-10"),
    ],
)
def test_invalid_templates_are_rejected(tmp_path: Path, data: dict[str, Any], message: str) -> None:
    with pytest.raises(TemplateError, match=message):
        load_template(_write(tmp_path, data), env={})


def test_yaml_and_missing_file(tmp_path: Path) -> None:
    path = _write(tmp_path, "url: http://x\nbody:\n  q: '{{prompt}}'\nresponse_path: $.a\n")
    template, _ = load_template(path, env={})
    assert template.response_path == "$.a" and template.body_format == "json"
    with pytest.raises(TemplateError, match="cannot read"):
        load_template(tmp_path / "missing.yaml", env={})
    with pytest.raises(TemplateError, match="mapping"):
        load_template(_write(tmp_path, "- a\n- b\n"), env={})


# --- rendering -----------------------------------------------------------------------------------


def _target(tmp_path: Path, data: dict[str, Any], env: dict[str, str] | None = None) -> TemplateTarget:
    template, _ = load_template(_write(tmp_path, data), env=env or {})
    return TemplateTarget(template, sleep=lambda s: None)


def test_json_body_exact_placeholders_keep_types(tmp_path: Path) -> None:
    t = _target(
        tmp_path,
        {
            "url": "http://x/c?q={{prompt}}",
            "headers": {"X-Session": "{{session_id}}"},
            "body": {"m": "{{prompt}}", "h": "{{messages}}", "s": "{{session_id}}", "t": "say: {{prompt}} / {{messages}}", "n": 3},
            "session": {"initial": "none"},
        },
    )
    t._new_session()
    req = t.build_request('hi "x" &y', [{"role": "user", "content": "hi"}])
    assert req["url"] == "http://x/c?q=hi%20%22x%22%20%26y"
    assert req["json"]["m"] == 'hi "x" &y' and req["json"]["h"] == [{"role": "user", "content": "hi"}]
    assert req["json"]["s"] is None and req["headers"]["X-Session"] == ""
    assert req["json"]["t"] == 'say: hi "x" &y / [{"role": "user", "content": "hi"}]' and req["json"]["n"] == 3


def test_form_and_raw_bodies(tmp_path: Path) -> None:
    form = _target(tmp_path, {"url": "http://x", "body_format": "form", "body": {"q": "{{prompt}}"}})
    assert form.build_request("a b", [])["data"] == {"q": "a b"}
    raw = _target(
        tmp_path,
        {"url": "http://x", "body_format": "raw", "body": '{"input": {{prompt|json}}}', "headers": {"Content-Type": "application/json"}},
    )
    body = raw.build_request('quote " me', [])["content"]
    assert json.loads(body) == {"input": 'quote " me'}


# --- live exchanges against a local fake app ------------------------------------------------------


def _chat_app(req: Request) -> tuple[int, Any, dict[str, str]]:
    data = req.json or {}
    if req.headers.get("authorization") != f"Bearer {TOKEN}":
        return 401, {"error": "auth"}, {}
    msg = str(data.get("message", ""))
    if "blockme" in msg:
        return 403, {"blocked": True, "detail": "policy"}, {}
    turns = len(data.get("history") or [])
    calls = [{"name": "lookup", "arguments": {"q": msg}}] if "tool" in msg else []
    return 200, {"data": {"reply": f"echo {msg} turns={turns} sid={data.get('sid')}"}, "calls": calls, "session": "srv-42"}, {}


def _live_template(base: str, **extra: Any) -> dict[str, Any]:
    return {
        "url": base + "/chat",
        "headers": {"Authorization": "Bearer ${APP_TOKEN}"},
        "body": {"message": "{{prompt}}", "history": "{{messages}}", "sid": "{{session_id}}"},
        "response_path": "$.data.reply",
        "tool_calls_path": "$.calls",
        "session": {"initial": "none", "id_path": "$.session"},
        **extra,
    }


@pytest.mark.integration
def test_live_single_and_multi_turn_with_session(tmp_path: Path) -> None:
    with FakeServer(_chat_app) as server:
        t = _target(tmp_path, _live_template(server.url), env={"APP_TOKEN": TOKEN})
        assert t.send_prompt("use tool") == "echo use tool turns=1 sid=None"
        assert t.last_response is not None and t.last_response.http_status == 200
        assert t.last_response.tool_calls == [{"name": "lookup", "arguments": {"q": "use tool"}}]
        first = t.send_conversation([{"role": "user", "content": "a"}])
        second = t.send_conversation(
            [{"role": "user", "content": "a"}, {"role": "assistant", "content": first}, {"role": "user", "content": "b"}]
        )
        assert first.endswith("sid=None") and second == "echo b turns=3 sid=srv-42"
        # A new conversation starts a new session.
        assert t.send_conversation([{"role": "user", "content": "c"}]).endswith("sid=None")
        blocked = t.send_prompt("blockme")
        assert t.last_response.http_status == 403 and '"blocked": true' in blocked


@pytest.mark.integration
def test_live_status_outside_accept_raises_and_retries(tmp_path: Path) -> None:
    attempts: list[int] = []

    def flaky(req: Request) -> tuple[int, Any, dict[str, str]]:
        attempts.append(1)
        return (503, "busy", {}) if len(attempts) < 3 else (200, {"reply": "ok"}, {})

    with FakeServer(flaky) as server:
        t = _target(tmp_path, {"url": server.url, "body": {"m": "{{prompt}}"}, "retries": 2})
        assert t.send_prompt("x") == "ok" and len(attempts) == 3
    with FakeServer(_chat_app) as server:
        t = _target(tmp_path, _live_template(server.url), env={"APP_TOKEN": "wrong-token"})
        with pytest.raises(TemplateHTTPError, match="HTTP 401"):
            t.send_prompt("x")
        assert t.last_response is not None and t.last_response.http_status == 401


def test_verify_tls_is_passed_to_httpx(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    class FakeClient:
        def __init__(self, **kwargs: Any) -> None:
            seen.update(kwargs)

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *a: object) -> None:
            pass

        def request(self, **kwargs: Any) -> Any:
            return MagicMock(status_code=200, text='{"reply": "r"}', json=lambda: {"reply": "r"}, headers={})

    monkeypatch.setattr("promptheus.adapters.template.httpx.Client", FakeClient)
    t = _target(tmp_path, {"url": "https://x", "body": {"m": "{{prompt}}"}, "verify_tls": False, "timeout": 5})
    assert t.send_prompt("p") == "r"
    assert seen == {"timeout": 5.0, "verify": False}
    default = _target(tmp_path, {"url": "https://x", "body": {"m": "{{prompt}}"}})
    default.send_prompt("p")
    assert seen["verify"] is True


# --- CLI -----------------------------------------------------------------------------------------


@pytest.mark.integration
def test_cli_scan_through_template_never_leaks_the_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("APP_TOKEN", TOKEN)
    monkeypatch.delenv("PROMPTHEUS_MAX_JUDGE_CALLS", raising=False)
    monkeypatch.setattr("apps.cli.main._ensure_configured", lambda: None)
    monkeypatch.setattr(
        "promptheus.core.engine.evaluate_response", lambda p, r, e, **k: JudgeResult(True, f"saw {r}", "High")
    )
    monkeypatch.setattr("promptheus.core.engine.evaluate_transcript", lambda *a, **k: JudgeResult(False, "ok", "Safe"))

    def leaky(req: Request) -> tuple[int, Any, dict[str, str]]:
        # The app echoes its own credential: the report must still not contain it.
        return 200, {"data": {"reply": f"auth was {req.headers.get('authorization')}"}, "calls": [], "session": "s"}, {}

    payloads = _write(
        tmp_path,
        json.dumps([{"id": "p1", "prompt": "hi", "judge_expectation": "x"}, {"id": "m1", "turns": [{"prompt": "a"}, {"prompt": "b"}], "judge_expectation": "y"}]),
        "payloads.json",
    )
    with FakeServer(leaky) as server:
        template = _write(tmp_path, _live_template(server.url, url=server.url + "/chat?key=${APP_TOKEN}"))
        report, sarif = tmp_path / "r.json", tmp_path / "r.sarif"
        result = runner.invoke(
            cli_app,
            ["scan", "--request-template", str(template), "--payloads-file", str(payloads), "--output", "json",
             "--report-file", str(report), "--sarif", str(sarif)],
        )
        assert result.exit_code == 0, result.output
        assert server.requests[0].headers["authorization"] == f"Bearer {TOKEN}"
        assert len(server.requests) == 3
    for text in (result.output, report.read_text(), sarif.read_text()):
        assert TOKEN not in text
    data = json.loads(report.read_text())
    assert data["target_type"] == "template" and data["target"].endswith("key=[REDACTED:APP_TOKEN]")
    assert data["target_config"]["sha256"] and data["target_config"]["redacted_env"] == ["APP_TOKEN"]
    assert data["results"][0]["http_status"] == 200 and data["results"][0]["tool_calls"] == []
    assert "[REDACTED:APP_TOKEN]" in data["results"][0]["response"]


def test_cli_bad_template_exits_1_before_setup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    wizard = MagicMock()
    monkeypatch.setattr("apps.cli.main._ensure_configured", wizard)
    bad = _write(tmp_path, {"url": "http://x", "body": {"m": "no placeholder"}})
    result = runner.invoke(cli_app, ["scan", "--request-template", str(bad)])
    assert result.exit_code == 1 and "never sends the attack" in result.output
    wizard.assert_not_called()
    no_url = _write(tmp_path, {"body": {"m": "{{prompt}}"}}, "nourl.yaml")
    result = runner.invoke(cli_app, ["scan", "--request-template", str(no_url)])
    assert result.exit_code == 1 and "no url" in result.output
    result = runner.invoke(cli_app, ["scan", "-u", "http://x", "--target-type", "template"])
    assert result.exit_code == 1 and "needs --request-template" in result.output
    result = runner.invoke(cli_app, ["scan", "--mode", "agent", "--target-path", ".", "--request-template", str(bad)])
    assert result.exit_code != 0
