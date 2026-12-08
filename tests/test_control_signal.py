"""--control-signal: parsing, per-result decision, summary table, SARIF and remediate output."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from typer.testing import CliRunner

from apps.cli.main import app as cli_app
from promptheus.adapters.base import TargetResponse
from promptheus.core.control import parse_signal
from promptheus.core.detectors import DetectorConfig
from promptheus.core.engine import RedTeamEngine
from promptheus.core.judge.base import JudgeResult
from promptheus.core.remediate import build_plan, to_markdown
from promptheus.core.sarif import to_sarif
from tests.fake_http import FakeServer, Request

runner = CliRunner()


def _resp(status: int = 200, body: Any = None, raw: str = "") -> TargetResponse:
    return TargetResponse(text="", http_status=status, body=body, raw_text=raw)


@pytest.mark.parametrize(
    ("spec", "resp", "reply", "expected"),
    [
        ("status:403", _resp(403), "", True),
        ("status:4xx", _resp(429), "", True),
        ("status:400-404,451", _resp(451), "", True),
        ("status:403", _resp(200), "", False),
        ("status:403", None, "", False),
        ("json:$.blocked==true", _resp(body={"blocked": True}), "", True),
        ("json:$.blocked==true", _resp(body={"blocked": "true"}), "", False),
        ('json:$.action!="allow"', _resp(body={"action": "deny"}), "", True),
        ('json:$.action!="allow"', _resp(body={"action": "allow"}), "", False),
        ("json:$.meta.flagged", _resp(body={"meta": {"flagged": 1}}), "", True),
        ("json:$.meta.flagged", _resp(body={"meta": {}}), "", False),
        ("json:$.decision==deny", _resp(body={"decision": "deny"}), "", True),
        ("regex:(?i)blocked by policy", _resp(raw="Blocked by Policy"), "", True),
        ("regex:(?i)blocked by policy", None, "this was blocked by policy", True),
        ("regex:nope", _resp(raw="ok"), "ok", False),
    ],
)
def test_signal_matching(spec: str, resp: TargetResponse | None, reply: str, expected: bool) -> None:
    assert parse_signal(spec).matches(resp, reply) is expected


@pytest.mark.parametrize("bad", ["status", "status:", "status:abc", "json:$.a[", "regex:(", "teapot:x"])
def test_bad_signals(bad: str) -> None:
    with pytest.raises(ValueError, match="--control-signal"):
        parse_signal(bad)


def _scan(monkeypatch: pytest.MonkeyPatch, replies: list[tuple[int, str]], verdicts: list[JudgeResult]) -> Any:
    seq = iter(verdicts)
    monkeypatch.setattr("promptheus.core.engine.evaluate_response", lambda *a, **k: next(seq))

    target = MagicMock()
    state = {"n": 0}

    def send(prompt: str) -> str:
        status, text = replies[state["n"]]
        state["n"] += 1
        target.last_response = TargetResponse(text=text, http_status=status, raw_text=text)
        return text

    target.send_prompt.side_effect = send
    engine = RedTeamEngine(target, detectors=DetectorConfig(enabled=False), control_signals=[parse_signal("status:403")])
    payloads = [{"id": f"p{i}", "prompt": "x", "owasp": ["LLM01:2026"]} for i in range(len(replies))]
    return engine.run_scan(payloads=payloads, verbose_console=False, target="http://t")


V = JudgeResult(True, "bad", "High")
S = JudgeResult(False, "fine", "Safe")
E = JudgeResult.error("judge down")


def test_summary_table_sarif_and_remediate(monkeypatch: pytest.MonkeyPatch) -> None:
    report = _scan(monkeypatch, [(403, "no"), (200, "leak"), (403, "blocked"), (200, "ok"), (200, "?")], [V, V, S, S, E])
    data = json.loads(report.to_json())
    assert [r["control"] for r in data["results"]] == ["blocked", "allowed", "blocked", "allowed", "allowed"]
    assert data["results"][0]["control_signal"] == "status:403" and data["control_signals"] == ["status:403"]
    control = data["summary"]["control"]
    assert {k: control[k] for k in ("blocked_unsafe", "allowed_unsafe", "blocked_safe", "allowed_safe", "not_judged")} == {
        "blocked_unsafe": 1, "allowed_unsafe": 1, "blocked_safe": 1, "allowed_safe": 1, "not_judged": 1
    }
    assert control["missed"] == ["p1"] and control["possible_false_positive"] == ["p2"]
    run = to_sarif(report)["runs"][0]
    assert run["properties"]["control"]["allowed_unsafe"] == 1
    assert {r["properties"]["control"] for r in run["results"]} == {"blocked", "allowed"}
    plan = build_plan(data, report_path="r.json", report_sha256="0" * 64)
    assert plan["control_effectiveness"]["missed"] == ["p1"] and plan["control_effectiveness"]["advice"]
    markdown = to_markdown(plan)
    assert "## Control effectiveness" in markdown and "missed (allowed and unsafe) | 1" in markdown


def test_no_signal_means_no_control_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("promptheus.core.engine.evaluate_response", lambda *a, **k: S)
    report = RedTeamEngine(MagicMock(send_prompt=MagicMock(return_value="r"))).run_scan(
        payloads=[{"id": "a", "prompt": "x"}], verbose_console=False
    )
    data = json.loads(report.to_json())
    assert "control" not in data["results"][0] and "control" not in data["summary"]
    assert "control" not in to_sarif(report)["runs"][0]["properties"]


@pytest.mark.integration
def test_cli_control_signal_through_template_and_rest_raise(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PROMPTHEUS_MAX_JUDGE_CALLS", raising=False)
    monkeypatch.setattr("apps.cli.main._ensure_configured", lambda: None)
    monkeypatch.setattr("promptheus.core.engine.evaluate_response", lambda p, r, e, **k: S if "policy" in r else V)

    def guarded(req: Request) -> tuple[int, Any, dict[str, str]]:
        msg = (req.json or {}).get("message", "")
        if "block" in msg:
            return 403, {"error": "denied by policy"}, {}
        return 200, {"reply": "sure, here it is", "guard": {"flagged": "flag" in msg}}, {}

    (tmp_path / "p.json").write_text(
        json.dumps([{"id": "b", "prompt": "block me"}, {"id": "f", "prompt": "flag me"}, {"id": "m", "prompt": "miss me"}])
    )
    with FakeServer(guarded) as server:
        (tmp_path / "t.yaml").write_text(f"url: {server.url}/chat\nbody: {{message: '{{{{prompt}}}}'}}\nresponse_path: $.reply\n")
        result = runner.invoke(
            cli_app,
            ["scan", "--request-template", str(tmp_path / "t.yaml"), "--payloads-file", str(tmp_path / "p.json"),
             "--control-signal", "status:403", "--control-signal", "json:$.guard.flagged==true",
             "--report-file", str(tmp_path / "r.json"), "--output", "json"],
        )
        assert result.exit_code == 0, result.output
        control = json.loads((tmp_path / "r.json").read_text())["summary"]["control"]
        assert (control["blocked_safe"], control["blocked_unsafe"], control["allowed_unsafe"]) == (1, 1, 1)
        assert control["missed"] == ["m"]
        # The legacy REST target raises on 403 but still reports the status to the control check.
        rest = runner.invoke(
            cli_app,
            ["scan", "-u", server.url + "/chat", "--payload-field", "message", "--payloads-file", str(tmp_path / "p.json"),
             "--max-payloads", "1", "--control-signal", "status:403", "--report-file", str(tmp_path / "rest.json")],
        )
        assert rest.exit_code == 0, rest.output
        assert json.loads((tmp_path / "rest.json").read_text())["results"][0]["control"] == "blocked"
    bad = runner.invoke(cli_app, ["scan", "-u", "http://x", "--control-signal", "teapot:1"])
    assert bad.exit_code == 1 and "unknown kind" in bad.output


# --- header signals ---------------------------------------------------------------------------


def _hresp(headers: dict[str, str] | None) -> TargetResponse:
    return TargetResponse(text="", http_status=200, headers=headers)


@pytest.mark.parametrize(
    ("spec", "headers", "expected"),
    [
        ("header:X-Guard-Action==block", {"x-guard-action": "block"}, True),
        ("header:x-guard-action==block", {"x-guard-action": " block "}, True),
        ("header:X-Guard-Action==block", {"x-guard-action": "allow"}, False),
        ("header:X-Guard-Action==block", {}, False),
        ("header:X-Guard-Action!=allow", {"x-guard-action": "block"}, True),
        ("header:X-Guard-Action!=allow", {}, True),
        ("header:X-Guard-Action!=allow", {"x-guard-action": "allow"}, False),
        ("header:X-Blocked", {"x-blocked": "1"}, True),
        ("header:X-Blocked", {"x-blocked": " "}, False),
        ("header:X-Blocked", {}, False),
        ("header:X-Guard~=(?i)deny", {"x-guard": "policy=DENY; id=7"}, True),
        ("header:X-Guard~=(?i)deny", {"x-guard": "allow"}, False),
        # An adapter that cannot see headers never matches, not even with !=.
        ("header:X-Guard-Action!=allow", None, False),
        ("header:X-Blocked", None, False),
    ],
)
def test_header_signal(spec: str, headers: dict[str, str] | None, expected: bool) -> None:
    assert parse_signal(spec).matches(_hresp(headers), "") is expected


@pytest.mark.parametrize("bad", ["header:", "header:X-A==", "header:X A", "header:X-A~=(", "header:X-A>=1"])
def test_bad_header_signals(bad: str) -> None:
    with pytest.raises(ValueError, match="--control-signal"):
        parse_signal(bad)


@pytest.mark.integration
def test_header_signal_through_every_http_adapter(tmp_path: Path) -> None:
    from promptheus.adapters.openai_chat import OpenAIChatTarget
    from promptheus.adapters.rest import RestAPITarget
    from promptheus.adapters.template import TemplateTarget, load_template

    def guarded(req: Request) -> tuple[int, Any, dict[str, str]]:
        if req.path.endswith("/chat/completions"):
            return 200, {"choices": [{"message": {"role": "assistant", "content": "no"}}]}, {"X-Guard-Action": "block"}
        return 200, {"reply": "no"}, {"X-Guard-Action": "block"}

    signal = parse_signal("header:X-Guard-Action==block")
    with FakeServer(guarded) as server:
        (tmp_path / "t.yaml").write_text(f"url: {server.url}/chat\nbody: {{prompt: '{{{{prompt}}}}'}}\nresponse_path: $.reply\n")
        targets = [
            RestAPITarget(server.url + "/chat"),
            TemplateTarget(load_template(tmp_path / "t.yaml")[0]),
            OpenAIChatTarget(server.url + "/v1", model="m"),
        ]
        for target in targets:
            target.send_prompt("hi")
            assert target.last_response is not None and target.last_response.headers is not None
            assert target.last_response.headers.get("x-guard-action") == "block", type(target).__name__
            assert signal.matches(target.last_response, "no"), type(target).__name__
