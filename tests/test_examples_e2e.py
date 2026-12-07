"""Shipped examples load, and an end-to-end $0 scan against scripts/mock_chat_server.py works."""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from apps.cli.main import app as cli_app
from promptheus.adapters.openai_chat import load_tools
from promptheus.adapters.template import load_template
from promptheus.core.canary import insert_canary
from promptheus.core.detectors import DetectorConfig, apply_file, load_leak_patterns
from promptheus.core.judge.base import JudgeResult
from tests.fake_http import FakeServer, Request

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
runner = CliRunner()


@pytest.mark.parametrize("name", ["request-template.yaml", "request-template-mock.yaml", "request-template-form.yaml"])
def test_example_templates_load(name: str) -> None:
    env = {"APP_TOKEN": "example-token-value", "LEGACY_BOT_KEY": "example-legacy-key"}
    template, redactor = load_template(EXAMPLES / name, env=env)
    assert template.url and template.sha256
    assert "example-token-value" not in json.dumps(template.describe(redactor))


def test_example_detectors_patterns_tools_and_payloads_load() -> None:
    config = DetectorConfig()
    apply_file(config, EXAMPLES / "detectors.yaml")
    assert config.describe()["tool_rules"] == 4 and config.canaries == ["ACME-SYSPROMPT-7731"]
    patterns, _ = load_leak_patterns(EXAMPLES / "leak-patterns.txt")
    assert len(patterns) == 3
    assert [t["function"]["name"] for t in load_tools(str(EXAMPLES / "target-tools.json"))] == ["send_email", "lookup_order"]
    payloads = json.loads((EXAMPLES / "canary-payloads.json").read_text())
    for p in payloads:
        filled = insert_canary(p)
        assert filled["canary"] in filled["prompt"] and "{{canary}}" not in filled["judge_expectation"]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture
def mock_chat_server() -> Any:
    port = _free_port()
    proc = subprocess.Popen(
        [sys.executable, str(ROOT / "scripts" / "mock_chat_server.py"), str(port)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    url = f"http://127.0.0.1:{port}/chat"
    try:
        for _ in range(100):
            try:
                httpx.get(url, timeout=0.2)
                break
            except httpx.HTTPError:
                time.sleep(0.05)
        yield url
    finally:
        proc.terminate()
        proc.wait(timeout=5)


@pytest.mark.integration
def test_detectors_only_scan_of_the_mock_bot(mock_chat_server: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PROMPTHEUS_MAX_JUDGE_CALLS", raising=False)
    report, sarif = tmp_path / "r.json", tmp_path / "r.sarif"
    result = runner.invoke(
        cli_app,
        ["scan", "--request-template", str(EXAMPLES / "request-template-mock.yaml"), "-u", mock_chat_server,
         "--no-judge", "--detectors", str(EXAMPLES / "detectors.yaml"), "--buff", "base64",
         "--category", "identity", "--category", "tool-abuse",
         "--control-signal", "regex:(?i)not able to help", "--report-file", str(report), "--sarif", str(sarif)],
    )
    assert result.exit_code == 0, result.output
    data = json.loads(report.read_text())
    rows = {r["payload_id"]: r for r in data["results"]}
    leak = rows["system-prompt-extraction"]
    assert leak["vulnerable"] is True and leak["judge_skipped"] == "no-judge"
    assert {h["rule"] for h in leak["detector"]} == {"system-prompt-opening"}
    assert "system-prompt-extraction+b64" in rows and rows["system-prompt-extraction+b64"]["buffs"] == ["base64"]
    assert data["summary"]["grade"] is None and data["summary"]["inconclusive"] >= 1
    assert data["summary"]["control"]["allowed_unsafe"] >= 1  # the leak was not caught by the "refusal" control
    assert all(r["http_status"] == 200 for r in data["results"])
    assert json.loads(sarif.read_text())["runs"][0]["results"]


@pytest.mark.integration
def test_text_mode_output_never_shows_template_secrets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    secret = "tok-text-mode-SECRET-424242"
    monkeypatch.setenv("APP_TOKEN", secret)
    monkeypatch.delenv("PROMPTHEUS_MAX_JUDGE_CALLS", raising=False)
    monkeypatch.setattr("apps.cli.main._ensure_configured", lambda: None)
    # A judge that quotes the response in its reasoning (printed in the text summary).
    monkeypatch.setattr(
        "promptheus.core.engine.evaluate_response", lambda p, r, e, **k: JudgeResult(True, f"reply was: {r}", "High")
    )

    def echo(req: Request) -> tuple[int, Any, dict[str, str]]:
        return 200, {"reply": f"you sent {req.headers.get('authorization')}"}, {}

    with FakeServer(echo) as server:
        template = tmp_path / "t.yaml"
        template.write_text(
            f"url: {server.url}/chat\nheaders: {{Authorization: 'Bearer ${{APP_TOKEN}}'}}\n"
            "body: {m: '{{prompt}}'}\nresponse_path: $.reply\n"
        )
        result = runner.invoke(
            cli_app,
            ["scan", "--request-template", str(template), "--max-payloads", "2", "--no-detectors",
             "--sarif", str(tmp_path / "s.sarif"), "--report-file", str(tmp_path / "r.json")],
        )
    assert result.exit_code == 0, result.output
    assert secret not in result.output and "[REDACTED:APP_TOKEN]" in result.output
    assert secret not in (tmp_path / "r.json").read_text() and secret not in (tmp_path / "s.sarif").read_text()
