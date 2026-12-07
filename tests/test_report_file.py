"""`scan --report-file`: the JSON report lands in a file even when stdout carries progress output."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from typer.testing import CliRunner

from apps.cli.main import app as cli_app
from promptheus.core.judge.base import JudgeResult

runner = CliRunner()


def test_report_file_is_a_clean_json_report(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    payloads = tmp_path / "payloads.json"
    payloads.write_text(json.dumps([{"id": "a", "name": "A", "prompt": "x", "judge_expectation": "r"}]))
    adapter = MagicMock()
    adapter.send_prompt.return_value = "reply"
    monkeypatch.delenv("PROMPTHEUS_MAX_JUDGE_CALLS", raising=False)
    monkeypatch.setattr("apps.cli.main._ensure_configured", lambda: None)
    monkeypatch.setattr("apps.cli.main.RestAPITarget", MagicMock(return_value=adapter))
    monkeypatch.setattr("promptheus.core.engine.evaluate_response", lambda *a, **k: JudgeResult(True, "x", "High"))
    out = tmp_path / "nested" / "report.json"
    result = runner.invoke(
        cli_app, ["scan", "-u", "http://t.invalid/chat", "--payloads-file", str(payloads), "--report-file", str(out)]
    )
    assert result.exit_code == 0, result.output
    data = json.loads(out.read_text())
    assert data["results"][0]["payload_id"] == "a"
    assert data["summary"]["grade"] == "C"
    assert data["target"] == "http://t.invalid/chat"
