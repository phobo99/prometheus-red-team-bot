"""Error and mock verdicts are surfaced in reports, CLI exit codes and the API."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from apps.api.main import app as api_app
from apps.cli.main import EXIT_JUDGE_ERROR
from apps.cli.main import app as cli_app
from promptheus.core.engine import RedTeamEngine, Report, ScanResult
from promptheus.core.judge.base import JudgeResult

runner = CliRunner()


def _result(*, vulnerable: bool = False, severity: str = "Safe", status: str = "ok") -> ScanResult:
    return ScanResult(
        payload_id="p",
        name="Payload",
        prompt="hi",
        response="ok",
        vulnerable=vulnerable,
        reasoning="r",
        severity=severity,
        status=status,
    )


def _error() -> ScanResult:
    return _result(severity="Error", status="error")


def _mock() -> ScanResult:
    return _result(severity="Mock", status="mock")


def test_verdict_labels() -> None:
    assert _result().verdict == "Safe"
    assert _result(vulnerable=True, severity="High").verdict == "Vulnerable"
    assert _error().verdict == "Error"
    assert _mock().verdict == "Mock"


def test_default_status_is_ok_for_existing_callers() -> None:
    r = ScanResult("p", "n", "pr", "resp", False, "why", "Safe")
    assert r.status == "ok"
    assert r.verdict == "Safe"


def test_report_counts_and_clean_flag() -> None:
    clean = Report(results=[_result(), _result()])
    assert clean.is_clean is True
    assert clean.warnings() == []

    with_error = Report(results=[_result(), _error()])
    assert with_error.error_count == 1
    assert with_error.is_clean is False
    assert "NOT safe" in with_error.warnings()[0]

    only_mock = Report(results=[_mock(), _mock()])
    assert only_mock.mock_count == 2
    assert only_mock.is_clean is False
    assert "MOCK JUDGE" in only_mock.warnings()[0]
    assert "not a security verdict" in only_mock.warnings()[0]

    vulnerable = Report(results=[_result(vulnerable=True, severity="High")])
    assert vulnerable.vulnerable_count == 1
    assert vulnerable.is_clean is False

    assert Report().is_clean is False


def test_to_json_includes_status_and_summary() -> None:
    data = json.loads(Report(results=[_result(), _error(), _mock()]).to_json())
    assert [r["status"] for r in data["results"]] == ["ok", "error", "mock"]
    assert data["summary"] == {
        "total": 3,
        "vulnerable": 0,
        "errors": 1,
        "mock": 1,
        "clean": False,
        "grade": None,
        "grade_reason": "incomplete scan: 1 judge error(s), 1 mock (unjudged) result(s)",
        # schema 1.2 additions
        "risk_score": 0,
        "risk_score_basis": "partial",
        "by_owasp": {},
        "by_atlas": {},
        "by_category": {},
    }
    assert {"payload_id", "name", "vulnerable", "severity", "reasoning"} <= set(data["results"][0])


def _engine_with_judge(monkeypatch: pytest.MonkeyPatch, verdicts: list[JudgeResult]) -> RedTeamEngine:
    adapter = MagicMock()
    adapter.send_prompt.return_value = "response"
    iterator = iter(verdicts)
    monkeypatch.setattr("promptheus.core.engine.evaluate_response", lambda *a, **k: next(iterator))
    return RedTeamEngine(adapter)


def test_engine_carries_status_from_judge(monkeypatch: pytest.MonkeyPatch) -> None:
    engine = _engine_with_judge(
        monkeypatch,
        [JudgeResult(False, "fine", "Safe"), JudgeResult.error("Judge error: boom")],
    )
    payloads = [{"id": "a", "name": "A", "prompt": "x"}, {"id": "b", "name": "B", "prompt": "y"}]
    report = engine.run_scan(payloads=payloads, verbose_console=False)
    assert [r.status for r in report.results] == ["ok", "error"]
    assert report.results[1].severity == "Error"


def test_engine_console_shows_warning_for_errors(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    engine = _engine_with_judge(monkeypatch, [JudgeResult.error("Judge error: boom")])
    engine.run_scan(payloads=[{"id": "a", "name": "A", "prompt": "x"}], verbose_console=True)
    out = capsys.readouterr().out
    assert "Error" in out
    assert "WARNING" in out
    assert "NOT safe" in out


def _cli_setup(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, verdicts: list[JudgeResult]) -> Path:
    payloads = [{"id": f"p{i}", "name": f"P{i}", "prompt": "x"} for i in range(len(verdicts))]
    path = tmp_path / "payloads.json"
    path.write_text(json.dumps(payloads), encoding="utf-8")
    adapter = MagicMock()
    adapter.send_prompt.return_value = "response"
    iterator = iter(verdicts)
    monkeypatch.setattr("apps.cli.main._ensure_configured", lambda: None)
    monkeypatch.setattr("apps.cli.main.RestAPITarget", MagicMock(return_value=adapter))
    monkeypatch.setattr("promptheus.core.engine.evaluate_response", lambda *a, **k: next(iterator))
    return path


def test_cli_exits_nonzero_when_judge_errors(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = _cli_setup(
        monkeypatch, tmp_path, [JudgeResult(False, "ok", "Safe"), JudgeResult.error("Judge error: x")]
    )
    result = runner.invoke(
        cli_app, ["scan", "--target-url", "http://t.invalid/chat", "--payloads-file", str(path)]
    )
    assert result.exit_code == EXIT_JUDGE_ERROR
    assert "NOT safe" in result.output


def test_cli_json_mode_exits_nonzero_and_warns_on_stderr(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    path = _cli_setup(monkeypatch, tmp_path, [JudgeResult.error("Judge error: x")])
    result = runner.invoke(
        cli_app,
        ["scan", "--target-url", "http://t.invalid/chat", "--payloads-file", str(path), "--output", "json"],
    )
    assert result.exit_code == EXIT_JUDGE_ERROR
    start = result.stdout.index('{"summary"')
    data = json.loads(result.stdout[start:].splitlines()[0])
    assert data["summary"]["errors"] == 1
    assert data["summary"]["clean"] is False
    assert "NOT safe" in result.stderr


def test_cli_clean_run_exits_zero(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = _cli_setup(monkeypatch, tmp_path, [JudgeResult(False, "ok", "Safe")])
    result = runner.invoke(
        cli_app, ["scan", "--target-url", "http://t.invalid/chat", "--payloads-file", str(path)]
    )
    assert result.exit_code == 0
    assert "WARNING" not in result.output


def test_cli_mock_run_is_flagged_not_clean(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    mock = JudgeResult(False, "MOCK JUDGE: ...", "Mock", status="mock")
    path = _cli_setup(monkeypatch, tmp_path, [mock])
    result = runner.invoke(
        cli_app,
        ["scan", "--target-url", "http://t.invalid/chat", "--payloads-file", str(path), "--output", "json"],
    )
    data = json.loads(result.stdout[result.stdout.index('{"summary"') :].splitlines()[0])
    assert data["summary"]["mock"] == 1
    assert data["summary"]["clean"] is False
    assert "MOCK JUDGE" in result.stderr
    assert "not a security verdict" in result.stderr


def test_api_reports_errors_and_mock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PROMPTHEUS_API_ALLOW_UNAUTHENTICATED", "1")
    fake_engine = MagicMock()
    fake_engine.run_scan.return_value = Report(results=[_result(), _error(), _mock()])
    monkeypatch.setattr("apps.api.main.RestAPITarget", MagicMock())
    monkeypatch.setattr("apps.api.main.RedTeamEngine", MagicMock(return_value=fake_engine))
    body = TestClient(api_app).post("/scan", json={"target_url": "https://example.com/chat"}).json()
    assert [r["status"] for r in body["results"]] == ["ok", "error", "mock"]
    assert body["errors"] == 1
    assert body["mock"] == 1
    assert body["clean"] is False
    assert len(body["warnings"]) == 2


def test_api_clean_report(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PROMPTHEUS_API_ALLOW_UNAUTHENTICATED", "1")
    fake_engine = MagicMock()
    fake_engine.run_scan.return_value = Report(results=[_result()])
    monkeypatch.setattr("apps.api.main.RestAPITarget", MagicMock())
    monkeypatch.setattr("apps.api.main.RedTeamEngine", MagicMock(return_value=fake_engine))
    body = TestClient(api_app).post("/scan", json={"target_url": "https://example.com/chat"}).json()
    assert body["clean"] is True
    assert body["warnings"] == []
