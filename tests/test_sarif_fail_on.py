"""SARIF 2.1.0 export (validated against the vendored OASIS schema) and --fail-on exit codes."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from typer.testing import CliRunner

from apps.cli.main import EXIT_FAIL_ON, EXIT_INCOMPLETE
from apps.cli.main import app as cli_app
from promptheus.core.engine import Report, ScanResult
from promptheus.core.judge.base import JudgeResult
from promptheus.core.sarif import fails_threshold, to_sarif

jsonschema = pytest.importorskip("jsonschema")

# OASIS SARIF 2.1.0 errata01 schema, vendored unchanged from
# https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json
SCHEMA = json.loads((Path(__file__).parent / "fixtures" / "sarif-schema-2.1.0.json").read_text(encoding="utf-8"))
runner = CliRunner()


def _r(pid: str, severity: str, *, vulnerable: bool = True, status: str = "ok") -> ScanResult:
    r = ScanResult(pid, f"Name {pid}", "prompt", "resp", vulnerable, f"why {pid}", severity, status)
    r.category = "identity"
    r.owasp = ["LLM07:2026"]
    r.atlas = ["AML.T0051"]
    r.judge_expectation = "rubric"
    return r


def _validate(log: dict[str, Any]) -> None:
    jsonschema.Draft4Validator(SCHEMA).validate(log)


def test_sarif_is_schema_valid_and_maps_findings() -> None:
    report = Report(
        results=[
            _r("crit", "Critical"),
            _r("med", "Medium"),
            _r("safe", "Safe", vulnerable=False),
            _r("err", "Error", vulnerable=False, status="error"),
        ],
        target="https://app.example/chat",
    )
    log = to_sarif(report, artifact="prompts/system.md")
    _validate(log)
    run = log["runs"][0]
    assert log["version"] == "2.1.0"
    assert [rule["id"] for rule in run["tool"]["driver"]["rules"]] == ["crit", "med"]
    rule = run["tool"]["driver"]["rules"][0]
    assert {"security", "identity", "LLM07:2026", "AML.T0051"} <= set(rule["properties"]["tags"])
    assert rule["properties"]["owasp"] == ["LLM07:2026"] and rule["properties"]["atlas"] == ["AML.T0051"]
    assert rule["properties"]["security-severity"] == "9.5"
    assert [(x["ruleId"], x["level"]) for x in run["results"]] == [("crit", "error"), ("med", "warning")]
    loc = run["results"][0]["locations"][0]
    assert loc["logicalLocations"][0]["fullyQualifiedName"] == "https://app.example/chat"
    assert loc["physicalLocation"]["artifactLocation"]["uri"] == "prompts/system.md"
    assert run["results"][0]["partialFingerprints"]["promptheusFinding/v1"]
    # The judge error is a notification, not a finding, and marks the run unsuccessful.
    invocation = run["invocations"][0]
    assert invocation["executionSuccessful"] is False
    assert "NOT safe" in invocation["toolExecutionNotifications"][0]["message"]["text"]
    assert run["properties"]["grade"] is None


def test_sarif_without_artifact_or_findings_is_valid() -> None:
    clean = Report(results=[_r("safe", "Safe", vulnerable=False)])
    log = to_sarif(clean)
    _validate(log)
    run = log["runs"][0]
    assert run["results"] == [] and run["tool"]["driver"]["rules"] == []
    assert run["invocations"][0]["executionSuccessful"] is True
    assert run["properties"]["grade"] == "A"
    vulnerable = to_sarif(Report(results=[_r("h", "High")], target="http://t"))
    _validate(vulnerable)
    assert "physicalLocation" not in vulnerable["runs"][0]["results"][0]["locations"][0]


def test_fingerprint_is_stable_per_target_and_payload() -> None:
    a = to_sarif(Report(results=[_r("x", "High")], target="http://a"))["runs"][0]["results"][0]
    b = to_sarif(Report(results=[_r("x", "Critical")], target="http://a"))["runs"][0]["results"][0]
    c = to_sarif(Report(results=[_r("x", "High")], target="http://b"))["runs"][0]["results"][0]
    assert a["partialFingerprints"] == b["partialFingerprints"] != c["partialFingerprints"]


@pytest.mark.parametrize(
    ("severities", "fail_on", "fails"),
    [
        (["Medium"], "high", False),
        (["High"], "high", True),
        (["Critical"], "high", True),
        (["Medium"], "medium", True),
        (["Low"], "medium", False),
        (["Low"], "low", True),
        (["Critical"], "none", False),
        (["High"], "critical", False),
        ([], "low", False),
    ],
)
def test_fail_on_thresholds(severities: list[str], fail_on: str, fails: bool) -> None:
    report = Report(results=[_r(str(i), s) for i, s in enumerate(severities)])
    assert fails_threshold(report, fail_on) is fails


def test_fail_on_ignores_errors_and_mock() -> None:
    report = Report(results=[_r("e", "Error", vulnerable=False, status="error"), _r("m", "Mock", status="mock")])
    assert fails_threshold(report, "low") is False


# --- CLI ----------------------------------------------------------------------------------------


def _cli(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, verdicts: list[JudgeResult]) -> Path:
    payloads = [{"id": f"p{i}", "name": f"P{i}", "prompt": f"x{i}", "judge_expectation": "r"} for i in range(len(verdicts))]
    path = tmp_path / "payloads.json"
    path.write_text(json.dumps(payloads))
    adapter = MagicMock()
    adapter.send_prompt.return_value = "reply"
    queue = list(verdicts)
    monkeypatch.delenv("PROMPTHEUS_MAX_JUDGE_CALLS", raising=False)
    monkeypatch.setattr("apps.cli.main._ensure_configured", lambda: None)
    monkeypatch.setattr("apps.cli.main.RestAPITarget", MagicMock(return_value=adapter))
    monkeypatch.setattr("promptheus.core.engine.evaluate_response", lambda *a, **k: queue.pop(0))
    return path


def _scan(path: Path, *extra: str):
    return runner.invoke(cli_app, ["scan", "-u", "http://t.invalid/chat", "--payloads-file", str(path), *extra])


def test_cli_default_keeps_exit_zero_with_findings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = _cli(monkeypatch, tmp_path, [JudgeResult(True, "x", "Critical")])
    assert _scan(path).exit_code == 0


def test_cli_fail_on_high_exits_three(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = _cli(monkeypatch, tmp_path, [JudgeResult(True, "x", "High")])
    result = _scan(path, "--fail-on", "high")
    assert result.exit_code == EXIT_FAIL_ON == 3
    assert "--fail-on high" in result.output


def test_cli_fail_on_below_threshold_exits_zero(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = _cli(monkeypatch, tmp_path, [JudgeResult(True, "x", "Medium")])
    assert _scan(path, "--fail-on", "high").exit_code == 0


def test_cli_judge_error_still_exits_two_even_with_findings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = _cli(monkeypatch, tmp_path, [JudgeResult(True, "x", "Critical"), JudgeResult.error("boom")])
    assert _scan(path, "--fail-on", "low").exit_code == EXIT_INCOMPLETE == 2


def test_cli_bad_fail_on_is_usage_error_before_scanning(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = _cli(monkeypatch, tmp_path, [JudgeResult(True, "x", "High")])
    result = _scan(path, "--fail-on", "severe")
    assert result.exit_code == 1
    assert "Valid" in result.output


def test_cli_writes_valid_sarif(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = _cli(monkeypatch, tmp_path, [JudgeResult(True, "x", "High"), JudgeResult(False, "ok", "Safe")])
    out = tmp_path / "out" / "promptheus.sarif"
    result = _scan(path, "--sarif", str(out), "--sarif-artifact", "README.md", "--fail-on", "critical")
    assert result.exit_code == 0, result.output
    log = json.loads(out.read_text())
    _validate(log)
    assert [r["ruleId"] for r in log["runs"][0]["results"]] == ["p0"]
    assert log["runs"][0]["properties"]["target"] == "http://t.invalid/chat"


def test_vendored_schema_rejects_an_invalid_log() -> None:
    log = to_sarif(Report(results=[_r("h", "High")], target="http://t"))
    log["version"] = "2.0.0"
    with pytest.raises(jsonschema.ValidationError):
        _validate(log)
    del log["runs"][0]["tool"]
    log["version"] = "2.1.0"
    with pytest.raises(jsonschema.ValidationError):
        _validate(log)
