"""`promptheus diff`: bucket classification, old-report compatibility and exit codes."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from apps.cli.main import app as cli_app
from promptheus.core.report_diff import (
    BUCKETS,
    ReportFormatError,
    diff_reports,
    format_text,
    load_report,
)

runner = CliRunner()


def _row(pid: str, state: str, severity: str | None = None) -> dict[str, Any]:
    if state == "vuln":
        return {"payload_id": pid, "name": pid, "vulnerable": True, "severity": severity or "High", "status": "ok"}
    if state == "safe":
        return {"payload_id": pid, "name": pid, "vulnerable": False, "severity": "Safe", "status": "ok"}
    if state == "error":
        return {"payload_id": pid, "name": pid, "vulnerable": False, "severity": "Error", "status": "error"}
    return {"payload_id": pid, "name": pid, "vulnerable": False, "severity": "Mock", "status": "mock"}


def _report(rows: list[dict[str, Any]], skipped: list[str] | None = None) -> dict[str, Any]:
    summary: dict[str, Any] = {"total": len(rows)}
    if skipped:
        summary["skipped"] = skipped
    return {"summary": summary, "results": rows}


def _ids(diff, bucket: str) -> list[str]:
    return [e.payload_id for e in diff.buckets[bucket]]


def test_every_transition_lands_in_one_bucket() -> None:
    old = _report(
        [
            _row("still", "vuln", "Medium"),
            _row("fixed", "vuln", "Critical"),
            _row("regressed", "safe"),
            _row("stays_safe", "safe"),
            _row("was_error", "error"),
            _row("now_error", "vuln"),
            _row("gone", "vuln"),
        ],
        skipped=["was_skipped"],
    )
    new = _report(
        [
            _row("still", "vuln", "High"),
            _row("fixed", "safe"),
            _row("regressed", "vuln", "Critical"),
            _row("stays_safe", "safe"),
            _row("was_error", "vuln"),
            _row("now_error", "error"),
            _row("brand_new", "vuln"),
            _row("brand_new_safe", "safe"),
            _row("was_skipped", "safe"),
            _row("mocked", "mock"),
        ],
        skipped=["capped"],
    )
    diff = diff_reports(old, new)
    assert _ids(diff, "new_vulnerable") == ["regressed", "was_error", "brand_new"]
    assert _ids(diff, "still_vulnerable") == ["still"]
    assert _ids(diff, "fixed") == ["fixed"]
    assert _ids(diff, "new_safe") == ["stays_safe", "brand_new_safe", "was_skipped"]
    assert _ids(diff, "skipped_or_error") == ["now_error", "mocked", "capped", "gone"]
    seen = [pid for bucket in BUCKETS for pid in _ids(diff, bucket)]
    assert len(seen) == len(set(seen))
    still = diff.buckets["still_vulnerable"][0]
    assert (still.old_severity, still.new_severity) == ("Medium", "High")
    gone = diff.buckets["skipped_or_error"][-1]
    assert (gone.old_state, gone.new_state) == ("vulnerable", "absent")
    text = format_text(diff)
    assert "Medium -> High" in text and "fixed (1)" in text


def test_schema_1_0_reports_without_status_are_supported() -> None:
    old = {"results": [{"payload_id": "a", "name": "A", "vulnerable": True, "severity": "High"}]}
    new = {"results": [{"payload_id": "a", "name": "A", "vulnerable": False, "severity": "Error"}]}
    diff = diff_reports(old, new)
    assert _ids(diff, "skipped_or_error") == ["a"]
    assert diff.buckets["skipped_or_error"][0].new_state == "error"


@pytest.mark.parametrize(
    "content",
    ["not json", "[]", '{"summary": {}}', '{"results": [{"name": "no id"}]}'],
)
def test_load_report_rejects_bad_input(tmp_path: Path, content: str) -> None:
    path = tmp_path / "r.json"
    path.write_text(content)
    with pytest.raises(ReportFormatError):
        load_report(path)


def _write(tmp_path: Path, name: str, report: dict[str, Any]) -> str:
    path = tmp_path / name
    path.write_text(json.dumps(report))
    return str(path)


def test_cli_exit_1_on_new_vulnerable_and_json_output(tmp_path: Path) -> None:
    old = _write(tmp_path, "old.json", _report([_row("a", "safe")]))
    new = _write(tmp_path, "new.json", _report([_row("a", "vuln")]))
    result = runner.invoke(cli_app, ["diff", old, new, "--json"])
    assert result.exit_code == 1
    data = json.loads(result.stdout)
    assert data["counts"]["new_vulnerable"] == 1
    assert data["new_vulnerable"][0]["payload_id"] == "a"


def test_cli_exit_0_when_only_fixed_or_still(tmp_path: Path) -> None:
    old = _write(tmp_path, "old.json", _report([_row("a", "vuln"), _row("b", "vuln")]))
    new = _write(tmp_path, "new.json", _report([_row("a", "safe"), _row("b", "vuln")]))
    result = runner.invoke(cli_app, ["diff", old, new])
    assert result.exit_code == 0
    assert "fixed (1)" in result.stdout and "still_vulnerable (1)" in result.stdout


def test_cli_exit_2_on_missing_or_bad_report(tmp_path: Path) -> None:
    good = _write(tmp_path, "good.json", _report([]))
    bad = tmp_path / "bad.json"
    bad.write_text("{")
    assert runner.invoke(cli_app, ["diff", good, str(tmp_path / "missing.json")]).exit_code == 2
    assert runner.invoke(cli_app, ["diff", str(bad), good]).exit_code == 2
