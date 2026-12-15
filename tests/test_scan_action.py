"""Composite action `.github/actions/promptheus-scan`: pinned actions, safe inputs, no self-scan workflow."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

ROOT = Path(__file__).resolve().parents[1]
ACTION_FILE = ROOT / ".github" / "actions" / "promptheus-scan" / "action.yml"
ACTION = yaml.safe_load(ACTION_FILE.read_text(encoding="utf-8"))
STEPS = ACTION["runs"]["steps"]


def test_is_composite_with_expected_inputs() -> None:
    assert ACTION["runs"]["using"] == "composite"
    assert ACTION["inputs"]["target"]["required"] is True
    for name in ("args", "fail-on", "sarif", "sarif-artifact", "report", "baseline", "upload-sarif", "allow-mock"):
        assert name in ACTION["inputs"]
    assert ACTION["inputs"]["fail-on"]["default"] == "high"
    assert {"exit-code", "grade", "diff-exit-code"} <= set(ACTION["outputs"])


def test_every_used_action_is_pinned_to_a_full_sha() -> None:
    uses = [step["uses"] for step in STEPS if "uses" in step]
    assert any(u.startswith("github/codeql-action/upload-sarif@") for u in uses)
    for ref in uses:
        assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", ref), ref


def test_run_scripts_never_interpolate_inputs_directly() -> None:
    # Inputs reach shell scripts through env vars only (no ${{ }} expression injection).
    for step in STEPS:
        if "run" in step:
            assert "${{" not in step["run"], step.get("name")


def test_scan_step_passes_report_sarif_and_fail_on() -> None:
    scan = next(step for step in STEPS if step.get("id") == "scan")
    for flag in ("--report-file", "--sarif", "--fail-on", "--target-url"):
        assert flag in scan["run"]
    upload = next(step for step in STEPS if "upload-sarif" in step.get("uses", ""))
    assert "always()" in upload["if"]


def test_repo_does_not_scan_itself_on_a_schedule() -> None:
    for workflow in (ROOT / ".github" / "workflows").glob("*.y*ml"):
        assert "promptheus-scan" not in workflow.read_text(encoding="utf-8"), workflow.name
