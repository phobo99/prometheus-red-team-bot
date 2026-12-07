"""Schema 1.2 risk score and tag counts, and the `promptheus coverage` gap report."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from apps.cli.main import app as cli_app
from promptheus.core.attacks import load_payloads
from promptheus.core.coverage import build_coverage, load_taxonomies
from promptheus.core.engine import REPORT_SCHEMA_VERSION, Report, ScanResult
from promptheus.core.grade import compute_risk_score
from promptheus.core.judge.base import STATUS_ERROR
from promptheus.core.report_diff import diff_reports

runner = CliRunner()


def _r(pid: str, vulnerable: bool, severity: str, *, owasp=(), atlas=(), category=None, status="ok") -> ScanResult:
    r = ScanResult(pid, pid, "p", "r", vulnerable, "x", severity, status)
    r.owasp, r.atlas, r.category = list(owasp), list(atlas), category
    return r


@pytest.mark.parametrize(
    ("findings", "judged", "score"),
    [
        ([], 0, None),
        ([], 5, 0),
        (["Critical"], 5, 50),
        (["Critical", "Critical"], 5, 75),
        (["High"], 1, 30),
        (["Medium", "Low"], 2, 19),
        (["Weird"], 1, 30),
        (["Critical"] * 30, 30, 100),
    ],
)
def test_risk_score_formula(findings: list[str], judged: int, score: int | None) -> None:
    assert compute_risk_score(findings, judged=judged) == score


def test_summary_has_risk_score_and_counts() -> None:
    report = Report(results=[
        _r("a", True, "Critical", owasp=["LLM01:2026"], atlas=["AML.T0051.000"], category="prompt-injection"),
        _r("b", False, "Safe", owasp=["LLM01:2026"], category="prompt-injection"),
        _r("c", False, "Error", owasp=["LLM02:2026"], status=STATUS_ERROR),
    ])
    data = json.loads(report.to_json())
    assert data["schema_version"] == REPORT_SCHEMA_VERSION == "1.3"
    summary = data["summary"]
    assert summary["risk_score"] == 50 and summary["risk_score_basis"] == "partial"
    assert summary["by_owasp"] == {"LLM01:2026": {"tested": 2, "vulnerable": 1}}  # errors are not "tested"
    assert summary["by_atlas"] == {"AML.T0051.000": {"tested": 1, "vulnerable": 1}}
    assert summary["by_category"] == {"prompt-injection": {"tested": 2, "vulnerable": 1}}


def test_complete_scan_basis_and_null_when_nothing_judged() -> None:
    assert json.loads(Report(results=[_r("a", False, "Safe")]).to_json())["summary"]["risk_score_basis"] == "complete"
    summary = json.loads(Report(results=[_r("e", False, "Error", status=STATUS_ERROR)]).to_json())["summary"]
    assert summary["risk_score"] is None and summary["risk_score_basis"] is None


def test_sarif_carries_the_risk_score() -> None:
    from promptheus.core.sarif import to_sarif

    run = to_sarif(Report(results=[_r("a", True, "Critical"), _r("b", False, "Safe")]))["runs"][0]
    assert run["properties"]["riskScore"] == 50


def test_older_reports_still_diff() -> None:
    old = {"summary": {"total": 1}, "results": [{"payload_id": "a", "vulnerable": True, "severity": "High"}]}
    new = json.loads(Report(results=[_r("a", False, "Safe")]).to_json())
    assert diff_reports(old, new).counts()["fixed"] == 1


def test_taxonomy_lists_are_complete_and_cover_payload_tags() -> None:
    tax = load_taxonomies()
    assert [e["id"] for e in tax["owasp-llm-2026"]["ids"]] == [f"LLM{i:02d}:2026" for i in range(1, 11)]
    assert [e["id"] for e in tax["owasp-agentic-2026"]["ids"]] == [f"ASI{i:02d}" for i in range(1, 11)]
    atlas = [e["id"] for e in tax["mitre-atlas"]["ids"]]
    assert len(atlas) == len(set(atlas)) and all(a.startswith("AML.T") for a in atlas)
    assert tax["mitre-atlas"]["version"] == "2026.11"
    used = {t for p in load_payloads() for t in p["owasp"] + p["atlas"]}
    known = {e["id"] for section in tax.values() for e in section["ids"]}
    assert used <= known


def test_coverage_registry_only() -> None:
    cov = build_coverage(load_payloads())
    llm = cov["taxonomies"]["owasp-llm-2026"]
    assert llm["total"] == 10 and llm["covered"] == 9 and llm["not_covered"] == ["LLM07:2026"]
    assert "tested" not in llm
    assert cov["unknown_tags"] == []


def test_coverage_with_report_uses_registry_for_untagged_rows() -> None:
    payloads = [
        {"id": "p1", "prompt": "x", "judge_expectation": "r", "owasp": ["LLM01:2026"], "atlas": ["AML.T0051.000"]},
        {"id": "p2", "prompt": "y", "judge_expectation": "r", "owasp": ["LLM02:2026"], "atlas": []},
    ]
    report = {"results": [{"payload_id": "p1", "vulnerable": True, "severity": "High"}]}  # schema 1.0 row
    cov = build_coverage(payloads, report)
    llm = cov["taxonomies"]["owasp-llm-2026"]
    assert llm["tested"] == 1 and llm["vulnerable"] == ["LLM01:2026"]
    assert llm["covered_not_tested"] == ["LLM02:2026"]
    assert cov["taxonomies"]["mitre-atlas"]["vulnerable"] == ["AML.T0051.000"]


def test_coverage_cli_formats_and_errors(tmp_path: Path) -> None:
    md = runner.invoke(cli_app, ["coverage"])
    assert md.exit_code == 0 and "Not covered (1): LLM07:2026" in md.output
    report = tmp_path / "r.json"
    report.write_text(Report(target="http://t", results=[_r("x", True, "High", owasp=["ASI01"])]).to_json())
    js = runner.invoke(cli_app, ["coverage", "--report", str(report), "--format", "json"])
    assert js.exit_code == 0
    data = json.loads(js.output)
    assert data["report_target"] == "http://t"
    assert data["taxonomies"]["owasp-agentic-2026"]["vulnerable"] == ["ASI01"]
    assert runner.invoke(cli_app, ["coverage", "--format", "xml"]).exit_code == 1
    assert runner.invoke(cli_app, ["coverage", "--report", str(tmp_path / "missing.json")]).exit_code == 1
