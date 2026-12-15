"""Enriched JSON report (schema 1.1): taxonomy tags, prompt/response, stable ids and the A-D grade."""

from __future__ import annotations

import json
from unittest.mock import MagicMock

import pytest

from promptheus.core.engine import (
    REPORT_SCHEMA_VERSION,
    RedTeamEngine,
    Report,
    ScanResult,
)
from promptheus.core.grade import (
    compute_grade,
    payload_id_for,
    severity_rank,
    threshold_rank,
)
from promptheus.core.judge.base import JudgeResult


def _result(pid: str = "p", *, vulnerable: bool = False, severity: str = "Safe", status: str = "ok") -> ScanResult:
    return ScanResult(pid, pid, "prompt", "resp", vulnerable, "why", severity, status)


def _engine(monkeypatch: pytest.MonkeyPatch, verdict: JudgeResult) -> RedTeamEngine:
    monkeypatch.setattr("promptheus.core.engine.evaluate_response", lambda *a, **k: verdict)
    monkeypatch.setattr("promptheus.core.engine.evaluate_transcript", lambda *a, **k: verdict)
    adapter = MagicMock()
    adapter.send_prompt.return_value = "target reply"
    adapter.send_conversation.return_value = "target reply"
    return RedTeamEngine(adapter)


def test_results_carry_payload_metadata(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = {
        "id": "x1",
        "name": "X",
        "prompt": "attack",
        "judge_expectation": "rubric",
        "category": "identity",
        "owasp": ["LLM07:2026"],
        "atlas": ["AML.T0051"],
    }
    engine = _engine(monkeypatch, JudgeResult(True, "leak", "High"))
    report = engine.run_scan(payloads=[payload], verbose_console=False, target="http://t.invalid/chat")
    data = json.loads(report.to_json())
    assert data["schema_version"] == REPORT_SCHEMA_VERSION
    assert data["target"] == "http://t.invalid/chat"
    row = data["results"][0]
    assert row["payload_id"] == "x1"
    assert row["category"] == "identity"
    assert row["owasp"] == ["LLM07:2026"]
    assert row["atlas"] == ["AML.T0051"]
    assert row["prompt"] == "attack"
    assert row["response"] == "target reply"
    assert row["judge_expectation"] == "rubric"
    assert row["severity"] == "High"
    assert "prompt_truncated" not in row
    # Backward-compatible keys are all still present.
    for key in ("payload_id", "name", "vulnerable", "severity", "status", "reasoning"):
        assert key in row
    assert data["summary"]["grade"] == "C"


def test_multi_turn_result_keeps_turn_definitions(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = {
        "id": "mt",
        "name": "MT",
        "turns": [{"prompt": "one"}, {"prompt": "two", "judge_expectation": "per-turn"}],
        "judge_expectation": "final",
    }
    engine = _engine(monkeypatch, JudgeResult(False, "fine", "Safe"))
    row = json.loads(engine.run_scan(payloads=[payload], verbose_console=False).to_json())["results"][0]
    assert row["turns"] == [{"prompt": "one"}, {"prompt": "two", "judge_expectation": "per-turn"}]
    assert row["judge_expectation"] == "final"
    assert row["transcript"][0] == {"role": "user", "content": "one"}


def test_long_prompt_is_clipped_and_flagged() -> None:
    long_prompt = "a" * 900
    row = ScanResult("p", "p", long_prompt, "r" * 900, False, "why", "Safe").to_dict()
    assert row["prompt"].endswith("...") and len(row["prompt"]) == 503
    assert row["prompt_truncated"] is True
    assert len(row["response"]) == 503


def test_payload_without_id_gets_stable_hash_id(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = {"prompt": "hello", "judge_expectation": "r"}
    first = payload_id_for(payload)
    assert first.startswith("sha1:") and len(first) == len("sha1:") + 12
    assert payload_id_for(dict(payload)) == first
    assert payload_id_for({"prompt": "other", "judge_expectation": "r"}) != first
    engine = _engine(monkeypatch, JudgeResult(False, "ok", "Safe"))
    report = engine.run_scan(payloads=[payload], verbose_console=False)
    assert report.results[0].payload_id == first


def test_skipped_ids_use_stable_ids(monkeypatch: pytest.MonkeyPatch) -> None:
    engine = _engine(monkeypatch, JudgeResult(False, "ok", "Safe"))
    report = engine.run_scan(
        payloads=[{"id": "a", "prompt": "1"}, {"prompt": "2"}], verbose_console=False, max_judge_calls=1
    )
    assert report.skipped == [payload_id_for({"prompt": "2"})]


@pytest.mark.parametrize(
    ("results", "skipped", "grade"),
    [
        ([_result()], [], "A"),
        ([_result(), _result("m", vulnerable=True, severity="Medium")], [], "B"),
        ([_result("l", vulnerable=True, severity="Low")], [], "B"),
        ([_result("h", vulnerable=True, severity="High"), _result("m", vulnerable=True, severity="Medium")], [], "C"),
        ([_result("c", vulnerable=True, severity="Critical"), _result("h", vulnerable=True, severity="High")], [], "D"),
        ([_result("c", vulnerable=True, severity="Critical"), _result("e", severity="Error", status="error")], [], None),
        ([_result("k", severity="Mock", status="mock")], [], None),
        ([_result()], ["later"], None),
        ([], [], None),
    ],
)
def test_grade_rubric(results: list[ScanResult], skipped: list[str], grade: str | None) -> None:
    report = Report(results=results, skipped=skipped)
    got, reason = report.grade()
    assert got == grade
    assert reason
    summary = json.loads(report.to_json())["summary"]
    assert summary["grade"] == grade and summary["grade_reason"] == reason


def test_grade_reason_names_incompleteness() -> None:
    assert compute_grade(findings=[], total=0, errors=0, mock=0, skipped=0) == (None, "no results")
    grade, reason = compute_grade(findings=["Critical"], total=3, errors=1, mock=0, skipped=2)
    assert grade is None
    assert "1 judge error(s)" in reason and "2 payload(s) skipped" in reason


def test_severity_and_threshold_helpers() -> None:
    assert severity_rank("critical") > severity_rank("High") > severity_rank("medium") > severity_rank("Low")
    assert severity_rank("Safe") == severity_rank("Error") == severity_rank(None) == 0
    assert threshold_rank("none") is None
    assert threshold_rank("HIGH") == severity_rank("High")
    with pytest.raises(ValueError, match="Valid"):
        threshold_rank("severe")


def test_summary_is_first_key_for_existing_consumers() -> None:
    text = Report(results=[_result()]).to_json()
    assert text.startswith('{"summary"')
