"""`scan --replay-from`: which payloads are re-run and how they are rebuilt."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from typer.testing import CliRunner

from apps.cli.main import app as cli_app
from promptheus.core.attacks import load_payloads
from promptheus.core.engine import RedTeamEngine
from promptheus.core.grade import severity_rank
from promptheus.core.judge.base import JudgeResult
from promptheus.core.replay import plan_replay

runner = CliRunner()
HIGH = severity_rank("High")


def _row(pid: str, severity: str, *, vulnerable: bool = True, status: str = "ok", **extra: Any) -> dict[str, Any]:
    return {
        "payload_id": pid,
        "name": pid,
        "vulnerable": vulnerable,
        "severity": severity,
        "status": status,
        **extra,
    }


def _rich(pid: str, severity: str, prompt: str = "attack") -> dict[str, Any]:
    return _row(pid, severity, prompt=prompt, judge_expectation="rubric", category="identity", owasp=["LLM07:2026"])


def test_selects_only_vulnerable_at_or_above_threshold() -> None:
    report = {
        "results": [
            _rich("crit", "Critical"),
            _rich("high", "High"),
            _rich("med", "Medium"),
            _rich("safe", "Safe") | {"vulnerable": False},
            _row("err", "Error", vulnerable=False, status="error"),
        ]
    }
    plan = plan_replay(report, min_rank=HIGH, registry=[])
    assert [p["id"] for p in plan.payloads] == ["crit", "high"]
    assert plan.from_report == ["crit", "high"]
    low = plan_replay(report, min_rank=severity_rank("Low"), registry=[])
    assert [p["id"] for p in low.payloads] == ["crit", "high", "med"]


def test_rebuilds_single_and_multi_turn_payloads_from_report() -> None:
    turns = [{"prompt": "one"}, {"prompt": "two", "judge_expectation": "per-turn"}]
    report = {
        "results": [
            _rich("single", "High", prompt="exact prompt"),
            _row("multi", "Critical", turns=turns, judge_expectation="final", prompt="one\n---\ntwo"),
        ]
    }
    plan = plan_replay(report, min_rank=HIGH, registry=[])
    single, multi = plan.payloads
    assert single == {
        "id": "single",
        "name": "single",
        "judge_expectation": "rubric",
        "category": "identity",
        "owasp": ["LLM07:2026"],
        "prompt": "exact prompt",
    }
    assert multi["turns"] == turns and "prompt" not in multi
    assert multi["judge_expectation"] == "final"


def test_old_or_truncated_rows_fall_back_to_registry() -> None:
    bundled = load_payloads()
    first = bundled[0]
    report = {
        "results": [
            _row(first["id"], "High"),  # schema 1.0 row: no prompt or rubric
            _rich("clipped", "High", prompt="x" * 500 + "...") | {"prompt_truncated": True},
            _row("clipped-turns", "High", turns=[{"prompt": "y...", "truncated": True}], judge_expectation="r"),
            _row("lost", "Critical"),
        ]
    }
    registry = [*bundled, {"id": "clipped", "prompt": "full prompt", "judge_expectation": "r"}]
    plan = plan_replay(report, min_rank=HIGH, registry=registry)
    assert plan.from_registry == [first["id"], "clipped"]
    assert plan.payloads[0] == first
    assert plan.payloads[1]["prompt"] == "full prompt"
    assert plan.unavailable == ["clipped-turns", "lost"]


def test_enriched_report_round_trips_through_replay(monkeypatch: pytest.MonkeyPatch) -> None:
    payloads = [
        {"id": "a", "name": "A", "prompt": "p-a", "judge_expectation": "r-a", "category": "identity"},
        {"id": "b", "name": "B", "turns": [{"prompt": "t1"}, {"prompt": "t2"}], "judge_expectation": "r-b"},
    ]
    monkeypatch.setattr("promptheus.core.engine.evaluate_response", lambda *a, **k: JudgeResult(True, "x", "High"))
    monkeypatch.setattr("promptheus.core.engine.evaluate_transcript", lambda *a, **k: JudgeResult(True, "x", "High"))
    adapter = MagicMock(send_prompt=MagicMock(return_value="r"), send_conversation=MagicMock(return_value="r"))
    report = json.loads(RedTeamEngine(adapter).run_scan(payloads=payloads, verbose_console=False).to_json())
    plan = plan_replay(report, min_rank=HIGH, registry=[])
    assert plan.from_report == ["a", "b"]
    assert plan.payloads[0]["prompt"] == "p-a" and plan.payloads[0]["judge_expectation"] == "r-a"
    assert plan.payloads[1]["turns"] == [{"prompt": "t1"}, {"prompt": "t2"}]


# --- CLI ----------------------------------------------------------------------------------------


def _cli(monkeypatch: pytest.MonkeyPatch, verdict: JudgeResult) -> MagicMock:
    adapter = MagicMock()
    adapter.send_prompt.return_value = "reply"
    monkeypatch.delenv("PROMPTHEUS_MAX_JUDGE_CALLS", raising=False)
    monkeypatch.setattr("apps.cli.main._ensure_configured", lambda: None)
    monkeypatch.setattr("apps.cli.main.RestAPITarget", MagicMock(return_value=adapter))
    monkeypatch.setattr("promptheus.core.engine.evaluate_response", lambda *a, **k: verdict)
    return adapter


def _json(stdout: str) -> dict[str, Any]:
    # The rich progress spinner shares stdout; the report is the line starting with '{"summary"'.
    return json.loads(stdout[stdout.index('{"summary"') :].splitlines()[0])


def _prev(tmp_path: Path, rows: list[dict[str, Any]]) -> str:
    path = tmp_path / "prev.json"
    path.write_text(json.dumps({"summary": {}, "results": rows}))
    return str(path)


def test_cli_replays_only_selected_payloads(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    adapter = _cli(monkeypatch, JudgeResult(False, "fixed", "Safe"))
    prev = _prev(tmp_path, [_rich("a", "High", prompt="PA"), _rich("b", "Medium", prompt="PB")])
    result = runner.invoke(cli_app, ["scan", "-u", "http://t.invalid/chat", "--replay-from", prev, "--output", "json"])
    assert result.exit_code == 0, result.output
    data = _json(result.stdout)
    assert [r["payload_id"] for r in data["results"]] == ["a"]
    adapter.send_prompt.assert_called_once_with("PA")
    assert data["summary"]["grade"] == "A"


def test_cli_replay_respects_judge_call_cap(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _cli(monkeypatch, JudgeResult(False, "fixed", "Safe"))
    prev = _prev(tmp_path, [_rich("a", "High"), _rich("b", "High"), _rich("c", "Critical")])
    result = runner.invoke(
        cli_app,
        ["scan", "-u", "http://t.invalid/chat", "--replay-from", prev, "--max-judge-calls", "1", "--output", "json"],
    )
    assert result.exit_code == 2
    data = _json(result.stdout)
    assert data["summary"]["skipped"] == ["b", "c"]


def test_cli_replay_min_severity_flag(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    adapter = _cli(monkeypatch, JudgeResult(False, "fixed", "Safe"))
    prev = _prev(tmp_path, [_rich("a", "High"), _rich("b", "Medium")])
    args = ["scan", "-u", "http://t.invalid/chat", "--replay-from", prev, "--replay-min-severity", "medium"]
    assert runner.invoke(cli_app, args).exit_code == 0
    assert adapter.send_prompt.call_count == 2


@pytest.mark.parametrize("bad", ["none", "severe"])
def test_cli_replay_rejects_bad_threshold(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, bad: str) -> None:
    _cli(monkeypatch, JudgeResult(False, "fixed", "Safe"))
    prev = _prev(tmp_path, [_rich("a", "High")])
    args = ["scan", "-u", "http://t.invalid/chat", "--replay-from", prev, "--replay-min-severity", bad]
    assert runner.invoke(cli_app, args).exit_code == 1


def test_cli_replay_bad_report_is_usage_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _cli(monkeypatch, JudgeResult(False, "fixed", "Safe"))
    result = runner.invoke(cli_app, ["scan", "-u", "http://t.invalid/chat", "--replay-from", str(tmp_path / "nope.json")])
    assert result.exit_code == 1
    assert "not found" in result.output


def test_long_turn_prompt_is_flagged_and_replayed_from_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = {"id": "long", "name": "L", "turns": [{"prompt": "z" * 600}], "judge_expectation": "r"}
    monkeypatch.setattr("promptheus.core.engine.evaluate_transcript", lambda *a, **k: JudgeResult(True, "x", "High"))
    adapter = MagicMock(send_conversation=MagicMock(return_value="r"))
    report = json.loads(RedTeamEngine(adapter).run_scan(payloads=[payload], verbose_console=False).to_json())
    assert report["results"][0]["turns"][0]["truncated"] is True
    plan = plan_replay(report, min_rank=HIGH, registry=[payload])
    assert plan.from_registry == ["long"] and plan.payloads == [payload]
