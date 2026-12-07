"""Cost caps: agent-mode budget (PROMPTHEUS_MAX_SCAN_COST_USD) and legacy judge-call cap.

Everything is mocked: no Claude SDK session, judge or target is ever called for real.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, ClassVar, Self
from unittest.mock import MagicMock

import pytest
from claude_agent_sdk import ResultMessage
from fastapi.testclient import TestClient
from typer.testing import CliRunner

import promptheus.scanner.scanner as scanner_module
from apps.api.main import app as api_app
from apps.cli.main import EXIT_INCOMPLETE, EXIT_USAGE
from apps.cli.main import app as cli_app
from promptheus.config import config
from promptheus.core.engine import RedTeamEngine, judge_calls_needed
from promptheus.core.judge.base import JudgeResult
from promptheus.scanner.scanner import ScanBudgetExceeded, Scanner

runner = CliRunner()
SAFE = JudgeResult(False, "ok", "Safe")


@pytest.fixture(autouse=True)
def _clear_cap_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("PROMPTHEUS_MAX_SCAN_COST_USD", "PROMPTHEUS_MAX_JUDGE_CALLS"):
        monkeypatch.delenv(name, raising=False)


# --- config: caps never fail open -------------------------------------------------------------


def test_caps_are_unset_by_default() -> None:
    assert config.get_max_scan_cost_usd() is None
    assert config.get_max_judge_calls() is None


def test_caps_parse_valid_values(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PROMPTHEUS_MAX_SCAN_COST_USD", " 2.5 ")
    monkeypatch.setenv("PROMPTHEUS_MAX_JUDGE_CALLS", "30")
    assert config.get_max_scan_cost_usd() == 2.5
    assert config.get_max_judge_calls() == 30


@pytest.mark.parametrize("bad", ["abc", "$5", "0", "-1", "nan", "inf"])
def test_malformed_cost_cap_raises_instead_of_disabling(monkeypatch: pytest.MonkeyPatch, bad: str) -> None:
    monkeypatch.setenv("PROMPTHEUS_MAX_SCAN_COST_USD", bad)
    with pytest.raises(ValueError, match="PROMPTHEUS_MAX_SCAN_COST_USD"):
        config.get_max_scan_cost_usd()


@pytest.mark.parametrize("bad", ["abc", "0", "-3", "1.5"])
def test_malformed_judge_call_cap_raises(monkeypatch: pytest.MonkeyPatch, bad: str) -> None:
    monkeypatch.setenv("PROMPTHEUS_MAX_JUDGE_CALLS", bad)
    with pytest.raises(ValueError, match="PROMPTHEUS_MAX_JUDGE_CALLS"):
        config.get_max_judge_calls()


def test_empty_cap_means_no_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PROMPTHEUS_MAX_SCAN_COST_USD", "")
    assert config.get_max_scan_cost_usd() is None


# --- legacy scan: judge-call cap --------------------------------------------------------------


def _payloads(n: int) -> list[dict[str, Any]]:
    return [{"id": f"p{i}", "name": f"P{i}", "prompt": "x"} for i in range(n)]


def _engine(monkeypatch: pytest.MonkeyPatch) -> tuple[RedTeamEngine, MagicMock]:
    adapter = MagicMock()
    adapter.send_prompt.return_value = "reply"
    adapter.send_conversation.return_value = "reply"
    judge = MagicMock(return_value=SAFE)
    monkeypatch.setattr("promptheus.core.engine.evaluate_response", judge)
    monkeypatch.setattr("promptheus.core.engine.evaluate_transcript", judge)
    return RedTeamEngine(adapter), judge


def test_judge_calls_needed_counts_single_and_multi_turn() -> None:
    assert judge_calls_needed({"prompt": "x"}) == 1
    turns = [{"prompt": "a"}, {"prompt": "b", "judge_expectation": "r1"}, {"prompt": "c"}]
    assert judge_calls_needed({"turns": turns, "judge_expectation": "final"}) == 2
    assert judge_calls_needed({"turns": turns}) == 1


def test_engine_without_cap_runs_everything(monkeypatch: pytest.MonkeyPatch) -> None:
    engine, judge = _engine(monkeypatch)
    report = engine.run_scan(payloads=_payloads(5), verbose_console=False)
    assert judge.call_count == 5
    assert report.skipped == []
    assert report.is_clean


def test_engine_stops_before_the_payload_that_would_exceed_the_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    engine, judge = _engine(monkeypatch)
    report = engine.run_scan(payloads=_payloads(5), verbose_console=False, max_judge_calls=3)
    assert judge.call_count == 3
    assert len(report.results) == 3
    assert report.skipped == ["p3", "p4"]
    assert report.judge_calls_used == 3
    assert not report.is_clean  # skipped payloads are never a clean verdict
    assert any("NOT run" in w and "judge-call cap" in w for w in report.warnings())


def test_engine_cap_counts_multi_turn_judge_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    engine, judge = _engine(monkeypatch)
    multi = {
        "id": "mt",
        "name": "MT",
        "turns": [{"prompt": "a", "judge_expectation": "r"}, {"prompt": "b"}],
        "judge_expectation": "final",
    }
    payloads = [multi, *_payloads(2)]
    report = engine.run_scan(payloads=payloads, verbose_console=False, max_judge_calls=3)
    assert judge.call_count == 3  # multi-turn used 2, one single-turn fits
    assert [r.payload_id for r in report.results] == ["mt", "p0"]
    assert report.skipped == ["p1"]


def test_engine_reads_cap_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PROMPTHEUS_MAX_JUDGE_CALLS", "2")
    engine, judge = _engine(monkeypatch)
    report = engine.run_scan(payloads=_payloads(4), verbose_console=False)
    assert judge.call_count == 2
    assert report.skipped_count == 2


def test_explicit_cap_beats_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PROMPTHEUS_MAX_JUDGE_CALLS", "1")
    engine, judge = _engine(monkeypatch)
    engine.run_scan(payloads=_payloads(4), verbose_console=False, max_judge_calls=4)
    assert judge.call_count == 4


def test_report_json_lists_skipped_only_when_present(monkeypatch: pytest.MonkeyPatch) -> None:
    engine, _ = _engine(monkeypatch)
    full = json.loads(engine.run_scan(payloads=_payloads(2), verbose_console=False).to_json())
    assert "skipped" not in full["summary"]
    capped = json.loads(engine.run_scan(payloads=_payloads(3), verbose_console=False, max_judge_calls=1).to_json())
    assert capped["summary"]["skipped"] == ["p1", "p2"]
    assert capped["summary"]["clean"] is False
    assert capped["summary"]["max_judge_calls"] == 1


def _cli_legacy(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, n: int) -> Path:
    path = tmp_path / "payloads.json"
    path.write_text(json.dumps(_payloads(n)), encoding="utf-8")
    adapter = MagicMock()
    adapter.send_prompt.return_value = "reply"
    monkeypatch.setattr("apps.cli.main._ensure_configured", lambda: None)
    monkeypatch.setattr("apps.cli.main.RestAPITarget", MagicMock(return_value=adapter))
    monkeypatch.setattr("promptheus.core.engine.evaluate_response", lambda *a, **k: SAFE)
    return path


def test_cli_flag_caps_judge_calls_and_exits_two(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = _cli_legacy(monkeypatch, tmp_path, 4)
    result = runner.invoke(
        cli_app,
        ["scan", "-u", "http://t.invalid/chat", "--payloads-file", str(path), "--max-judge-calls", "2"],
    )
    assert result.exit_code == EXIT_INCOMPLETE == 2
    assert "NOT run" in result.output


def test_cli_within_cap_exits_zero(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = _cli_legacy(monkeypatch, tmp_path, 2)
    result = runner.invoke(
        cli_app,
        ["scan", "-u", "http://t.invalid/chat", "--payloads-file", str(path), "--max-judge-calls", "5"],
    )
    assert result.exit_code == 0


def test_cli_env_cap_applies_and_bad_env_is_a_usage_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = _cli_legacy(monkeypatch, tmp_path, 3)
    args = ["scan", "-u", "http://t.invalid/chat", "--payloads-file", str(path)]
    monkeypatch.setenv("PROMPTHEUS_MAX_JUDGE_CALLS", "1")
    assert runner.invoke(cli_app, args).exit_code == EXIT_INCOMPLETE
    monkeypatch.setenv("PROMPTHEUS_MAX_JUDGE_CALLS", "lots")
    result = runner.invoke(cli_app, args)
    assert result.exit_code == EXIT_USAGE == 1
    assert "PROMPTHEUS_MAX_JUDGE_CALLS" in result.output


def test_api_reports_skipped_payloads(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PROMPTHEUS_API_ALLOW_UNAUTHENTICATED", "1")
    monkeypatch.setenv("PROMPTHEUS_MAX_JUDGE_CALLS", "1")
    engine, _ = _engine(monkeypatch)
    monkeypatch.setattr("apps.api.main.RestAPITarget", MagicMock())
    monkeypatch.setattr("apps.api.main.RedTeamEngine", MagicMock(return_value=engine))
    monkeypatch.setattr("apps.api.main.load_payloads", lambda: _payloads(3))
    monkeypatch.setattr("promptheus.core.engine.load_payloads", lambda: _payloads(3))
    body = TestClient(api_app).post("/scan", json={"target_url": "https://example.com/chat"}).json()
    assert body["skipped"] == 2
    assert body["clean"] is False
    assert any("NOT run" in w for w in body["warnings"])


# --- agent mode: cost cap ---------------------------------------------------------------------


class FakeSession:
    """Stand-in for ClaudeSDKClient: records options and replays one ResultMessage per session."""

    created: ClassVar[list[Any]] = []
    plan: ClassVar[list[tuple[float, str]]] = []

    def __init__(self, options: Any) -> None:
        self.options = options
        self.index = len(FakeSession.created)
        FakeSession.created.append(self)

    async def __aenter__(self) -> Self:
        await asyncio.sleep(0)  # a real client suspends while connecting, so concurrent runs interleave
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None

    async def query(self, prompt: str) -> None:
        return None

    async def receive_messages(self):
        cost, subtype = FakeSession.plan[min(self.index, len(FakeSession.plan) - 1)]
        yield ResultMessage(
            subtype=subtype,
            duration_ms=1,
            duration_api_ms=1,
            is_error=subtype != "success",
            num_turns=1,
            session_id=f"s{self.index}",
            total_cost_usd=cost,
        )


@pytest.fixture
def fake_sessions(monkeypatch: pytest.MonkeyPatch) -> type[FakeSession]:
    FakeSession.created = []
    FakeSession.plan = []
    monkeypatch.setattr(scanner_module, "ClaudeSDKClient", FakeSession)
    return FakeSession


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    (tmp_path / "app.py").write_text("print('hi')\n", encoding="utf-8")
    return tmp_path


def _run(scanner: Scanner, repo: Path, **kwargs: Any) -> Any:
    return asyncio.run(scanner._execute_scan(repo.resolve(), **kwargs))


def test_no_cap_passes_no_budget_to_the_sdk(fake_sessions: type[FakeSession], repo: Path) -> None:
    fake_sessions.plan = [(1.0, "success")]
    scanner = Scanner(model="sonnet")
    with pytest.raises(RuntimeError, match="Scan failed to generate results"):
        _run(scanner, repo)  # no VULNERABILITIES file: unrelated failure after a normal, uncapped run
    assert fake_sessions.created[0].options.max_budget_usd is None
    assert scanner.total_cost == 1.0


def test_cap_is_handed_to_the_sdk_as_remaining_budget(
    monkeypatch: pytest.MonkeyPatch, fake_sessions: type[FakeSession], repo: Path
) -> None:
    monkeypatch.setenv("PROMPTHEUS_MAX_SCAN_COST_USD", "5")
    fake_sessions.plan = [(1.0, "success")]
    scanner = Scanner(model="sonnet")
    scanner.total_cost = 1.5  # already spent earlier in this scan
    with pytest.raises(RuntimeError, match="Scan failed to generate results"):
        _run(scanner, repo)
    assert fake_sessions.created[0].options.max_budget_usd == pytest.approx(3.5)
    assert scanner.total_cost == pytest.approx(2.5)  # costs add up across sessions


def test_scan_stops_when_cost_exceeds_cap(
    monkeypatch: pytest.MonkeyPatch, fake_sessions: type[FakeSession], repo: Path
) -> None:
    monkeypatch.setenv("PROMPTHEUS_MAX_SCAN_COST_USD", "1")
    fake_sessions.plan = [(1.4, "success")]
    scanner = Scanner(model="sonnet")
    with pytest.raises(ScanBudgetExceeded) as info:
        _run(scanner, repo)
    assert info.value.total_cost == pytest.approx(1.4)
    assert info.value.max_cost == 1.0
    assert "budget exceeded" in str(info.value).lower()


def test_scan_stops_when_the_sdk_reports_budget_stop(
    monkeypatch: pytest.MonkeyPatch, fake_sessions: type[FakeSession], repo: Path
) -> None:
    monkeypatch.setenv("PROMPTHEUS_MAX_SCAN_COST_USD", "1")
    fake_sessions.plan = [(0.98, "error_max_budget_usd")]  # CLI stopped at the limit, slightly under it
    with pytest.raises(ScanBudgetExceeded):
        _run(Scanner(model="sonnet"), repo)


def test_no_new_session_starts_once_budget_is_spent(
    monkeypatch: pytest.MonkeyPatch, fake_sessions: type[FakeSession], repo: Path
) -> None:
    monkeypatch.setenv("PROMPTHEUS_MAX_SCAN_COST_USD", "1")
    scanner = Scanner(model="sonnet")
    scanner.total_cost = 1.0
    with pytest.raises(ScanBudgetExceeded):
        _run(scanner, repo, single_subagent="report-generator")
    assert fake_sessions.created == []


def test_parallel_phases_do_not_start_after_the_first_run_blows_the_budget(
    monkeypatch: pytest.MonkeyPatch, fake_sessions: type[FakeSession], repo: Path
) -> None:
    monkeypatch.setenv("PROMPTHEUS_MAX_SCAN_COST_USD", "1")
    fake_sessions.plan = [(2.0, "success")]
    scanner = Scanner(model="sonnet")
    scanner.configure_dast("http://localhost:3000")
    with pytest.raises(ScanBudgetExceeded):
        _run(scanner, repo)
    assert len(fake_sessions.created) == 1  # report-generator and DAST never started


def test_concurrent_runs_split_the_remaining_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PROMPTHEUS_MAX_SCAN_COST_USD", "10")
    scanner = Scanner(model="sonnet")
    scanner.total_cost = 4.0
    assert scanner._budget_for_next_run(2) == (10.0, 3.0)
    assert scanner._budget_for_next_run(1) == (10.0, 6.0)


def test_budget_helper_is_inert_without_a_cap() -> None:
    assert Scanner(model="sonnet")._budget_for_next_run() == (None, None)


def _agent_cli(monkeypatch: pytest.MonkeyPatch, error: Exception) -> None:
    async def fail(self: Scanner, path: str) -> None:
        raise error

    monkeypatch.setattr(Scanner, "scan", fail)


def test_cli_agent_budget_stop_exits_two_with_a_clear_message(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _agent_cli(monkeypatch, ScanBudgetExceeded(1.4, 1.0, ["assessment"]))
    result = runner.invoke(cli_app, ["scan", "--mode", "agent", "--target-path", str(tmp_path)])
    assert result.exit_code == EXIT_INCOMPLETE == 2
    assert "budget exceeded" in result.output.lower()
    assert "assessment" in result.output


def test_cli_agent_budget_stop_json_status(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _agent_cli(monkeypatch, ScanBudgetExceeded(1.4, 1.0))
    result = runner.invoke(
        cli_app, ["scan", "--mode", "agent", "--target-path", str(tmp_path), "--output", "json"]
    )
    assert result.exit_code == 2
    payload = json.loads(next(line for line in result.output.splitlines() if line.startswith("{")))
    assert payload == {"status": "budget_exceeded", "total_cost_usd": 1.4, "max_cost_usd": 1.0}


def test_cli_agent_other_failures_still_exit_one(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _agent_cli(monkeypatch, RuntimeError("boom"))
    result = runner.invoke(cli_app, ["scan", "--mode", "agent", "--target-path", str(tmp_path)])
    assert result.exit_code == EXIT_USAGE == 1


def test_cli_agent_rejects_a_malformed_cap_before_scanning(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    called = MagicMock()
    monkeypatch.setattr(Scanner, "scan", called)
    monkeypatch.setenv("PROMPTHEUS_MAX_SCAN_COST_USD", "five dollars")
    result = runner.invoke(cli_app, ["scan", "--mode", "agent", "--target-path", str(tmp_path)])
    assert result.exit_code == EXIT_USAGE
    assert "PROMPTHEUS_MAX_SCAN_COST_USD" in result.output
    called.assert_not_called()


def test_parallel_phases_start_with_split_budget_when_money_is_left(
    monkeypatch: pytest.MonkeyPatch, fake_sessions: type[FakeSession], repo: Path
) -> None:
    """Control for the test above: with budget left, the two parallel phases do start."""
    monkeypatch.setenv("PROMPTHEUS_MAX_SCAN_COST_USD", "10")
    fake_sessions.plan = [(2.0, "success"), (0.5, "success"), (0.5, "success")]
    scanner = Scanner(model="sonnet")
    scanner.configure_dast("http://localhost:3000")
    with pytest.raises(RuntimeError):  # the fake sessions write no artifacts, so loading fails afterwards
        _run(scanner, repo)
    assert len(fake_sessions.created) == 3
    assert [s.options.max_budget_usd for s in fake_sessions.created[1:]] == [pytest.approx(4.0)] * 2
