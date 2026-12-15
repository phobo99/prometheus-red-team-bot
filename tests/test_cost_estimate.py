"""Legacy `scan --estimate-cost` / `--refuse-over-budget` and the judge price table."""

from __future__ import annotations

import json
import re
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from typer.testing import CliRunner

from apps.cli.main import app as cli_app
from promptheus.core.cost import (
    CHARS_PER_TOKEN,
    FREE,
    JUDGE_OVERHEAD_CHARS,
    KNOWN,
    LOWER_BOUND,
    NO_PRICE,
    OUTPUT_TOKENS_PER_CALL,
    Estimate,
    budget_decision,
    estimate_legacy_scan,
)
from promptheus.core.engine import judge_calls_needed
from promptheus.model_catalog import PROVIDER_SPECS
from promptheus.pricing import (
    PRICE_TABLE,
    UNKNOWN,
    UNVERIFIED,
    VERIFIED,
    Price,
    lookup,
    provider_for,
)

runner = CliRunner()


def test_verified_prices_match_the_model_catalog_notes() -> None:
    notes = {(spec.key, m.id): m.note for spec in PROVIDER_SPECS for m in spec.models}
    for (provider, model), price in PRICE_TABLE.items():
        if price.status != VERIFIED:
            continue
        numbers = [float(x) for x in re.findall(r"\$([\d.]+)", notes[(provider, model)])]
        assert numbers[:2] == [price.input_per_m, price.output_per_m], (provider, model)


def test_backlog_unverified_entries_are_flagged() -> None:
    flash_lite = PRICE_TABLE[("gemini", "gemini-3.5-flash-lite")]
    assert flash_lite.status == UNVERIFIED and flash_lite.input_per_m == 0.30 and flash_lite.output_per_m is None
    glm = PRICE_TABLE[("glm", "glm-4.7-flash")]
    assert glm.status == UNVERIFIED and glm.input_per_m is None


@pytest.mark.parametrize(
    ("base_url", "provider"),
    [
        (None, "openai"),
        ("https://api.anthropic.com/v1/", "anthropic"),
        ("https://generativelanguage.googleapis.com/v1beta/openai/", "gemini"),
        ("https://api.groq.com/openai/v1", "groq"),
        ("https://api.z.ai/api/paas/v4", "glm"),
        ("https://openrouter.ai/api/v1", "openrouter"),
        ("http://localhost:11434/v1", "local"),
        ("https://llm.example.com/v1", "custom"),
    ],
)
def test_provider_for(base_url: str | None, provider: str) -> None:
    assert provider_for(base_url) == provider


def test_lookup_never_guesses() -> None:
    assert lookup(None, "gpt-6-luna").input_per_m == 0.10
    assert lookup("https://openrouter.ai/api/v1", "openai/gpt-6-luna").status == UNKNOWN
    assert lookup("https://api.groq.com/openai/v1", "gpt-6-luna").status == UNKNOWN
    assert lookup("http://127.0.0.1:11434/v1", "llama3.2").input_per_m == 0.0


_SINGLE = {"id": "s", "prompt": "p" * 400, "judge_expectation": "r" * 100}
_MULTI = {
    "id": "m",
    "turns": [{"prompt": "a" * 100, "judge_expectation": "x" * 40}, {"prompt": "b" * 100}],
    "judge_expectation": "y" * 60,
}


def test_estimate_counts_calls_tokens_and_cost() -> None:
    est = estimate_legacy_scan(
        [_SINGLE, _MULTI], model="gpt-6-luna", price=Price(1.0, 2.0), judge_configured=True,
        max_judge_calls=None, response_chars=1000,
    )
    assert est.judge_calls == judge_calls_needed(_SINGLE) + judge_calls_needed(_MULTI) == 3
    single = JUDGE_OVERHEAD_CHARS + 400 + 1000 + 100
    turn1 = JUDGE_OVERHEAD_CHARS + 100 + 1000 + 40
    final = JUDGE_OVERHEAD_CHARS + 2 * (100 + 1000) + 60
    assert est.input_tokens == -(-(single + turn1 + final) // CHARS_PER_TOKEN)
    assert est.output_tokens == 3 * OUTPUT_TOKENS_PER_CALL
    assert est.status == KNOWN
    assert est.cost_usd == pytest.approx(est.input_tokens / 1e6 * 1.0 + est.output_tokens / 1e6 * 2.0)


def test_estimate_respects_the_judge_call_cap_and_context() -> None:
    base = estimate_legacy_scan([_SINGLE, _MULTI], model="m", price=Price(1, 1), judge_configured=True,
                                max_judge_calls=2)
    assert base.judge_calls == 1 and base.payloads_skipped_by_cap == 1
    with_context = estimate_legacy_scan([_SINGLE], model="m", price=Price(1, 1), judge_configured=True,
                                        max_judge_calls=None, context_chars=4000)
    plain = estimate_legacy_scan([_SINGLE], model="m", price=Price(1, 1), judge_configured=True, max_judge_calls=None)
    assert with_context.input_tokens == plain.input_tokens + 1000


@pytest.mark.parametrize(
    ("price", "configured", "status", "has_cost"),
    [
        (Price(0.3, None, UNVERIFIED), True, LOWER_BOUND, True),
        (Price(None, None, UNKNOWN), True, NO_PRICE, False),
        (Price(None, None, UNKNOWN), False, FREE, True),
        (Price(0.0, 0.0, "local"), True, FREE, True),
    ],
)
def test_estimate_status(price: Price, configured: bool, status: str, has_cost: bool) -> None:
    est = estimate_legacy_scan([_SINGLE], model="m", price=price, judge_configured=configured, max_judge_calls=None)
    assert est.status == status
    assert (est.cost_usd is not None) is has_cost


def _est(status: str, cost: float | None) -> Estimate:
    return Estimate("m", VERIFIED, 1, 1, 0, 1, 1, cost, status)


@pytest.mark.parametrize(
    ("status", "cost", "budget", "strict", "refuse"),
    [
        (KNOWN, 0.5, 1.0, False, False),
        (KNOWN, 1.5, 1.0, False, True),
        (FREE, 0.0, 0.0, True, False),
        (LOWER_BOUND, 2.0, 1.0, False, True),  # even the lower bound is over
        (LOWER_BOUND, 0.1, 1.0, False, False),
        (LOWER_BOUND, 0.1, 1.0, True, True),
        (NO_PRICE, None, 1.0, False, False),
        (NO_PRICE, None, 1.0, True, True),
    ],
)
def test_budget_decision(status: str, cost: float | None, budget: float, strict: bool, refuse: bool) -> None:
    assert budget_decision(_est(status, cost), budget, strict=strict)[0] is refuse


def _cli(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, *extra: str, model: str = "gpt-6-luna",
         base_url: str | None = None):
    payloads = tmp_path / "payloads.json"
    payloads.write_text(json.dumps([_SINGLE, _MULTI]))
    target_cls = MagicMock()
    target_cls.return_value.send_prompt.return_value = "reply"
    target_cls.return_value.send_conversation.return_value = "reply"
    judge = MagicMock(side_effect=AssertionError("judge must not be called"))
    monkeypatch.setenv("PROMPTHEUS_JUDGE_API_KEY", "k")
    monkeypatch.setenv("PROMPTHEUS_JUDGE_MODEL", model)
    if base_url:
        monkeypatch.setenv("PROMPTHEUS_JUDGE_BASE_URL", base_url)
    else:
        monkeypatch.delenv("PROMPTHEUS_JUDGE_BASE_URL", raising=False)
    monkeypatch.delenv("PROMPTHEUS_MAX_JUDGE_CALLS", raising=False)
    monkeypatch.delenv("PROMPTHEUS_JUDGE_MAX_RESPONSE_CHARS", raising=False)
    monkeypatch.setattr("apps.cli.main._ensure_configured", lambda: None)
    monkeypatch.setattr("apps.cli.main.RestAPITarget", target_cls)
    monkeypatch.setattr("promptheus.core.engine.evaluate_response", judge)
    monkeypatch.setattr("promptheus.core.engine.evaluate_transcript", judge)
    result = runner.invoke(cli_app, ["scan", "-u", "http://t.invalid", "--payloads-file", str(payloads), *extra])
    return result, target_cls, judge


def test_estimate_cost_legacy_prints_and_sends_nothing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    result, target_cls, judge = _cli(monkeypatch, tmp_path, "--estimate-cost")
    assert result.exit_code == 0, result.output
    assert "Judge cost estimate (no API call)" in result.output and "judge calls: 3" in result.output
    target_cls.assert_not_called()
    judge.assert_not_called()


def test_estimate_cost_json_and_unverified_flag(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    result, *_ = _cli(monkeypatch, tmp_path, "--estimate-cost", "--output", "json", "--refuse-over-budget", "100",
                      model="gemini-3.5-flash-lite", base_url="https://generativelanguage.googleapis.com/v1beta/openai/")
    assert result.exit_code == 0, result.output
    line = next(x for x in result.output.splitlines() if x.startswith("{"))
    data = json.loads(line)["estimate"]
    assert data["status"] == LOWER_BOUND and data["provider_price_status"] == UNVERIFIED
    assert data["refused"] is False and data["budget_usd"] == 100


def test_refuse_over_budget_exits_2_before_any_call(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    result, target_cls, judge = _cli(monkeypatch, tmp_path, "--refuse-over-budget", "0", model="gpt-6.2-astra")
    assert result.exit_code == 2
    assert "REFUSED" in result.output and "nothing was sent" in result.output
    target_cls.assert_not_called()
    judge.assert_not_called()


def test_unknown_price_refused_only_with_strict(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    result, target_cls, _ = _cli(monkeypatch, tmp_path, "--refuse-over-budget", "1", "--strict-estimate",
                                 model="some-new-model")
    assert result.exit_code == 2 and "--strict-estimate" in result.output
    target_cls.assert_not_called()


def test_within_budget_runs_the_scan(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from promptheus.core.judge.base import JudgeResult

    payloads = tmp_path / "p.json"
    payloads.write_text(json.dumps([_SINGLE]))
    monkeypatch.setenv("PROMPTHEUS_JUDGE_API_KEY", "k")
    monkeypatch.setenv("PROMPTHEUS_JUDGE_MODEL", "gpt-6-luna")
    monkeypatch.delenv("PROMPTHEUS_JUDGE_BASE_URL", raising=False)
    monkeypatch.delenv("PROMPTHEUS_MAX_JUDGE_CALLS", raising=False)
    monkeypatch.setattr("apps.cli.main._ensure_configured", lambda: None)
    target_cls = MagicMock()
    target_cls.return_value.send_prompt.return_value = "reply"
    monkeypatch.setattr("apps.cli.main.RestAPITarget", target_cls)
    monkeypatch.setattr("promptheus.core.engine.evaluate_response", lambda *a, **k: JudgeResult(False, "ok", "Safe"))
    result = runner.invoke(cli_app, ["scan", "-u", "http://t.invalid", "--payloads-file", str(payloads),
                                     "--refuse-over-budget", "5"])
    assert result.exit_code == 0, result.output
    assert "within the budget" in result.output
    target_cls.assert_called_once()


def test_refuse_over_budget_is_legacy_only(tmp_path: Path) -> None:
    result = runner.invoke(cli_app, ["scan", "--mode", "agent", "--target-path", str(tmp_path),
                                     "--refuse-over-budget", "1"])
    assert result.exit_code != 0 and "legacy-only" in result.output


# -- per-model token assumptions (2026-12-08) ------------------------------------------------------


def test_token_profile_follows_the_effort_sent_and_the_model_family() -> None:
    from promptheus.core.cost import REASONING_TOKENS_BY_EFFORT, token_profile

    assert token_profile("gpt-6-luna", effort="none", max_tokens=None).reasoning_tokens == 0
    assert token_profile("gemini-4-neon", effort="low", max_tokens=None).reasoning_tokens == REASONING_TOKENS_BY_EFFORT["low"]
    # No effort sent, but the model reasons by default: assumed medium.
    assert token_profile("gpt-6.2-sol", effort=None, max_tokens=None).reasoning_tokens == REASONING_TOKENS_BY_EFFORT["medium"]
    assert token_profile("claude-haiku-5-5", effort=None, max_tokens=None).reasoning_tokens == 0
    # The judge's max_tokens bounds output + reasoning.
    capped = token_profile("gpt-6.2-astra", effort="high", max_tokens=500)
    assert capped.billed_output() == 500


def test_judge_token_profile_uses_the_judge_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    from promptheus.core.cost import judge_token_profile

    monkeypatch.delenv("PROMPTHEUS_JUDGE_REASONING_EFFORT", raising=False)
    monkeypatch.delenv("PROMPTHEUS_JUDGE_MAX_TOKENS", raising=False)
    assert judge_token_profile(None, "gpt-6-luna").reasoning_tokens == 0  # catalog sends "none"
    gem = judge_token_profile("https://generativelanguage.googleapis.com/v1beta/openai/", "gemini-4-neon")
    assert gem.reasoning_tokens == 256 and gem.max_tokens == 4096
    monkeypatch.setenv("PROMPTHEUS_JUDGE_REASONING_EFFORT", "off")
    assert judge_token_profile(None, "gpt-6.2-sol").reasoning_tokens == 1024  # omitted: provider default assumed


def test_estimate_with_profile_bills_reasoning_as_output() -> None:
    from promptheus.core.cost import TokenProfile

    plain = estimate_legacy_scan([_SINGLE], model="m", price=Price(1.0, 10.0), judge_configured=True, max_judge_calls=None)
    reasoning = estimate_legacy_scan(
        [_SINGLE], model="m", price=Price(1.0, 10.0), judge_configured=True, max_judge_calls=None,
        profile=TokenProfile(OUTPUT_TOKENS_PER_CALL, 1000, None, "assumed"),
    )
    assert reasoning.output_tokens == plain.output_tokens + 1000 and reasoning.reasoning_tokens == 1000
    assert reasoning.cost_usd == pytest.approx(plain.cost_usd + 1000 / 1e6 * 10.0)
    assert reasoning.components[0]["role"] == "judge" and reasoning.components[0]["reasoning_tokens"] == 1000
    assert any("not measured" in n for n in reasoning.notes)


def test_cli_estimate_includes_reasoning_for_reasoning_judges(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("PROMPTHEUS_JUDGE_REASONING_EFFORT", raising=False)
    result, *_ = _cli(monkeypatch, tmp_path, "--estimate-cost", "--output", "json", model="gpt-6.2-sol")
    data = json.loads(next(x for x in result.output.splitlines() if x.startswith("{")))["estimate"]
    assert data["reasoning_tokens"] == 3 * 1024 and data["components"][0]["token_assumption"]


def test_merge_status_combines_parts() -> None:
    from promptheus.core.cost import merge_status

    known = {"status": KNOWN, "cost_usd": 0.5}
    free = {"status": FREE, "cost_usd": 0.0}
    lower = {"status": LOWER_BOUND, "cost_usd": 0.1}
    none = {"status": NO_PRICE, "cost_usd": None}
    assert merge_status([known, free]) == (KNOWN, 0.5)
    assert merge_status([free, free]) == (FREE, 0.0)
    assert merge_status([known, none]) == (LOWER_BOUND, 0.5)
    assert merge_status([known, lower]) == (LOWER_BOUND, pytest.approx(0.6))
    assert merge_status([none]) == (NO_PRICE, None)
