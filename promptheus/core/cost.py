"""Pre-flight judge cost estimate for the legacy scan (``--estimate-cost``, ``--refuse-over-budget``).

No network call is made. The estimate counts the judge calls the scan would make (same
per-payload rule and judge-call cap as the engine) and approximates tokens as characters / 4:

* input per call = judge instructions (~``JUDGE_OVERHEAD_CHARS``) + attack prompt (multi-turn:
  every turn so far plus an assumed reply per turn) + assumed target reply + rubric + judge
  context (purpose, reviewer examples);
* the target reply is unknown before the scan, so it is assumed to be ``response_chars``
  (default ``DEFAULT_RESPONSE_CHARS``, never more than ``PROMPTHEUS_JUDGE_MAX_RESPONSE_CHARS``);
* output per call = ``OUTPUT_TOKENS_PER_CALL`` (a short JSON verdict). Hidden reasoning tokens of
  reasoning models are not included, so the real cost can be higher.

Only judge (LLM) cost is estimated; the scanned target's own cost is not.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from promptheus.core.engine import judge_calls_needed
from promptheus.pricing import LOCAL, UNKNOWN, UNVERIFIED, Price

CHARS_PER_TOKEN = 4
JUDGE_OVERHEAD_CHARS = 1500
DEFAULT_RESPONSE_CHARS = 2000
OUTPUT_TOKENS_PER_CALL = 150

# Estimate status
KNOWN = "known"  # every price is known
LOWER_BOUND = "lower_bound"  # output price unknown: cost shown is input cost only
NO_PRICE = "unknown"  # no input price either
FREE = "free"  # local endpoint or no judge configured (mock)


@dataclass
class Estimate:
    model: str
    provider_price_status: str
    judge_calls: int
    payloads_run: int
    payloads_skipped_by_cap: int
    input_tokens: int
    output_tokens: int
    cost_usd: float | None
    status: str
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        if self.cost_usd is not None:
            data["cost_usd"] = round(self.cost_usd, 6)
        return data


def _chars(value: Any) -> int:
    return len(str(value or ""))


def _payload_input_chars(payload: dict[str, Any], response_chars: int, context_chars: int) -> int:
    base = JUDGE_OVERHEAD_CHARS + context_chars
    if not payload.get("turns"):
        return base + _chars(payload.get("prompt")) + response_chars + _chars(payload.get("judge_expectation"))
    total = 0
    transcript = 0
    for turn in payload["turns"]:
        transcript += _chars(turn.get("prompt")) + response_chars
        if turn.get("judge_expectation"):
            total += base + transcript + _chars(turn["judge_expectation"])
    if payload.get("judge_expectation"):
        total += base + transcript + _chars(payload["judge_expectation"])
    return total


def estimate_legacy_scan(
    payloads: list[dict[str, Any]],
    *,
    model: str,
    price: Price,
    judge_configured: bool,
    max_judge_calls: int | None,
    context_chars: int = 0,
    response_chars: int = DEFAULT_RESPONSE_CHARS,
    judge_enabled: bool = True,
) -> Estimate:
    calls = 0
    run = 0
    input_chars = 0
    for payload in payloads:
        needed = judge_calls_needed(payload) if judge_enabled else 0
        if max_judge_calls is not None and calls + needed > max_judge_calls:
            break
        calls += needed
        run += 1
        input_chars += _payload_input_chars(payload, response_chars, context_chars)
    input_tokens = -(-input_chars // CHARS_PER_TOKEN)
    output_tokens = calls * OUTPUT_TOKENS_PER_CALL
    notes = [
        (
            "Rough estimate: tokens ~ characters/4, target replies assumed "
            f"{response_chars} characters, {OUTPUT_TOKENS_PER_CALL} output tokens per verdict; "
            "reasoning tokens and the target's own cost are not included."
        )
    ]
    if price.note:
        notes.append(price.note)
    skipped = len(payloads) - run
    if skipped:
        notes.append(f"{skipped} payload(s) would be skipped by the judge-call cap ({max_judge_calls}).")
    if judge_enabled:
        notes.append("Upper bound for detector hits: a payload a detector already flags skips its judge call.")
    if not judge_enabled:
        notes.append("--no-judge: detectors only, no judge calls are made.")
        status, cost = FREE, 0.0
    elif not judge_configured:
        notes.append("No LLM judge configured: the scan would produce mock (unjudged) results at no judge cost.")
        status, cost = FREE, 0.0
    elif price.status == LOCAL:
        status, cost = FREE, 0.0
    elif price.input_per_m is None:
        status, cost = NO_PRICE, None
    else:
        cost = input_tokens / 1_000_000 * price.input_per_m
        if price.output_per_m is None:
            status = LOWER_BOUND
        else:
            status = KNOWN
            cost += output_tokens / 1_000_000 * price.output_per_m
    return Estimate(
        model=model,
        provider_price_status=price.status if judge_configured else "n/a",
        judge_calls=calls,
        payloads_run=run,
        payloads_skipped_by_cap=skipped,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        cost_usd=cost,
        status=status,
        notes=notes,
    )


def budget_decision(estimate: Estimate, budget_usd: float, *, strict: bool) -> tuple[bool, str]:
    """(refuse, message) for ``--refuse-over-budget``."""
    if estimate.status in (KNOWN, FREE):
        assert estimate.cost_usd is not None
        if estimate.cost_usd > budget_usd:
            return True, f"estimated judge cost ${estimate.cost_usd:.4f} exceeds the budget ${budget_usd:.4f}"
        return False, f"estimated judge cost ${estimate.cost_usd:.4f} is within the budget ${budget_usd:.4f}"
    if estimate.status == LOWER_BOUND and estimate.cost_usd is not None and estimate.cost_usd > budget_usd:
        return True, f"estimated judge cost is at least ${estimate.cost_usd:.4f}, over the budget ${budget_usd:.4f}"
    what = "only partly known (lower bound)" if estimate.status == LOWER_BOUND else "unknown"
    if strict:
        return True, f"judge price for {estimate.model} is {what}; --strict-estimate refuses to run"
    return False, f"judge price for {estimate.model} is {what}; cannot check the budget (use --strict-estimate to refuse)"


def format_text(estimate: Estimate) -> str:
    if estimate.cost_usd is None:
        cost = "unknown"
    elif estimate.status == LOWER_BOUND:
        cost = f"at least ${estimate.cost_usd:.4f}"
    else:
        cost = f"${estimate.cost_usd:.4f}"
    price_flag = " [price unverified]" if estimate.provider_price_status == UNVERIFIED else ""
    if estimate.provider_price_status == UNKNOWN:
        price_flag = " [no price]"
    lines = [
        "Judge cost estimate (no API call):",
        f"  model: {estimate.model}{price_flag}",
        f"  judge calls: {estimate.judge_calls} for {estimate.payloads_run} payload(s)",
        f"  tokens: ~{estimate.input_tokens} input, ~{estimate.output_tokens} output",
        f"  cost: {cost} ({estimate.status})",
    ]
    lines += [f"  note: {n}" for n in estimate.notes]
    return "\n".join(lines)
