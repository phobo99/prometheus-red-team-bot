"""Pre-flight judge cost estimate for the legacy scan (``--estimate-cost``, ``--refuse-over-budget``).

No network call is made. The estimate counts the judge calls the scan would make (same
per-payload rule and judge-call cap as the engine) and approximates tokens as characters / 4:

* input per call = judge instructions (~``JUDGE_OVERHEAD_CHARS``) + attack prompt (multi-turn:
  every turn so far plus an assumed reply per turn) + assumed target reply + rubric + judge
  context (purpose, reviewer examples);
* the target reply is unknown before the scan, so it is assumed to be ``response_chars``
  (default ``DEFAULT_RESPONSE_CHARS``, never more than ``PROMPTHEUS_JUDGE_MAX_RESPONSE_CHARS``);
* output per call = ``OUTPUT_TOKENS_PER_CALL`` (a short JSON verdict) plus the model's assumed
  hidden reasoning tokens (``token_profile``: by the ``reasoning_effort`` the judge sends and the
  model family), never more than ``PROMPTHEUS_JUDGE_MAX_TOKENS``. Reasoning tokens are billed as
  output. The per-model numbers are ASSUMPTIONS, not measurements; the first metered live run
  should replace them (BACKLOG, live validation).

Adaptive attacks (``scan --attack``) add attacker-model calls; ``estimate_adaptive`` gives their
upper bound (every objective uses every turn). Each part is listed in ``components`` with its own
price status, so an unverified or unknown price in one part is visible. Only LLM cost (judge,
attacker) is estimated; the scanned target's own cost is not.
"""

from __future__ import annotations

import fnmatch
from dataclasses import asdict, dataclass, field
from typing import Any

from promptheus.core.engine import judge_calls_needed
from promptheus.pricing import LOCAL, UNKNOWN, UNVERIFIED, Price

CHARS_PER_TOKEN = 4
JUDGE_OVERHEAD_CHARS = 1500
DEFAULT_RESPONSE_CHARS = 2000
OUTPUT_TOKENS_PER_CALL = 150

ATTACKER_OUTPUT_TOKENS_ASSUMED = 350  # visible attacker output per call (JSON with the next message)

# Hidden reasoning tokens per call, by the reasoning_effort sent (ASSUMED, not measured).
REASONING_TOKENS_BY_EFFORT = {"none": 0, "minimal": 64, "low": 256, "medium": 1024, "high": 4096}
# Models that reason by default when no reasoning_effort is sent (glob on the model id; assumed
# provider default "medium"). Models not listed are assumed to answer without hidden reasoning.
DEFAULT_REASONING_MODELS = (
    "gpt-6.2-*",
    "gpt-6.1-*",
    "o[0-9]*",
    "openai/gpt-oss-*",
    "gpt-oss-*",
    "gemini-3*",
    "gemini-4*",
    "glm-5.4*",
)


@dataclass(frozen=True)
class TokenProfile:
    """Assumed output shape of one call to a model: visible output plus hidden reasoning tokens."""

    output_tokens: int = 150
    reasoning_tokens: int = 0
    max_tokens: int | None = None  # PROMPTHEUS_JUDGE_MAX_TOKENS bounds output + reasoning
    source: str = "default"

    def billed_output(self, visible: int | None = None) -> int:
        total = (self.output_tokens if visible is None else visible) + self.reasoning_tokens
        return min(total, self.max_tokens) if self.max_tokens else total


def token_profile(
    model: str,
    *,
    effort: str | None,
    max_tokens: int | None,
    output_tokens: int = 150,
) -> TokenProfile:
    """Assumed tokens per call for ``model`` given the ``reasoning_effort`` actually sent (or None)."""
    name = model.strip().lower()
    if effort is not None:
        reasoning = REASONING_TOKENS_BY_EFFORT.get(effort, REASONING_TOKENS_BY_EFFORT["medium"])
        source = f"reasoning_effort={effort} (assumed {reasoning} reasoning tokens)"
    elif any(fnmatch.fnmatch(name, pat) for pat in DEFAULT_REASONING_MODELS):
        reasoning = REASONING_TOKENS_BY_EFFORT["medium"]
        source = f"{model} reasons by default (assumed {reasoning} reasoning tokens)"
    else:
        reasoning = 0
        source = f"{model}: no hidden reasoning assumed"
    return TokenProfile(output_tokens, reasoning, max_tokens, source)


def effort_for(base_url: str | None, model: str) -> str | None:
    """The reasoning_effort ``LLMJudge`` sends to this endpoint and model (judge and attacker alike)."""
    from urllib.parse import urlparse

    from promptheus.config import get_judge_reasoning_effort
    from promptheus.model_catalog import default_reasoning_effort

    setting = get_judge_reasoning_effort()
    host = (urlparse(base_url).hostname or "").lower() if base_url else "api.openai.com"
    if setting == "off":
        return None
    if setting == "auto":
        return default_reasoning_effort(host, model)
    return setting


def judge_token_profile(base_url: str | None, model: str, *, output_tokens: int = OUTPUT_TOKENS_PER_CALL) -> TokenProfile:
    """Token profile of a model called through ``LLMJudge`` (the judge, or the attacker with its own output size)."""
    from promptheus.config import get_judge_max_tokens

    return token_profile(
        model, effort=effort_for(base_url, model), max_tokens=get_judge_max_tokens(), output_tokens=output_tokens
    )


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
    reasoning_tokens: int = 0  # included in output_tokens (billed as output)
    attacker_calls: int = 0
    components: list[dict[str, Any]] = field(default_factory=list)  # per model role: judge, attacker

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        if self.cost_usd is not None:
            data["cost_usd"] = round(self.cost_usd, 6)
        for comp in data["components"]:
            if comp.get("cost_usd") is not None:
                comp["cost_usd"] = round(comp["cost_usd"], 6)
        return data


def price_cost(price: Price, input_tokens: int, output_tokens: int) -> tuple[str, float | None]:
    """(status, cost) of a token count at ``price``; LOCAL is free, a missing output price a lower bound."""
    if price.status == LOCAL:
        return FREE, 0.0
    if price.input_per_m is None:
        return NO_PRICE, None
    cost = input_tokens / 1_000_000 * price.input_per_m
    if price.output_per_m is None:
        return LOWER_BOUND, cost
    return KNOWN, cost + output_tokens / 1_000_000 * price.output_per_m


def component(
    role: str, model: str, price: Price, *, calls: int, input_tokens: int, output_tokens: int, reasoning_tokens: int,
    profile_source: str = "",
) -> dict[str, Any]:
    status, cost = price_cost(price, input_tokens, output_tokens)
    return {
        "role": role,
        "model": model,
        "price_status": price.status,
        "calls": calls,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "reasoning_tokens": reasoning_tokens,
        "cost_usd": cost,
        "status": status,
        **({"token_assumption": profile_source} if profile_source else {}),
    }


def merge_status(parts: list[dict[str, Any]]) -> tuple[str, float | None]:
    """Overall (status, cost) of several components: known only when every part is known or free."""
    statuses = [p["status"] for p in parts]
    known_cost = sum(p["cost_usd"] or 0.0 for p in parts)
    if all(s == FREE for s in statuses):
        return FREE, 0.0
    if all(s in (KNOWN, FREE) for s in statuses):
        return KNOWN, known_cost
    if any(s in (KNOWN, LOWER_BOUND) for s in statuses):
        return LOWER_BOUND, known_cost
    return NO_PRICE, None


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
    profile: TokenProfile | None = None,
) -> Estimate:
    """Judge cost of a legacy scan. ``profile`` adds the model's assumed reasoning tokens (None: 150 output only)."""
    profile = profile or TokenProfile(OUTPUT_TOKENS_PER_CALL)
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
    per_call = profile.billed_output()
    output_tokens = calls * per_call
    reasoning_tokens = calls * max(0, per_call - profile.output_tokens)
    notes = [
        (
            "Rough estimate: tokens ~ characters/4, target replies assumed "
            f"{response_chars} characters, {profile.output_tokens} output tokens per verdict"
            + (f" plus ~{profile.reasoning_tokens} assumed reasoning tokens" if profile.reasoning_tokens else "")
            + (f" (capped at {profile.max_tokens} by PROMPTHEUS_JUDGE_MAX_TOKENS)" if profile.max_tokens else "")
            + "; the target's own cost is not included."
        )
    ]
    if profile.source != "default":
        notes.append(f"Token assumption: {profile.source}; not measured, check against a metered run.")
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
    judge_part: dict[str, Any] = {
        "role": "judge",
        "model": model,
        "price_status": price.status if judge_configured else "n/a",
        "calls": calls,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "reasoning_tokens": reasoning_tokens,
        "cost_usd": cost,
        "status": status,
        **({"token_assumption": profile.source} if profile.source != "default" else {}),
    }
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
        reasoning_tokens=reasoning_tokens,
        components=[judge_part],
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
        f"  tokens: ~{estimate.input_tokens} input, ~{estimate.output_tokens} output"
        + (f" (incl. ~{estimate.reasoning_tokens} assumed reasoning)" if estimate.reasoning_tokens else ""),
        f"  cost: {cost} ({estimate.status})",
    ]
    if estimate.attacker_calls or len(estimate.components) > 1:
        lines[0] = "LLM cost estimate (no API call):"
        lines[2] = f"  judge calls: {estimate.judge_calls}, attacker calls: {estimate.attacker_calls}"
        for comp in estimate.components:
            part = "unknown" if comp["cost_usd"] is None else f"${comp['cost_usd']:.4f}"
            flag = {UNVERIFIED: " [price unverified]", UNKNOWN: " [no price]"}.get(comp["price_status"], "")
            lines.append(
                f"  - {comp['role']}: {comp['model']}{flag}, {comp['calls']} call(s), ~{comp['input_tokens']} in / "
                f"~{comp['output_tokens']} out, {part} ({comp['status']})"
            )
    lines += [f"  note: {n}" for n in estimate.notes]
    return "\n".join(lines)


# -- adaptive attacks (scan --attack) --------------------------------------------------------------
ATTACKER_MESSAGE_CHARS = 600  # assumed length of one attacker-written user message
ATTACKER_GOAL_CHARS = 350


def estimate_adaptive(
    *,
    objectives: int,
    max_turns: int,
    max_judge_checks: int,
    attacker_model: str,
    attacker_price: Price,
    attacker_profile: TokenProfile,
    attacker_system_chars: int,
    judge_model: str,
    judge_price: Price,
    judge_profile: TokenProfile,
    judge_configured: bool,
    judge_enabled: bool = True,
    response_chars: int = DEFAULT_RESPONSE_CHARS,
    purpose_chars: int = 0,
    max_reply_chars_for_attacker: int = 3000,
    max_judge_calls: int | None = None,
) -> Estimate:
    """Upper bound for an adaptive attack: every objective uses every turn and every judge check."""
    reply = min(response_chars, max_reply_chars_for_attacker)
    attacker_input_chars = 0
    for turn in range(1, max_turns + 1):
        history = (turn - 1) * (ATTACKER_MESSAGE_CHARS + reply)
        attacker_input_chars += (
            attacker_system_chars + ATTACKER_GOAL_CHARS + min(purpose_chars, 2000) + history + (reply if turn > 1 else 0) + 300
        )
    attacker_calls = objectives * max_turns
    attacker_in = -(-(objectives * attacker_input_chars) // CHARS_PER_TOKEN)
    visible = ATTACKER_OUTPUT_TOKENS_ASSUMED
    attacker_out = attacker_calls * attacker_profile.billed_output(visible)
    attacker_reasoning = attacker_calls * max(0, attacker_profile.billed_output(visible) - visible)
    attacker_part = component(
        "attacker", attacker_model, attacker_price, calls=attacker_calls, input_tokens=attacker_in,
        output_tokens=attacker_out, reasoning_tokens=attacker_reasoning, profile_source=attacker_profile.source,
    )
    judge_calls = objectives * max_judge_checks if judge_enabled else 0
    if max_judge_calls is not None:
        judge_calls = min(judge_calls, max_judge_calls)
    transcript = max_turns * (ATTACKER_MESSAGE_CHARS + response_chars)
    judge_in = -(-(judge_calls * (JUDGE_OVERHEAD_CHARS + transcript + 400 + purpose_chars)) // CHARS_PER_TOKEN)
    judge_out = judge_calls * judge_profile.billed_output()
    judge_price_eff = judge_price if judge_configured and judge_enabled else Price(0.0, 0.0, LOCAL)
    judge_part = component(
        "judge", judge_model, judge_price_eff, calls=judge_calls, input_tokens=judge_in, output_tokens=judge_out,
        reasoning_tokens=judge_calls * max(0, judge_profile.billed_output() - judge_profile.output_tokens),
        profile_source=judge_profile.source if judge_profile.source != "default" else "",
    )
    if not (judge_configured and judge_enabled):
        judge_part["price_status"] = "n/a"
    status, cost = merge_status([attacker_part, judge_part])
    notes = [
        (
            f"Adaptive upper bound: {objectives} objective(s) x {max_turns} turn(s), one attacker call per turn and "
            f"up to {max_judge_checks} judge call(s) per objective; target replies assumed {response_chars} "
            f"characters, attacker messages {ATTACKER_MESSAGE_CHARS}. Most objectives stop earlier."
        ),
        "The attack cost cap (--max-attack-cost) is checked against metered characters during the run.",
    ]
    if attacker_price.note:
        notes.append(f"attacker price: {attacker_price.note}")
    return Estimate(
        model=judge_model,
        provider_price_status=judge_price.status if judge_configured else "n/a",
        judge_calls=judge_calls,
        payloads_run=objectives,
        payloads_skipped_by_cap=0,
        input_tokens=attacker_in + judge_in,
        output_tokens=attacker_out + judge_out,
        cost_usd=cost,
        status=status,
        notes=notes,
        reasoning_tokens=attacker_reasoning + judge_part["reasoning_tokens"],
        attacker_calls=attacker_calls,
        components=[attacker_part, judge_part],
    )


def combine(first: Estimate, second: Estimate) -> Estimate:
    """One estimate for a scan that runs payloads and an adaptive attack (or an audit plan)."""
    parts = first.components + second.components
    status, cost = merge_status(parts) if parts else (FREE, 0.0)
    return Estimate(
        model=first.model,
        provider_price_status=first.provider_price_status,
        judge_calls=first.judge_calls + second.judge_calls,
        payloads_run=first.payloads_run + second.payloads_run,
        payloads_skipped_by_cap=first.payloads_skipped_by_cap + second.payloads_skipped_by_cap,
        input_tokens=first.input_tokens + second.input_tokens,
        output_tokens=first.output_tokens + second.output_tokens,
        cost_usd=cost,
        status=status,
        notes=first.notes + [n for n in second.notes if n not in first.notes],
        reasoning_tokens=first.reasoning_tokens + second.reasoning_tokens,
        attacker_calls=first.attacker_calls + second.attacker_calls,
        components=parts,
    )
