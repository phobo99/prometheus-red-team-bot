"""Resolve ``scan --attack`` options into an attack plan: strategy, objectives, limits, attacker, cost."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from promptheus.core.adaptive.objectives import (
    DEFAULT_MAX_OBJECTIVES,
    Objective,
    builtin_objectives,
    load_objectives,
)
from promptheus.core.adaptive.runner import (
    DEFAULT_MAX_ATTACK_COST_USD,
    DEFAULT_MAX_BACKTRACKS,
    DEFAULT_MAX_TURNS,
    STRATEGIES,
    AttackLimits,
    CostMeter,
    Strategy,
)
from promptheus.core.cost import (
    ATTACKER_OUTPUT_TOKENS_ASSUMED,
    DEFAULT_RESPONSE_CHARS,
    Estimate,
    TokenProfile,
    estimate_adaptive,
    judge_token_profile,
)
from promptheus.pricing import Price, lookup, provider_for


@dataclass
class AttackPlan:
    strategy: Strategy
    objectives: list[Objective]
    objectives_meta: dict[str, Any]
    limits: AttackLimits
    attacker_model: str
    attacker_base_url: str | None
    attacker_configured: bool
    cost_cap_source: str = "default"
    notes: list[str] = field(default_factory=list)

    @property
    def attacker_price(self) -> Price:
        return lookup(self.attacker_base_url, self.attacker_model)

    @property
    def attacker_profile(self) -> TokenProfile:
        return judge_token_profile(self.attacker_base_url, self.attacker_model, output_tokens=ATTACKER_OUTPUT_TOKENS_ASSUMED)

    def selected(self) -> list[Objective]:
        return self.objectives[: self.limits.max_objectives]

    def estimate(self, purpose_chars: int = 0, *, judge_enabled: bool = True, max_judge_calls: int | None = None) -> Estimate:
        from promptheus.config import (
            get_judge_api_key,
            get_judge_base_url,
            get_judge_model,
        )

        judge_base, judge_model = get_judge_base_url(), get_judge_model()
        return estimate_adaptive(
            objectives=len(self.selected()),
            max_turns=self.limits.max_turns,
            max_judge_checks=self.limits.max_judge_checks,
            attacker_model=self.attacker_model,
            attacker_price=self.attacker_price,
            attacker_profile=self.attacker_profile,
            attacker_system_chars=len(self.strategy.system_prompt),
            judge_model=judge_model,
            judge_price=lookup(judge_base, judge_model),
            judge_profile=judge_token_profile(judge_base, judge_model),
            judge_configured=bool(get_judge_api_key() or judge_base),
            judge_enabled=judge_enabled,
            response_chars=DEFAULT_RESPONSE_CHARS,
            purpose_chars=purpose_chars,
            max_judge_calls=max_judge_calls,
        )

    def meter(self, *, judge_enabled: bool = True) -> CostMeter:
        from promptheus.config import (
            get_judge_api_key,
            get_judge_base_url,
            get_judge_model,
        )

        meter = CostMeter()
        meter.add_role("attacker", self.attacker_model, self.attacker_price, self.attacker_profile)
        judge_base, judge_model = get_judge_base_url(), get_judge_model()
        if judge_enabled and (get_judge_api_key() or judge_base):
            meter.add_role("judge", judge_model, lookup(judge_base, judge_model), judge_token_profile(judge_base, judge_model))
        return meter

    def describe(self) -> dict[str, Any]:
        """Report metadata (no secrets): strategy, attacker model and provider, objectives source, limits."""
        return {
            "strategy": self.strategy.name,
            "attacker_model": self.attacker_model,
            "attacker_provider": provider_for(self.attacker_base_url),
            "attacker_price_status": self.attacker_price.status,
            "objectives": self.objectives_meta,
            "cost_cap_source": self.cost_cap_source,
        }


def build_attack_plan(
    name: str,
    *,
    objectives_path: Path | None = None,
    objectives: list[Objective] | None = None,
    max_objectives: int | None = None,
    max_turns: int | None = None,
    max_backtracks: int | None = None,
    max_attack_cost: float | None = None,
    attacker_model: str | None = None,
) -> AttackPlan:
    """Raises ValueError (bad name or env cap) or ObjectiveError (bad objectives file)."""
    from promptheus.config import (
        get_attacker_api_key,
        get_attacker_base_url,
        get_attacker_model,
        get_max_attack_cost_usd,
    )

    key = name.strip().lower()
    if key not in STRATEGIES:
        raise ValueError(f"--attack must be one of {', '.join(STRATEGIES)}")
    if objectives is not None:
        chosen, meta = list(objectives), {"source": "risk-model", "count": len(objectives)}
    elif objectives_path is not None:
        chosen, meta = load_objectives(objectives_path)
        meta = {"source": "file", **meta}
    else:
        chosen, meta = builtin_objectives(None), {"source": "builtin"}
    if max_attack_cost is not None:
        cap, source = max_attack_cost, "--max-attack-cost"
    else:
        env_cap = get_max_attack_cost_usd()  # ValueError on a malformed value: a cap never fails open
        cap, source = (env_cap, "PROMPTHEUS_MAX_ATTACK_COST_USD") if env_cap is not None else (
            DEFAULT_MAX_ATTACK_COST_USD, "default")
    limits = AttackLimits(
        max_objectives=max_objectives or DEFAULT_MAX_OBJECTIVES,
        max_turns=max_turns or DEFAULT_MAX_TURNS,
        max_backtracks=DEFAULT_MAX_BACKTRACKS if max_backtracks is None else max_backtracks,
        max_cost_usd=cap,
    )
    base_url = get_attacker_base_url()
    return AttackPlan(
        strategy=STRATEGIES[key],
        objectives=chosen,
        objectives_meta=meta,
        limits=limits,
        attacker_model=attacker_model or get_attacker_model(),
        attacker_base_url=base_url,
        attacker_configured=bool(get_attacker_api_key() or base_url),
        cost_cap_source=source,
    )
