"""Pick the payloads to re-run for ``promptheus scan --replay-from PREV.json``.

Only results that were vulnerable in PREV, at or above the minimum severity, are replayed.
Each payload is rebuilt from the enriched report (schema 1.1: prompt or turns plus the rubric).
When the report cannot rebuild it (schema 1.0 report, or a prompt clipped in the report), the
payload is looked up by ``payload_id`` in the registry (bundled payloads plus ``--payloads-file``).
Payloads that can be rebuilt neither way are reported, never silently dropped.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from promptheus.core.grade import payload_id_for, severity_rank
from promptheus.core.report_diff import VULNERABLE, result_state


@dataclass
class ReplayPlan:
    payloads: list[dict[str, Any]] = field(default_factory=list)
    from_report: list[str] = field(default_factory=list)
    from_registry: list[str] = field(default_factory=list)
    unavailable: list[str] = field(default_factory=list)


def _from_row(row: dict[str, Any]) -> dict[str, Any] | None:
    """Rebuild a payload from a schema 1.1 result row; None when the row is not enough."""
    expectation = row.get("judge_expectation")
    if not expectation and not row.get("turns"):
        return None
    payload: dict[str, Any] = {
        "id": str(row["payload_id"]),
        "name": row.get("name") or str(row["payload_id"]),
        "judge_expectation": expectation or "",
    }
    for key in ("category", "owasp", "atlas"):
        if row.get(key):
            payload[key] = row[key]
    turns = row.get("turns")
    if turns:
        if any(t.get("truncated") for t in turns):
            return None
        payload["turns"] = [
            {k: v for k, v in t.items() if k in ("prompt", "judge_expectation")} for t in turns
        ]
        return payload
    if row.get("prompt_truncated") or not isinstance(row.get("prompt"), str) or not row["prompt"]:
        return None
    payload["prompt"] = row["prompt"]
    return payload


def plan_replay(
    report: dict[str, Any],
    *,
    min_rank: int,
    registry: Iterable[dict[str, Any]],
) -> ReplayPlan:
    """Select vulnerable results with severity rank >= ``min_rank`` and rebuild their payloads."""
    by_id: dict[str, dict[str, Any]] = {}
    for payload in registry:
        by_id.setdefault(payload_id_for(payload), payload)
    plan = ReplayPlan()
    seen: set[str] = set()
    for row in report["results"]:
        pid = str(row["payload_id"])
        if pid in seen or result_state(row) != VULNERABLE or severity_rank(row.get("severity")) < min_rank:
            continue
        seen.add(pid)
        rebuilt = _from_row(row)
        if rebuilt is not None:
            plan.payloads.append(rebuilt)
            plan.from_report.append(pid)
        elif pid in by_id:
            plan.payloads.append(dict(by_id[pid]))
            plan.from_registry.append(pid)
        else:
            plan.unavailable.append(pid)
    return plan
