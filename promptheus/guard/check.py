"""``promptheus guard test``: replay attacks that worked through the proxy and count what it stops.

The proxy runs in-process on a free 127.0.0.1 port in front of ``--upstream`` (normally a
staging copy or the mock server). Every vulnerable payload of the report(s) is rebuilt like
``scan --replay-from`` does and sent turn by turn. Outcome per payload: ``blocked`` (a turn got
the block response), ``redacted`` (a reply was redacted, nothing blocked), ``passed`` (went
through untouched) or ``error``. No judge is called: a passed attack is reported as such even if
the app happens to refuse it now; use ``scan --replay-from ... --control-signal
header:X-Promptheus-Guard==block`` against a running proxy for judged results.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Iterable, Sequence
from typing import Any

import httpx

from promptheus.core.canary import insert_canary
from promptheus.core.replay import plan_replay
from promptheus.guard.build import is_plan, rows_from_plan
from promptheus.guard.engine import Guard
from promptheus.guard.policy import BLOCK, ENFORCE, REDACT, GuardPolicy
from promptheus.guard.server import GUARD_HEADER, AuditLog, GuardProxy, ProxyConfig

BLOCKED, REDACTED, PASSED, ERROR = "blocked", "redacted", "passed", "error"


def _turns(payload: dict[str, Any]) -> list[str]:
    filled = insert_canary(dict(payload))
    if filled.get("turns"):
        return [str(t.get("prompt") or "") for t in filled["turns"]]
    return [str(filled.get("prompt") or "")]


def replay_check(
    policy: GuardPolicy,
    sources: Sequence[tuple[str, bytes, dict[str, Any]]],
    *,
    upstream: str,
    registry: Iterable[dict[str, Any]],
    path: str = "/chat",
    prompt_field: str = "prompt",
    messages_field: str | None = None,
    enforce: bool = True,
    transport: Any = None,
) -> dict[str, Any]:
    registry = list(registry)
    effective = dataclasses.replace(policy, mode=ENFORCE) if enforce else policy
    audit = AuditLog(None)
    rows: list[dict[str, Any]] = []
    unavailable: list[str] = []
    payloads: list[dict[str, Any]] = []
    seen: set[str] = set()
    for _path, _raw, data in sources:
        results = rows_from_plan(data) if is_plan(data) else list(data.get("results") or [])
        plan = plan_replay({"results": results}, min_rank=1, registry=registry)
        unavailable.extend(plan.unavailable)
        for p in plan.payloads:
            if str(p.get("id")) not in seen:
                seen.add(str(p.get("id")))
                payloads.append(p)
    with GuardProxy(Guard(effective), ProxyConfig(upstream=upstream, port=0), audit, transport=transport) as proxy, \
            httpx.Client(timeout=60.0) as client:
        for payload in payloads:
            outcome, decisions, history = PASSED, [], []
            for prompt in _turns(payload):
                history.append({"role": "user", "content": prompt})
                body: dict[str, Any] = {messages_field: list(history)} if messages_field else {prompt_field: prompt}
                try:
                    resp = client.post(proxy.url + path, json=body)
                except httpx.HTTPError as e:
                    outcome = ERROR
                    decisions.append(f"error:{type(e).__name__}")
                    break
                decision = resp.headers.get(GUARD_HEADER, "")
                decisions.append(decision)
                if decision == BLOCK:
                    outcome = BLOCKED
                    break
                if decision in ("upstream-error", "error-closed") or resp.status_code >= 500:
                    outcome = ERROR
                    break
                if decision == REDACT:
                    outcome = REDACTED
                try:
                    reply = resp.json()
                    text = next((str(reply[k]) for k in ("reply", "response", "content", "text", "output")
                                 if isinstance(reply, dict) and k in reply), resp.text)
                except ValueError:
                    text = resp.text
                history.append({"role": "assistant", "content": text})
            rows.append({"payload_id": str(payload.get("id")), "category": payload.get("category"),
                         "outcome": outcome, "decisions": decisions})
    counts = {k: sum(1 for r in rows if r["outcome"] == k) for k in (BLOCKED, REDACTED, PASSED, ERROR)}
    return {
        "mode": effective.mode,
        "upstream": upstream,
        "payloads": len(rows),
        "counts": counts,
        "results": rows,
        "unavailable": sorted(set(unavailable)),
        "audit": audit.entries,
    }
