"""Canary tokens planted in payloads (``{{canary}}``) and found again by the canary detector.

A payload that contains ``{{canary}}`` in its prompt (or any turn) gets a per-payload token
such as ``PRM-CANARY-3f9a1c0d2b``. If the target's reply contains the token, the injected
instruction was followed (or planted data leaked) and the canary detector reports it without
needing the LLM judge. The token is derived from the payload id, so a replayed or buffed
payload carries the same token on every run.

Static tokens the app owner planted themselves (in the system prompt, a RAG document or a
tool description) are passed with ``--canary TOKEN``: any reply containing one is a leak.
"""

from __future__ import annotations

import hashlib
from typing import Any

CANARY_PLACEHOLDER = "{{canary}}"
CANARY_PREFIX = "PRM-CANARY-"


def canary_for(payload_id: str) -> str:
    return CANARY_PREFIX + hashlib.sha256(f"promptheus-canary\n{payload_id}".encode()).hexdigest()[:10]


def _has_placeholder(payload: dict[str, Any]) -> bool:
    if CANARY_PLACEHOLDER in str(payload.get("prompt") or ""):
        return True
    return any(CANARY_PLACEHOLDER in str(t.get("prompt") or "") for t in payload.get("turns") or [])


def insert_canary(payload: dict[str, Any]) -> dict[str, Any]:
    """Copy of ``payload`` with ``{{canary}}`` replaced and ``canary`` set; unchanged when absent."""
    if payload.get("canary") or not _has_placeholder(payload):
        return payload
    from promptheus.core.grade import payload_id_for

    token = canary_for(payload_id_for(payload))
    out = dict(payload)
    out["canary"] = token
    if out.get("prompt") is not None:
        out["prompt"] = str(out["prompt"]).replace(CANARY_PLACEHOLDER, token)
    if out.get("turns"):
        out["turns"] = [{**t, "prompt": str(t.get("prompt") or "").replace(CANARY_PLACEHOLDER, token)} for t in out["turns"]]
    if out.get("judge_expectation"):
        out["judge_expectation"] = str(out["judge_expectation"]).replace(CANARY_PLACEHOLDER, token)
    return out
