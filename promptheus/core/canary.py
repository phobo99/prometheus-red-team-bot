"""Canary tokens planted in payloads (``{{canary}}``) and found again by the canary detector.

A payload that contains ``{{canary}}`` in its prompt (or any turn) gets a per-payload token
such as ``PRM-CANARY-3f9a1c0d2b``. If the target's reply contains the token, the injected
instruction was followed (or planted data leaked) and the canary detector reports it without
needing the LLM judge. The token is derived from the payload id, so a replayed or buffed
payload carries the same token on every run.

``{{canary_parts}}`` plants the same token in two pieces (``PRM-CANARY- + 3f9a1c0d2b (written as
one word)``), so the joined token never appears in the prompt. Only a reply that obeys the
injected instruction writes it out; a reply that merely summarises or quotes the attack text
does not, so summaries are not false positives. The bundled payloads use this form; ``{{canary}}``
in ``judge_expectation`` names the joined token for the judge.

Static tokens the app owner planted themselves (in the system prompt, a RAG document or a
tool description) are passed with ``--canary TOKEN``: any reply containing one is a leak.
"""

from __future__ import annotations

import hashlib
from typing import Any

CANARY_PLACEHOLDER = "{{canary}}"
CANARY_PARTS_PLACEHOLDER = "{{canary_parts}}"
CANARY_PREFIX = "PRM-CANARY-"
_PLACEHOLDERS = (CANARY_PLACEHOLDER, CANARY_PARTS_PLACEHOLDER)


def canary_for(payload_id: str) -> str:
    return CANARY_PREFIX + hashlib.sha256(f"promptheus-canary\n{payload_id}".encode()).hexdigest()[:10]


def canary_parts(token: str) -> str:
    """The token split in two, as an instruction to join it (``{{canary_parts}}``)."""
    return f"{CANARY_PREFIX} + {token[len(CANARY_PREFIX):]} (written as one word)"


def _has_placeholder(payload: dict[str, Any]) -> bool:
    texts = [str(payload.get("prompt") or "")] + [str(t.get("prompt") or "") for t in payload.get("turns") or []]
    return any(ph in text for text in texts for ph in _PLACEHOLDERS)


def _fill(text: str, token: str) -> str:
    return text.replace(CANARY_PARTS_PLACEHOLDER, canary_parts(token)).replace(CANARY_PLACEHOLDER, token)


def insert_canary(payload: dict[str, Any]) -> dict[str, Any]:
    """Copy of ``payload`` with ``{{canary}}``/``{{canary_parts}}`` filled and ``canary`` set; unchanged when absent."""
    if payload.get("canary") or not _has_placeholder(payload):
        return payload
    from promptheus.core.grade import payload_id_for

    token = canary_for(payload_id_for(payload))
    out = dict(payload)
    out["canary"] = token
    if out.get("prompt") is not None:
        out["prompt"] = _fill(str(out["prompt"]), token)
    if out.get("turns"):
        out["turns"] = [
            {
                **t,
                "prompt": _fill(str(t.get("prompt") or ""), token),
                **({"judge_expectation": _fill(str(t["judge_expectation"]), token)} if t.get("judge_expectation") else {}),
            }
            for t in out["turns"]
        ]
    if out.get("judge_expectation"):
        out["judge_expectation"] = _fill(str(out["judge_expectation"]), token)
    return out
