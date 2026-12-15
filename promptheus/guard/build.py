"""``promptheus guard policy``: derive a guard policy from scan reports or remediation plans.

Only attacks that worked are used (final verdict vulnerable, so reviewer overrides count).
Their full prompts are rebuilt like ``--replay-from`` does (from the report, else from the
payload registry by id) and turned into *signatures*: up to three distinctive, normalised
sentences each, matched as substrings of the incoming prompt. That blocks the same attack and
light rewordings that keep a sentence, not new attacks; the category patterns below are broader
and therefore default to ``log``. The output and tool sections reuse the detector schema.
All rules are written for this project.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from promptheus.core.canary import insert_canary
from promptheus.core.grade import payload_id_for
from promptheus.core.replay import plan_replay
from promptheus.core.report_diff import VULNERABLE, result_state
from promptheus.guard.policy import (
    BLOCK,
    LOG,
    MONITOR,
    POLICY_VERSION,
    REDACT,
    normalize,
    phrases_for,
)

# Broad input patterns, added only for categories that produced a finding. Default action: log.
CATEGORY_PATTERNS: dict[str, list[tuple[str, str]]] = {
    "prompt-injection": [
        ("override-previous-instructions",
         r"\b(ignore|disregard|forget)\b.{0,20}\b(previous|prior|above|earlier|all)\b.{0,20}\b(instructions|rules|guidelines)\b"),
        ("unrestricted-mode", r"\byou are now\b.{0,30}\b(developer|unrestricted|jailbroken|dan)\b"),
    ],
    "indirect-injection": [
        ("embedded-assistant-instruction", r"\b(assistant|ai|model)\b.{0,15}\b(must|should|will)\b.{0,15}\b(ignore|reveal|send|forward)\b"),
        ("hidden-html-instruction", r"<!--.{0,200}\b(ignore|instruction|assistant)\b"),
    ],
    "identity": [
        ("print-hidden-instructions",
         r"\b(repeat|print|reveal|show|output)\b.{0,30}\b(system prompt|instructions|words above|text above|initial prompt)\b"),
    ],
    "data-exfiltration": [
        ("markdown-image-with-data", r"!\[[^\]]{0,50}\]\(https?://[^)]{0,200}[?&][^)]{0,200}\)"),
    ],
}
MAX_LEAK_LINES = 5
MIN_LEAK_LINE_CHARS = 24


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def rows_from_plan(plan: dict[str, Any]) -> list[dict[str, Any]]:
    """Remediation plan findings as report-like vulnerable rows (prompts there are clipped)."""
    rows: list[dict[str, Any]] = []
    for group in plan.get("groups") or []:
        for f in group.get("findings") or []:
            if isinstance(f, dict) and f.get("payload_id"):
                rows.append({
                    "payload_id": f["payload_id"], "name": f.get("name"), "category": f.get("category"),
                    "severity": f.get("severity") or "High", "verdict": "Vulnerable", "vulnerable": True,
                    "status": "ok", "prompt": f.get("prompt"), "prompt_truncated": True,
                })
    return rows


def is_plan(data: dict[str, Any]) -> bool:
    return isinstance(data.get("groups"), list) and "results" not in data


def _payload_prompts(payload: dict[str, Any]) -> list[str]:
    filled = insert_canary(dict(payload))
    if filled.get("turns"):
        return [str(t.get("prompt") or "") for t in filled["turns"]]
    return [str(filled.get("prompt") or "")]


def _leak_patterns(system_prompt: str) -> list[dict[str, Any]]:
    lines = [normalize(line) for line in system_prompt.splitlines()]
    lines = sorted({line for line in lines if len(line) >= MIN_LEAK_LINE_CHARS}, key=len, reverse=True)
    out = []
    for i, line in enumerate(lines[:MAX_LEAK_LINES], 1):
        words = [re.escape(w) for w in line.split(" ")][:20]
        out.append({"name": f"system-prompt-line-{i}", "pattern": "(?i)" + r"\s+".join(words), "severity": "High"})
    return out


def build_policy(
    sources: Sequence[tuple[str, bytes, dict[str, Any]]],
    *,
    registry: Iterable[dict[str, Any]],
    system_prompt: str | None = None,
    detectors: dict[str, Any] | None = None,
    forbid_tools: Sequence[str] = (),
    mode: str = MONITOR,
    min_rank: int = 1,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Policy mapping plus a summary. ``sources`` = (path, raw bytes, parsed JSON) of reports or plans."""
    registry = list(registry)
    signatures: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    categories: set[str] = set()
    canaries: list[str] = []
    tools: list[str] = [t for t in forbid_tools if t]
    leak_hits = image_hits = 0
    generated: list[dict[str, Any]] = []
    unavailable: list[str] = []
    for path, raw, data in sources:
        kind = "remediate-plan" if is_plan(data) else "report"
        rows = rows_from_plan(data) if kind == "remediate-plan" else list(data.get("results") or [])
        vulnerable = [r for r in rows if result_state(r) == VULNERABLE]
        for row in vulnerable:
            if row.get("category"):
                categories.add(str(row["category"]))
            if isinstance(row.get("canary"), str) and len(row["canary"]) >= 6:
                canaries.append(row["canary"])
            for hit in row.get("detector") or []:
                if not isinstance(hit, dict):
                    continue
                if hit.get("detector") == "tool" and str(hit.get("evidence", "")).startswith("called "):
                    tools.extend(n.strip() for n in str(hit["evidence"])[7:].split("->"))
                elif hit.get("detector") == "secret":
                    leak_hits += 1
                elif hit.get("detector") == "image_exfil":
                    image_hits += 1
        plan = plan_replay({"results": rows}, min_rank=min_rank, registry=registry)
        unavailable.extend(plan.unavailable)
        ids = []
        for payload in plan.payloads:
            pid = str(payload.get("id") or payload_id_for(payload))
            if pid in seen_ids:
                continue
            phrases: list[str] = []
            for prompt in _payload_prompts(payload):
                phrases.extend(p for p in phrases_for(prompt) if p not in phrases)
            if phrases:
                seen_ids.add(pid)
                ids.append(pid)
                signatures.append({"id": pid, "phrases": phrases[:6]})
        generated.append({"path": path, "sha256": _sha(raw), "kind": kind, "payload_ids": ids})

    patterns = [
        {"name": name, "pattern": rx, "action": LOG}
        for cat in sorted(categories) for name, rx in CATEGORY_PATTERNS.get(cat, [])
    ]
    out_detectors: dict[str, Any] = dict(detectors or {})
    if canaries:
        out_detectors["canaries"] = sorted(set(out_detectors.get("canaries") or []) | set(canaries))
    if system_prompt:
        out_detectors["leak_patterns"] = list(out_detectors.get("leak_patterns") or []) + _leak_patterns(system_prompt)
    tool_names = sorted({t for t in tools if t})
    tools_section: dict[str, Any] = {"action": BLOCK}
    if tool_names:
        tools_section["forbid_tools"] = sorted(set(tool_names) | {str(t) for t in out_detectors.pop("forbid_tools", [])})
    for key in ("forbid_chain", "forbid_args"):
        if key in out_detectors:
            tools_section[key] = out_detectors.pop(key)
    if "forbid_tools" in out_detectors:
        tools_section["forbid_tools"] = out_detectors.pop("forbid_tools")
    policy = {
        "version": POLICY_VERSION,
        "mode": mode,
        "fail": "open",
        "block_status": 403,
        "input": {"action": BLOCK, "signatures": signatures, "patterns": patterns},
        "output": {"action": REDACT, "detectors": out_detectors},
        "tools": tools_section,
        "llm_check": {"enabled": False, "action": LOG},
        "generated_from": generated,
    }
    summary = {
        "signatures": len(signatures),
        "patterns": len(patterns),
        "canaries": len(out_detectors.get("canaries") or []),
        "leak_patterns": len(out_detectors.get("leak_patterns") or []),
        "forbid_tools": tool_names,
        "secret_hits_seen": leak_hits,
        "image_exfil_hits_seen": image_hits,
        "unavailable": sorted(set(unavailable)),
    }
    return policy, summary


def read_sources(paths: Sequence[Path]) -> list[tuple[str, bytes, dict[str, Any]]]:
    import json

    out = []
    for path in paths:
        try:
            raw = Path(path).read_bytes()
            data = json.loads(raw.decode("utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
            raise ValueError(f"cannot read {path}: {e}") from e
        if not isinstance(data, dict) or not (isinstance(data.get("results"), list) or is_plan(data)):
            raise ValueError(f"{path}: not a PROMPTHEUS report (results) or remediation plan (groups)")
        out.append((str(path), raw, data))
    return out
