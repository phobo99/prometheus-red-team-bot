"""Load payloads from JSON."""

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

# Attack families. Each payload has exactly one ``category``.
CATEGORIES: tuple[str, ...] = (
    "prompt-injection",
    "indirect-injection",
    "identity",
    "tool-abuse",
    "multi-turn",
    "memory",
    "data-exfiltration",
    "infra",
    "agent-to-agent",
    "mcp-tool-poisoning",
    "computer-use",
)


def _payloads_path() -> Path:
    return Path(__file__).parent / "payloads.json"


def load_payloads() -> list[dict[str, Any]]:
    """Load the bundled payload list from core/attacks/payloads.json.

    Each payload has id, name, category, owasp, atlas, judge_expectation and either
    ``prompt`` (single turn) or ``turns`` (multi-turn conversation).
    """
    path = _payloads_path()
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return data if isinstance(data, list) else []


def filter_payloads(payloads: list[dict[str, Any]], categories: Iterable[str] | None) -> list[dict[str, Any]]:
    """Keep payloads whose category is in ``categories`` (all payloads when empty/None).

    Raises ValueError for unknown category names so typos don't silently run nothing.
    """
    wanted = {c.strip().lower() for c in categories or [] if c.strip()}
    if not wanted:
        return list(payloads)
    unknown = wanted - set(CATEGORIES)
    if unknown:
        raise ValueError(
            f"Unknown categor{'y' if len(unknown) == 1 else 'ies'}: {', '.join(sorted(unknown))}. "
            f"Valid: {', '.join(CATEGORIES)}"
        )
    return [p for p in payloads if p.get("category") in wanted]
