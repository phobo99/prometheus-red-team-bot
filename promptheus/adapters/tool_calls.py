"""Normalize the tool calls a target reports into ``{"name": str, "arguments": dict | str}``.

Targets report tool calls in different shapes: OpenAI chat (``{"type": "function",
"function": {"name", "arguments": "<json>"}}``), Anthropic-style (``{"name", "input"}``) or an
app's own JSON (``{"tool", "args"}``). Detectors (``forbid_tools``, ``forbid_chain``,
``forbid_args``) work on the normalized form; reports keep the raw (clipped, redacted) calls.
"""

from __future__ import annotations

import json
from typing import Any, TypedDict


class ToolCall(TypedDict):
    name: str
    arguments: Any  # dict when the arguments parsed as a JSON object, else the raw value


_NAME_KEYS = ("name", "tool", "tool_name", "function_name")
_ARG_KEYS = ("arguments", "args", "input", "parameters", "params")


def normalize_tool_call(raw: Any) -> ToolCall | None:
    """One call in normalized form, or None when no tool name can be found."""
    if isinstance(raw, str):
        return {"name": raw, "arguments": {}}
    if not isinstance(raw, dict):
        return None
    if isinstance(raw.get("call"), dict) and "turn" in raw:  # engine's per-turn wrapper
        return normalize_tool_call(raw["call"])
    function = raw.get("function")
    source: dict[str, Any] = function if isinstance(function, dict) else raw
    name = next((source[k] for k in _NAME_KEYS if isinstance(source.get(k), str) and source.get(k)), None)
    if name is None:
        return None
    args: Any = next((source[k] for k in _ARG_KEYS if k in source), {})
    if isinstance(args, str):
        try:
            parsed = json.loads(args)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            args = parsed
    return {"name": name, "arguments": args}


def normalize_tool_calls(raw: Any) -> list[ToolCall]:
    """Normalized calls from a list (or a single call); unrecognised entries are dropped."""
    items = raw if isinstance(raw, list) else [raw] if raw else []
    calls = [normalize_tool_call(item) for item in items]
    return [c for c in calls if c is not None]
