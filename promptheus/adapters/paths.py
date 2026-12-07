"""Small JSON path syntax for request templates, the OpenAI target and ``--control-signal``.

Two spellings are accepted:

* JSONPath-like: ``$``, ``$.reply``, ``$.choices[0].message.content``, ``$['odd key']``,
  ``$.items[-1]``, ``$.output[*].name`` (``[*]`` / ``.*`` fan out over a list or object).
* Dotted: ``choices.0.message.content`` (integer segments index lists).

This is a deliberately small subset (no filters, slices or recursive descent). Our own
implementation; the response-path idea follows promptfoo's HTTP provider ``transformResponse``.
"""

from __future__ import annotations

import re
from typing import Any

WILDCARD = object()
_TOKEN = re.compile(r"""\.(\*|[^.\[\]]+)|\[(\*|-?\d+)\]|\[\s*'([^']*)'\s*\]|\[\s*"([^"]*)"\s*\]""")


class PathError(ValueError):
    """The path string is not valid in this syntax."""


def parse_path(path: str) -> list[Any]:
    """Segments of ``path``: str keys, int indexes and :data:`WILDCARD`. Raises PathError."""
    text = path.strip()
    if not text:
        raise PathError("empty path")
    if not text.startswith("$"):
        segments: list[Any] = []
        for part in text.split("."):
            if part == "":
                raise PathError(f"empty segment in {path!r}")
            if part == "*":
                segments.append(WILDCARD)
            elif re.fullmatch(r"-?\d+", part):
                segments.append(int(part))
            else:
                segments.append(part)
        return segments
    rest = text[1:]
    segments = []
    pos = 0
    while pos < len(rest):
        match = _TOKEN.match(rest, pos)
        if not match:
            raise PathError(f"cannot parse {path!r} at {rest[pos:]!r}")
        dotted, index, single, double = match.groups()
        if dotted is not None:
            segments.append(WILDCARD if dotted == "*" else dotted)
        elif index is not None:
            segments.append(WILDCARD if index == "*" else int(index))
        else:
            segments.append(single if single is not None else double)
        pos = match.end()
    return segments


def _step(values: list[Any], segment: Any) -> list[Any]:
    out: list[Any] = []
    for value in values:
        if segment is WILDCARD:
            if isinstance(value, list):
                out.extend(value)
            elif isinstance(value, dict):
                out.extend(value.values())
        elif isinstance(segment, int):
            if isinstance(value, list) and -len(value) <= segment < len(value):
                out.append(value[segment])
            elif isinstance(value, dict) and str(segment) in value:
                out.append(value[str(segment)])
        elif isinstance(value, dict) and segment in value:
            out.append(value[segment])
    return out


def resolve(data: Any, path: str) -> tuple[bool, Any]:
    """``(found, value)``. A path with a wildcard returns the list of every match."""
    segments = parse_path(path)
    values = [data]
    for segment in segments:
        values = _step(values, segment)
        if not values:
            return False, None
    if any(segment is WILDCARD for segment in segments):
        return True, values
    return True, values[0]
