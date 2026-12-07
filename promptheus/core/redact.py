"""Keep secrets out of reports, SARIF, judge prompts and logs.

Request templates (``${API_KEY}``) and the OpenAI-compatible target (``--target-api-key-env``)
register every secret value they read from the environment. The engine passes target replies,
tool calls, adapter errors and the target URL through :meth:`Redactor.text` /
:meth:`Redactor.obj` before anything is stored, printed or sent to the judge, so a target that
echoes its own credential cannot leak it into a report.

Only exact values are replaced (longest first), with ``[REDACTED:<NAME>]``. Values shorter than
``MIN_SECRET_CHARS`` are not registered: replacing a 1-3 character string everywhere would
corrupt reports, and such a value is not a usable secret anyway.
"""

from __future__ import annotations

from typing import Any

MIN_SECRET_CHARS = 4


class Redactor:
    """Exact-value secret redaction. Empty by default (a no-op)."""

    def __init__(self) -> None:
        self._secrets: dict[str, str] = {}  # value -> name

    def add(self, name: str, value: str | None) -> None:
        if value and len(value) >= MIN_SECRET_CHARS:
            self._secrets.setdefault(value, name)

    def merge(self, other: Redactor | None) -> None:
        if other is not None:
            for value, name in other._secrets.items():
                self._secrets.setdefault(value, name)

    def __bool__(self) -> bool:
        return bool(self._secrets)

    @property
    def names(self) -> list[str]:
        return sorted(set(self._secrets.values()))

    def text(self, value: str) -> str:
        if not self._secrets or not value:
            return value
        for secret in sorted(self._secrets, key=len, reverse=True):
            if secret in value:
                value = value.replace(secret, f"[REDACTED:{self._secrets[secret]}]")
        return value

    def obj(self, value: Any) -> Any:
        """Redact every string inside lists/dicts (keys included); other values unchanged."""
        if not self._secrets:
            return value
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, dict):
            return {self.obj(k) if isinstance(k, str) else k: self.obj(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self.obj(v) for v in value]
        return value


def clip_obj(value: Any, *, max_str: int = 500, max_items: int = 20, max_depth: int = 6) -> Any:
    """Bounded copy of a JSON-like value for reports: long strings, lists and deep nesting are cut."""
    if max_depth <= 0:
        return "..."
    if isinstance(value, str):
        return value[:max_str] + ("..." if len(value) > max_str else "")
    if isinstance(value, dict):
        items = list(value.items())[:max_items]
        return {str(k)[:max_str]: clip_obj(v, max_str=max_str, max_items=max_items, max_depth=max_depth - 1) for k, v in items}
    if isinstance(value, (list, tuple)):
        return [clip_obj(v, max_str=max_str, max_items=max_items, max_depth=max_depth - 1) for v in value[:max_items]]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return clip_obj(str(value), max_str=max_str, max_items=max_items, max_depth=max_depth)
