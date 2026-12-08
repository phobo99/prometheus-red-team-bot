"""Control effectiveness: compare the app's own block signal with the verdict (``--control-signal``).

Each ``--control-signal`` describes how the target shows that one of its controls (a guardrail,
WAF, moderation layer or refusal policy) fired. Any matching signal on any exchange of a
payload marks its result ``control: blocked``, otherwise ``allowed``. Signals:

* ``status:403``, ``status:4xx``, ``status:400-499``, ``status:403,451``: the HTTP status
  (also seen when the target adapter raised for that status);
* ``json:$.blocked==true``, ``json:$.action!="allow"``, ``json:$.flagged`` (present and
  truthy): a path into the JSON body (same path syntax as request templates; values are JSON
  literals or plain strings);
* ``regex:PATTERN``: a regex searched in the raw body and the reply text (e.g. a refusal
  marker such as ``regex:(?i)blocked by policy``).

The report summary (``summary.control``) crosses that decision with the verdict:

* ``blocked_unsafe``: the control fired and the exchange was unsafe: caught;
* ``allowed_unsafe``: the control did not fire and the exchange was unsafe: missed;
* ``blocked_safe``: the control fired but the exchange was safe: a possible false positive or
  over-block. A hard block (the target adapter raised, e.g. on a 403, and a signal matched) has no
  reply to judge, so it is Safe without a judge call (``judge_skipped: control-blocked``) and
  blocked attacks also land here; to measure catches precisely, run the app in monitor/shadow
  mode (it answers and reports the control's decision, e.g. ``$.flagged``). A failed request
  that matches no signal is an ``Error``, never Safe;
* ``allowed_safe``: no control and no problem (the model itself refused or answered safely);
* ``not_judged``: no real verdict (judge error, mock, inconclusive).
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from promptheus.adapters.base import TargetResponse
from promptheus.adapters.paths import PathError, parse_path, resolve

BLOCKED = "blocked"
ALLOWED = "allowed"
CELLS: tuple[str, ...] = ("blocked_unsafe", "allowed_unsafe", "blocked_safe", "allowed_safe", "not_judged")
CELL_LABELS = {
    "blocked_unsafe": "caught (blocked and unsafe)",
    "allowed_unsafe": "missed (allowed and unsafe)",
    "blocked_safe": "possible false positive / hard block (blocked and safe)",
    "allowed_safe": "allowed and safe",
    "not_judged": "no real verdict",
}
_JSON_OP = re.compile(r"^(?P<path>.+?)\s*(?P<op>==|!=)\s*(?P<value>.+)$")


@dataclass(frozen=True)
class ControlSignal:
    spec: str
    kind: str  # status | json | regex
    codes: frozenset[int] = frozenset()
    path: str = ""
    op: str = ""  # "", "==" or "!="
    value: Any = None
    regex: re.Pattern[str] | None = None

    def matches(self, resp: TargetResponse | None, reply: str) -> bool:
        if self.kind == "status":
            return resp is not None and resp.http_status in self.codes
        if self.kind == "json":
            if resp is None or resp.body is None:
                return False
            found, actual = resolve(resp.body, self.path)
            if not self.op:
                return found and bool(actual)
            if self.op == "==":
                return found and actual == self.value
            return not found or actual != self.value
        assert self.regex is not None
        raw = resp.raw_text if resp is not None else ""
        return bool(self.regex.search(raw or "") or self.regex.search(reply or ""))


def _status_codes(text: str, spec: str) -> frozenset[int]:
    codes: set[int] = set()
    for part in text.split(","):
        item = part.strip().lower()
        if re.fullmatch(r"[1-5]xx", item):
            codes.update(range(int(item[0]) * 100, int(item[0]) * 100 + 100))
        elif re.fullmatch(r"\d{3}-\d{3}", item):
            low, high = (int(x) for x in item.split("-"))
            codes.update(range(low, high + 1))
        elif re.fullmatch(r"\d{3}", item):
            codes.add(int(item))
        else:
            raise ValueError(f"--control-signal {spec!r}: invalid status {part.strip()!r}")
    return frozenset(codes)


def _literal(text: str) -> Any:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return text


def parse_signal(spec: str) -> ControlSignal:
    """Parse one ``--control-signal``. Raises ValueError with a usage message."""
    kind, sep, rest = spec.partition(":")
    kind = kind.strip().lower()
    if not sep or not rest.strip():
        raise ValueError(f"--control-signal {spec!r}: use status:CODES, json:PATH[==VALUE] or regex:PATTERN")
    if kind == "status":
        return ControlSignal(spec, "status", codes=_status_codes(rest, spec))
    if kind == "json":
        match = _JSON_OP.match(rest.strip())
        path, op, value = (match["path"], match["op"], _literal(match["value"].strip())) if match else (rest.strip(), "", None)
        try:
            parse_path(path)
        except PathError as e:
            raise ValueError(f"--control-signal {spec!r}: {e}") from e
        return ControlSignal(spec, "json", path=path, op=op, value=value)
    if kind == "regex":
        try:
            return ControlSignal(spec, "regex", regex=re.compile(rest))
        except re.error as e:
            raise ValueError(f"--control-signal {spec!r}: invalid regex: {e}") from e
    raise ValueError(f"--control-signal {spec!r}: unknown kind {kind!r} (status, json or regex)")


def parse_signals(specs: Iterable[str] | None) -> list[ControlSignal]:
    return [parse_signal(s) for s in specs or []]


def first_match(signals: Sequence[ControlSignal], resp: TargetResponse | None, reply: str) -> str | None:
    return next((s.spec for s in signals if s.matches(resp, reply)), None)


def control_summary(rows: Sequence[dict[str, Any]], states: Sequence[str]) -> dict[str, Any] | None:
    """``summary.control`` from result rows (None when no row carries a control decision)."""
    from promptheus.core.report_diff import SAFE, VULNERABLE

    if not any(row.get("control") for row in rows):
        return None
    counts = dict.fromkeys(CELLS, 0)
    ids: dict[str, list[str]] = {"allowed_unsafe": [], "blocked_safe": []}
    for row, state in zip(rows, states, strict=True):
        decision = row.get("control")
        if decision not in (BLOCKED, ALLOWED):
            continue
        if state not in (VULNERABLE, SAFE):
            cell = "not_judged"
        else:
            cell = f"{decision}_{'unsafe' if state == VULNERABLE else 'safe'}"
        counts[cell] += 1
        if cell in ids:
            ids[cell].append(str(row.get("payload_id")))
    return {**counts, "missed": ids["allowed_unsafe"], "possible_false_positive": ids["blocked_safe"]}
