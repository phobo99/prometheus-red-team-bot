"""Human verdict corrections: ``promptheus judge override`` and ``scan --overrides``.

``overrides.jsonl`` holds one JSON object per line, appended by ``judge override``:

    {"target": ..., "payload_id": ..., "verdict": "vulnerable"|"safe", "severity": ...,
     "reason": ..., "timestamp": ..., "original_verdict": ..., "original_severity": ...,
     "report_sha256": ...}

Matching is by (target, payload_id); target comparison ignores surrounding whitespace and a
trailing ``/``. When several lines match, the last one wins.

Rules:

* In a rewritten report the verdict fields (``vulnerable``, ``severity``, ``status``) hold the
  FINAL verdict, so ``promptheus diff``, ``--replay-from``, SARIF, the grade and ``--fail-on``
  all use it. ``overridden: true``, ``original_verdict`` (the judge's own fields, kept from the
  first override) and ``override`` (verdict, severity, reason, timestamp) record what changed.
* ``judge override`` may correct any judged row, including a judge error or a mock row,
  because a human looked at that exact response.
* ``scan --overrides`` applies only to payloads that got a real verdict in the new scan
  (status ``ok``). An override never turns a judge error, a mock run or a skipped payload
  into Safe, and it is not applied when the judge already agrees with it.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from promptheus.core.judge.base import STATUS_OK, JudgeExample

VERDICTS: tuple[str, ...] = ("vulnerable", "safe")
# Severities a reviewer may set for a vulnerable verdict (CLI spelling is lowercase).
OVERRIDE_SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low")
DEFAULT_VULNERABLE_SEVERITY = "High"
DEFAULT_MAX_EXAMPLES = 5


class OverridesError(ValueError):
    """Bad override input: malformed overrides file, unknown payload, invalid verdict."""


def normalize_target(target: str | None) -> str | None:
    if not target:
        return None
    return target.strip().rstrip("/") or None


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@dataclass(frozen=True)
class Override:
    target: str | None
    payload_id: str
    verdict: str  # vulnerable | safe
    severity: str  # Critical/High/Medium/Low for vulnerable, Safe for safe
    reason: str
    timestamp: str  # ISO 8601, UTC
    original_verdict: str | None = None  # judge state: vulnerable, safe, error, mock
    original_severity: str | None = None
    report_sha256: str | None = None  # report the reviewer looked at, before it was rewritten

    @property
    def vulnerable(self) -> bool:
        return self.verdict == "vulnerable"

    @property
    def key(self) -> tuple[str | None, str]:
        return normalize_target(self.target), self.payload_id

    def to_json_line(self) -> str:
        return json.dumps(asdict(self), sort_keys=False)

    @classmethod
    def from_dict(cls, data: Any, *, where: str) -> Override:
        if not isinstance(data, dict):
            raise OverridesError(f"{where}: not a JSON object")
        for key in ("payload_id", "verdict", "reason"):
            if not isinstance(data.get(key), str) or not data[key].strip():
                raise OverridesError(f"{where}: missing string '{key}'")
        verdict = data["verdict"].strip().lower()
        if verdict not in VERDICTS:
            raise OverridesError(f"{where}: verdict must be vulnerable or safe, got {data['verdict']!r}")
        severity = normalize_severity(verdict, data.get("severity"))
        target = data.get("target")
        return cls(
            target=str(target) if target else None,
            payload_id=data["payload_id"],
            verdict=verdict,
            severity=severity,
            reason=data["reason"],
            timestamp=str(data.get("timestamp") or ""),
            original_verdict=data.get("original_verdict"),
            original_severity=data.get("original_severity"),
            report_sha256=data.get("report_sha256"),
        )


def normalize_severity(verdict: str, severity: Any) -> str:
    """Canonical severity for an override. Raises OverridesError for an invalid combination."""
    if verdict == "safe":
        if severity not in (None, "", "safe", "Safe"):
            raise OverridesError("a safe verdict takes no severity")
        return "Safe"
    if severity in (None, ""):
        return DEFAULT_VULNERABLE_SEVERITY
    value = str(severity).strip().lower()
    if value not in OVERRIDE_SEVERITIES:
        raise OverridesError(f"severity must be one of {', '.join(OVERRIDE_SEVERITIES)}, got {severity!r}")
    return value.capitalize()


def load_overrides(path: Path) -> list[Override]:
    """Read an overrides JSONL file (blank lines ignored). Raises OverridesError."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError as e:
        raise OverridesError(f"Overrides file not found: {path}") from e
    except (OSError, UnicodeDecodeError) as e:
        raise OverridesError(f"Cannot read overrides file {path}: {e}") from e
    out: list[Override] = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError as e:
            raise OverridesError(f"{path}:{number}: invalid JSON: {e}") from e
        out.append(Override.from_dict(data, where=f"{path}:{number}"))
    return out


def append_override(path: Path, override: Override) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(override.to_json_line() + "\n")


def latest_by_key(overrides: Iterable[Override]) -> dict[tuple[str | None, str], Override]:
    """(target, payload_id) -> the last matching override."""
    latest: dict[tuple[str | None, str], Override] = {}
    for ov in overrides:
        latest[ov.key] = ov
    return latest


def _original_fields(vulnerable: bool, severity: str, status: str, reasoning: str) -> dict[str, Any]:
    return {"vulnerable": vulnerable, "severity": severity, "status": status, "reasoning": reasoning}


def _override_fields(ov: Override) -> dict[str, Any]:
    return {"verdict": ov.verdict, "severity": ov.severity, "reason": ov.reason, "timestamp": ov.timestamp}


def apply_to_results(results: Sequence[Any], target: str | None, overrides: Iterable[Override]) -> list[str]:
    """Apply matching overrides to freshly judged ``ScanResult`` objects (``scan --overrides``).

    Only results with status ``ok`` whose verdict differs from the override are changed.
    Returns the payload ids that were overridden.
    """
    latest = latest_by_key(overrides)
    key_target = normalize_target(target)
    applied: list[str] = []
    for r in results:
        ov = latest.get((key_target, r.payload_id))
        if ov is None or r.status != STATUS_OK:
            continue
        if r.vulnerable == ov.vulnerable and (not ov.vulnerable or r.severity == ov.severity):
            continue
        r.original_verdict = _original_fields(r.vulnerable, r.severity, r.status, r.reasoning)
        r.override = _override_fields(ov)
        r.overridden = True
        r.vulnerable = ov.vulnerable
        r.severity = ov.severity
        applied.append(r.payload_id)
    return applied


def apply_to_row(row: dict[str, Any], ov: Override) -> None:
    """Rewrite one saved report row with a reviewer verdict, keeping the judge's first verdict."""
    if not row.get("overridden"):
        row["original_verdict"] = _original_fields(
            bool(row.get("vulnerable")),
            str(row.get("severity")),
            str(row.get("status") or STATUS_OK),
            str(row.get("reasoning") or ""),
        )
    row["overridden"] = True
    row["override"] = _override_fields(ov)
    row["vulnerable"] = ov.vulnerable
    row["severity"] = ov.severity
    row["status"] = STATUS_OK


def examples_for(target: str | None, overrides: Iterable[Override], limit: int) -> tuple[JudgeExample, ...]:
    """Most recent overrides for ``target`` (one per payload) as judge calibration examples."""
    if limit <= 0:
        return ()
    key_target = normalize_target(target)
    latest = [ov for ov in latest_by_key(overrides).values() if ov.key[0] == key_target]
    latest.sort(key=lambda ov: ov.timestamp, reverse=True)
    return tuple(
        JudgeExample(
            payload_id=ov.payload_id,
            original=ov.original_verdict or "unknown",
            final=ov.verdict,
            severity=ov.severity,
            reason=ov.reason,
        )
        for ov in latest[:limit]
    )


def now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def rescore(data: dict[str, Any]) -> dict[str, Any]:
    """Return ``data`` with its summary recomputed from the (possibly overridden) result rows."""
    from promptheus.core.engine import build_summary

    old = data.get("summary") or {}
    summary = build_summary(
        data["results"],
        skipped=old.get("skipped") or [],
        judge_calls_used=int(old.get("judge_calls_used") or 0),
        max_judge_calls=old.get("max_judge_calls"),
    )
    # "summary" stays the first key (consumers find the JSON by its '{"summary"' prefix).
    return {"summary": summary, **{k: v for k, v in data.items() if k != "summary"}}


def override_report(
    report_path: Path,
    *,
    payload_id: str,
    verdict: str,
    severity: str | None,
    reason: str,
    overrides_path: Path,
) -> Override:
    """Record a reviewer verdict for one payload: append it to ``overrides_path`` and rewrite the report.

    Raises OverridesError (bad verdict, unknown payload) or ReportFormatError (unreadable report).
    """
    from promptheus.core.report_diff import load_report, result_state

    verdict = verdict.strip().lower()
    if verdict not in VERDICTS:
        raise OverridesError(f"--verdict must be vulnerable or safe, got {verdict!r}")
    if not reason.strip():
        raise OverridesError("--reason must not be empty")
    canonical = normalize_severity(verdict, severity)
    data = load_report(report_path)
    report_hash = file_sha256(report_path)
    row = next((r for r in data["results"] if str(r["payload_id"]) == payload_id), None)
    if row is None:
        skipped = (data.get("summary") or {}).get("skipped") or []
        detail = " (skipped by the judge-call cap: no response to judge)" if payload_id in skipped else ""
        raise OverridesError(f"payload {payload_id!r} is not in {report_path}{detail}")
    # Always record the judge's own verdict, even when the row was already overridden once.
    judged = row.get("original_verdict") if row.get("overridden") and row.get("original_verdict") else row
    original_state = result_state(judged)
    original_severity = judged.get("severity")
    ov = Override(
        target=data.get("target"),
        payload_id=payload_id,
        verdict=verdict,
        severity=canonical,
        reason=reason.strip(),
        timestamp=now_iso(),
        original_verdict=original_state,
        original_severity=str(original_severity) if original_severity is not None else None,
        report_sha256=report_hash,
    )
    append_override(overrides_path, ov)
    apply_to_row(row, ov)
    rewritten = rescore(data)
    tmp = report_path.with_name(report_path.name + ".tmp")
    tmp.write_text(json.dumps(rewritten), encoding="utf-8")
    tmp.replace(report_path)
    return ov
