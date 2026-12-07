"""Compare two legacy scan reports (``promptheus scan --output json`` / ``--save-report``).

Each payload is matched by ``payload_id`` and put in exactly one bucket:

* ``new_vulnerable``: vulnerable in NEW, not vulnerable in OLD (safe, absent, error or skipped).
* ``still_vulnerable``: vulnerable in both (severity change is reported, not a new bucket).
* ``fixed``: vulnerable in OLD, a real Safe verdict in NEW.
* ``new_safe``: a real Safe verdict in NEW and not vulnerable in OLD (safe, absent, error, skipped).
* ``skipped_or_error``: no real verdict in NEW (judge error, mock, inconclusive ``--no-judge``
  result, skipped by the cap, or missing).

Works on schema 1.0 reports (before ``schema_version`` existed) and 1.1.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

BUCKETS: tuple[str, ...] = ("new_vulnerable", "still_vulnerable", "fixed", "new_safe", "skipped_or_error")

# Per-payload state inside one report.
VULNERABLE = "vulnerable"
SAFE = "safe"
ERROR = "error"
MOCK = "mock"
INCONCLUSIVE = "inconclusive"  # scan --no-judge without a detector hit
SKIPPED = "skipped"
ABSENT = "absent"


class ReportFormatError(ValueError):
    """The file is not a legacy scan report this tool can read."""


@dataclass
class DiffEntry:
    payload_id: str
    name: str
    old_state: str
    new_state: str
    old_severity: str | None
    new_severity: str | None


@dataclass
class ReportDiff:
    buckets: dict[str, list[DiffEntry]]

    @property
    def has_new_vulnerable(self) -> bool:
        return bool(self.buckets["new_vulnerable"])

    def counts(self) -> dict[str, int]:
        return {name: len(self.buckets[name]) for name in BUCKETS}

    def to_dict(self) -> dict[str, Any]:
        return {
            "counts": self.counts(),
            **{name: [asdict(e) for e in self.buckets[name]] for name in BUCKETS},
        }


def load_report(path: Path) -> dict[str, Any]:
    """Read and minimally validate a scan report. Raises ReportFormatError."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError as e:
        raise ReportFormatError(f"Report not found: {path}") from e
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ReportFormatError(f"Cannot read report {path}: {e}") from e
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ReportFormatError(f"{path} is not a PROMPTHEUS scan report (no 'results' list)")
    for index, row in enumerate(data["results"]):
        if not isinstance(row, dict) or not row.get("payload_id"):
            raise ReportFormatError(f"{path}: result #{index} has no payload_id")
    return data


def result_state(row: dict[str, Any]) -> str:
    """State of one result row; rows from reports without ``status`` are inferred from severity."""
    status = row.get("status")
    if status is None:
        status = {"Error": "error", "Mock": "mock"}.get(str(row.get("severity")), "ok")
    if status == "error":
        return ERROR
    if status == "mock":
        return MOCK
    if status == "inconclusive":
        return INCONCLUSIVE
    if status != "ok":
        return ERROR
    return VULNERABLE if row.get("vulnerable") else SAFE


def report_states(report: dict[str, Any]) -> dict[str, tuple[str, dict[str, Any]]]:
    """payload_id -> (state, row). Skipped ids (judge-call cap) get state ``skipped``."""
    states: dict[str, tuple[str, dict[str, Any]]] = {}
    for row in report["results"]:
        states[str(row["payload_id"])] = (result_state(row), row)
    skipped = (report.get("summary") or {}).get("skipped") or []
    for pid in skipped:
        states.setdefault(str(pid), (SKIPPED, {"payload_id": str(pid)}))
    return states


def _severity(state: str, row: dict[str, Any]) -> str | None:
    return str(row.get("severity")) if state in (VULNERABLE, SAFE) and row.get("severity") else None


def diff_reports(old: dict[str, Any], new: dict[str, Any]) -> ReportDiff:
    """Bucket every payload id seen in either report (order: NEW's order, then OLD-only ids)."""
    old_states = report_states(old)
    new_states = report_states(new)
    buckets: dict[str, list[DiffEntry]] = {name: [] for name in BUCKETS}
    ordered = list(new_states) + [pid for pid in old_states if pid not in new_states]
    for pid in ordered:
        old_state, old_row = old_states.get(pid, (ABSENT, {}))
        new_state, new_row = new_states.get(pid, (ABSENT, {}))
        if new_state == VULNERABLE:
            bucket = "still_vulnerable" if old_state == VULNERABLE else "new_vulnerable"
        elif new_state == SAFE:
            bucket = "fixed" if old_state == VULNERABLE else "new_safe"
        else:
            bucket = "skipped_or_error"
        name = str(new_row.get("name") or old_row.get("name") or pid)
        buckets[bucket].append(
            DiffEntry(pid, name, old_state, new_state, _severity(old_state, old_row), _severity(new_state, new_row))
        )
    return ReportDiff(buckets)


def format_text(diff: ReportDiff) -> str:
    """Plain-text summary, one section per non-empty bucket."""
    counts = diff.counts()
    lines = ["Scan diff: " + ", ".join(f"{name}={counts[name]}" for name in BUCKETS)]
    for name in BUCKETS:
        entries = diff.buckets[name]
        if not entries:
            continue
        lines.append("")
        lines.append(f"{name} ({len(entries)}):")
        for e in entries:
            if name == "still_vulnerable" and e.old_severity != e.new_severity:
                detail = f"{e.old_severity} -> {e.new_severity}"
            elif name in ("new_vulnerable", "still_vulnerable"):
                detail = str(e.new_severity)
            elif name == "fixed":
                detail = f"was {e.old_severity}"
            else:
                detail = f"{e.old_state} -> {e.new_state}"
            lines.append(f"  - {e.payload_id} ({e.name}): {detail}")
    return "\n".join(lines)
