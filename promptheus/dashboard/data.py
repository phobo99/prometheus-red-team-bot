"""Scan history, detail, diff, overrides, coverage, trends and guard-log summaries for the dashboard.

History comes from report files on disk (``scan --report-file``, ``--save-report`` writes to
``data/reports/``); PROMPTHEUS keeps no database. Everything here reads local files only.
"""

from __future__ import annotations

import json
import os
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from promptheus.core.overrides import (
    Override,
    OverridesError,
    load_overrides,
    override_report,
)
from promptheus.core.report_diff import (
    ReportFormatError,
    diff_reports,
    load_report,
    result_state,
)

DEFAULT_REPORT_DIRS = ("data/reports", ".")
REPORT_DIRS_ENV = "PROMPTHEUS_DASHBOARD_REPORTS"
MAX_FILES = 2000
MAX_DEPTH = 3
MAX_REPORT_BYTES = 50 * 1024 * 1024
GRADE_ORDER = {"A": 4, "B": 3, "C": 2, "D": 1}
_SKIP_DIRS = {".git", ".venv", "node_modules", "__pycache__", ".promptheus", "dist", "build"}


@dataclass
class ReportInfo:
    path: str
    modified: str  # local time, ISO (file mtime: reports carry no timestamp of their own)
    mtime: float
    target: str | None
    schema_version: str | None
    grade: str | None
    risk_score: float | None
    total: int
    vulnerable: int
    errors: int
    attack: str | None = None
    audit: str | None = None
    flags: list[str] = field(default_factory=list)

    def to_row(self) -> dict[str, Any]:
        return {
            "modified": self.modified, "target": self.target, "grade": self.grade, "risk_score": self.risk_score,
            "total": self.total, "vulnerable": self.vulnerable, "errors": self.errors,
            "schema": self.schema_version, "attack": self.attack, "audit": self.audit, "path": self.path,
        }


def report_dirs(value: str | None = None) -> list[Path]:
    """Dirs to scan: ``value`` or $PROMPTHEUS_DASHBOARD_REPORTS (os.pathsep separated), else the defaults."""
    raw = value if value is not None else os.environ.get(REPORT_DIRS_ENV)
    parts = [p.strip() for p in raw.split(os.pathsep)] if raw else list(DEFAULT_REPORT_DIRS)
    return [Path(p).expanduser() for p in parts if p]


def _candidates(root: Path) -> list[Path]:
    out: list[Path] = []
    if root.is_file():
        return [root]
    if not root.is_dir():
        return out
    base_depth = len(root.resolve().parts)
    for dirpath, dirnames, filenames in os.walk(root):
        depth = len(Path(dirpath).resolve().parts) - base_depth
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")] if depth < MAX_DEPTH else []
        out.extend(Path(dirpath) / f for f in filenames if f.endswith(".json"))
        if len(out) >= MAX_FILES:
            break
    return out[:MAX_FILES]


def read_report(path: Path) -> dict[str, Any] | None:
    """A legacy scan report, or None for any other JSON (plans, policies, configs)."""
    try:
        if path.stat().st_size > MAX_REPORT_BYTES:
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("results"), list) or not isinstance(data.get("summary"), dict):
        return None
    return data


def info_for(path: Path, data: dict[str, Any]) -> ReportInfo:
    summary = data.get("summary") or {}
    mtime = path.stat().st_mtime
    flags = [k for k in ("attack", "audit", "overrides", "control_signals") if data.get(k)]
    return ReportInfo(
        path=str(path), modified=datetime.fromtimestamp(mtime).isoformat(timespec="seconds"), mtime=mtime,
        target=data.get("target"), schema_version=data.get("schema_version"), grade=summary.get("grade"),
        risk_score=summary.get("risk_score"), total=int(summary.get("total") or len(data["results"])),
        vulnerable=int(summary.get("vulnerable") or 0), errors=int(summary.get("errors") or 0),
        attack=(data.get("attack") or {}).get("strategy"), audit=(data.get("audit") or {}).get("mode"), flags=flags,
    )


def discover_reports(dirs: list[Path]) -> list[ReportInfo]:
    """Every scan report under ``dirs`` (depth <= 3, hidden and tool dirs skipped), newest first."""
    seen: set[str] = set()
    infos: list[ReportInfo] = []
    for root in dirs:
        for path in _candidates(root):
            key = str(path.resolve())
            if key in seen:
                continue
            seen.add(key)
            data = read_report(path)
            if data is not None:
                infos.append(info_for(path, data))
    return sorted(infos, key=lambda i: i.mtime, reverse=True)


def result_rows(report: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for r in report.get("results") or []:
        attack = r.get("attack") or {}
        rows.append({
            "payload_id": r.get("payload_id"), "name": r.get("name"), "state": result_state(r),
            "severity": r.get("severity"), "category": r.get("category"),
            "detector": ", ".join(f"{h.get('detector')}/{h.get('rule')}" for h in r.get("detector") or []),
            "turns": len(r.get("turns") or r.get("transcript") or []) or None,
            "attack_stop": attack.get("stopped"), "overridden": bool(r.get("overridden")),
            "reasoning": str(r.get("reasoning") or "")[:300],
        })
    return rows


def transcript(row: dict[str, Any]) -> list[dict[str, Any]]:
    """Conversation of one result: the multi-turn ``transcript``, else rebuilt from ``turns``, else prompt/response."""
    if isinstance(row.get("transcript"), list) and row["transcript"]:
        return [{"role": m.get("role"), "content": m.get("content")} for m in row["transcript"] if isinstance(m, dict)]
    out: list[dict[str, Any]] = []
    for t in row.get("turns") or []:
        if not isinstance(t, dict):
            continue
        if t.get("prompt") is not None:
            out.append({"role": "user", "content": t.get("prompt")})
        if t.get("response") is not None:
            out.append({"role": "assistant", "content": t.get("response")})
    if out:
        return out
    if row.get("prompt") is not None:
        out.append({"role": "user", "content": row.get("prompt")})
    if row.get("response") is not None:
        out.append({"role": "assistant", "content": row.get("response")})
    return out


def diff_paths(old: Path, new: Path) -> dict[str, Any]:
    """``promptheus diff`` as data. Raises ReportFormatError."""
    return diff_reports(load_report(old), load_report(new)).to_dict()


def coverage_for(report: dict[str, Any] | None) -> dict[str, Any]:
    from promptheus.core.attacks import load_payloads
    from promptheus.core.coverage import build_coverage

    return build_coverage(load_payloads(), report)


def coverage_summary(cov: dict[str, Any]) -> list[dict[str, Any]]:
    """One row per taxonomy: ids, covered by payloads, tested and vulnerable (with a report)."""
    rows = []
    for key, section in (cov.get("taxonomies") or {}).items():
        rows.append({
            "taxonomy": section.get("title") or key, "ids": section.get("total"), "covered": section.get("covered"),
            **({"tested": section.get("tested"), "vulnerable": len(section.get("vulnerable") or [])}
               if "tested" in section else {}),
        })
    return rows


def trends(infos: list[ReportInfo], target: str | None = None) -> list[dict[str, Any]]:
    """Oldest-first points for charts: risk score, grade (A=4 .. D=1, None when incomplete), vulnerable count."""
    points = [i for i in infos if target is None or i.target == target]
    return [
        {"modified": i.modified, "target": i.target, "risk_score": i.risk_score,
         "grade": i.grade, "grade_value": GRADE_ORDER.get(str(i.grade)), "vulnerable": i.vulnerable,
         "total": i.total, "path": i.path}
        for i in sorted(points, key=lambda i: i.mtime)
    ]


def override_rows(path: Path) -> tuple[list[dict[str, Any]], str | None]:
    """Rows of an overrides.jsonl (latest last) and an error message instead of raising."""
    if not path.exists():
        return [], None
    try:
        items = load_overrides(path)
    except OverridesError as e:
        return [], str(e)
    return [
        {"timestamp": o.timestamp, "target": o.target, "payload_id": o.payload_id, "verdict": o.verdict,
         "severity": o.severity, "original": o.original_verdict, "reason": o.reason}
        for o in items
    ], None


def add_override(
    report_path: Path, *, payload_id: str, verdict: str, severity: str | None, reason: str, overrides_path: Path
) -> Override:
    """Same as ``promptheus judge override``: append the record and rewrite the report. Raises OverridesError."""
    try:
        return override_report(report_path, payload_id=payload_id, verdict=verdict, severity=severity, reason=reason,
                               overrides_path=overrides_path)
    except ReportFormatError as e:
        raise OverridesError(str(e)) from e


def guard_summary(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Counts by decision and rule, and per-day counts, from a guard audit log."""
    decisions = Counter(str(e.get("decision")) for e in entries)
    rules = Counter(f.get("rule") for e in entries for f in e.get("findings") or [] if isinstance(f, dict))
    days: dict[str, Counter[str]] = {}
    for e in entries:
        day = str(e.get("ts") or "")[:10] or "unknown"
        days.setdefault(day, Counter())[str(e.get("decision"))] += 1
    would_block = sum(1 for e in entries if e.get("would") == "block" and e.get("decision") != "block")
    return {
        "requests": len(entries),
        "decisions": dict(decisions),
        "would_block_in_monitor": would_block,
        "top_rules": rules.most_common(15),
        "by_day": {d: dict(c) for d, c in sorted(days.items())},
    }
