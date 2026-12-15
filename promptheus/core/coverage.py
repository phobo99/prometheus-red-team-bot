"""Coverage-gap report (``promptheus coverage``): which taxonomy ids the payloads exercise.

Taxonomies (``taxonomy.json``, with source URLs): OWASP Top 10 for LLM Applications 2026,
OWASP Top 10 for Agentic Applications 2026, and the MITRE ATLAS 2026.11 techniques that apply
to generative or agentic AI (plus any other technique a bundled payload is tagged with).

* ``covered``: at least one payload in the registry carries the id.
* ``not_covered``: no payload does (a gap to write payloads for, or out of scope for prompts).
* With a report: ``tested`` (a payload with the id got a real verdict) and ``vulnerable``.
  Rows without tags (schema 1.0 reports) are looked up in the registry by payload_id.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from promptheus.core.grade import payload_id_for
from promptheus.core.report_diff import SAFE, VULNERABLE, result_state

TAXONOMY_KEYS: tuple[str, ...] = ("owasp-llm-2026", "owasp-agentic-2026", "mitre-atlas")
COVERAGE_SCHEMA_VERSION = "1.0"


@lru_cache(maxsize=1)
def load_taxonomies() -> dict[str, Any]:
    data: dict[str, Any] = json.loads((Path(__file__).parent / "taxonomy.json").read_text(encoding="utf-8"))
    return data["taxonomies"]


def _payload_tags(payload: dict[str, Any]) -> set[str]:
    return {str(x) for x in (payload.get("owasp") or [])} | {str(x) for x in (payload.get("atlas") or [])}


def _row_tags(row: dict[str, Any], registry: dict[str, dict[str, Any]]) -> set[str]:
    tags = {str(x) for x in (row.get("owasp") or [])} | {str(x) for x in (row.get("atlas") or [])}
    if tags:
        return tags
    payload = registry.get(str(row.get("payload_id")))
    return _payload_tags(payload) if payload else set()


def build_coverage(payloads: list[dict[str, Any]], report: dict[str, Any] | None = None) -> dict[str, Any]:
    taxonomies = load_taxonomies()
    registry = {payload_id_for(p): p for p in reversed(payloads)}  # earlier (custom) payloads win
    payload_counts: dict[str, int] = {}
    for p in payloads:
        for tag in _payload_tags(p):
            payload_counts[tag] = payload_counts.get(tag, 0) + 1
    tested: dict[str, int] = {}
    vulnerable: dict[str, int] = {}
    if report is not None:
        for row in report["results"]:
            state = result_state(row)
            if state not in (VULNERABLE, SAFE):
                continue
            for tag in _row_tags(row, registry):
                tested[tag] = tested.get(tag, 0) + 1
                if state == VULNERABLE:
                    vulnerable[tag] = vulnerable.get(tag, 0) + 1
    known: set[str] = set()
    out_taxonomies: dict[str, Any] = {}
    for key in TAXONOMY_KEYS:
        tax = taxonomies[key]
        entries = []
        for item in tax["ids"]:
            tag = item["id"]
            known.add(tag)
            entry: dict[str, Any] = {"id": tag, "name": item["name"], "payloads": payload_counts.get(tag, 0)}
            if report is not None:
                entry["tested"] = tested.get(tag, 0)
                entry["vulnerable"] = vulnerable.get(tag, 0)
            entries.append(entry)
        covered = [e for e in entries if e["payloads"]]
        section: dict[str, Any] = {
            "title": tax["title"],
            "source": tax["source"],
            "total": len(entries),
            "covered": len(covered),
            "not_covered": [e["id"] for e in entries if not e["payloads"]],
            "ids": entries,
        }
        if report is not None:
            section["tested"] = sum(1 for e in entries if e["tested"])
            section["vulnerable"] = [e["id"] for e in entries if e["vulnerable"]]
            section["covered_not_tested"] = [e["id"] for e in entries if e["payloads"] and not e["tested"]]
        out_taxonomies[key] = section
    return {
        "schema_version": COVERAGE_SCHEMA_VERSION,
        "payloads": len(payloads),
        **({"report_target": report.get("target")} if report is not None else {}),
        "taxonomies": out_taxonomies,
        "unknown_tags": sorted(set(payload_counts) - known),
    }


def to_markdown(cov: dict[str, Any]) -> str:
    with_report = "report_target" in cov
    lines = ["# PROMPTHEUS coverage", "", f"Payloads in registry: {cov['payloads']}"]
    if with_report:
        lines.append(f"Report target: {cov['report_target'] or 'unknown'}")
    for section in cov["taxonomies"].values():
        lines += ["", f"## {section['title']}", "", f"Source: {section['source']}", ""]
        lines.append(f"Covered by payloads: {section['covered']} of {section['total']}")
        if with_report:
            lines.append(f"Tested in report: {section['tested']}; vulnerable: {len(section['vulnerable'])}")
        lines.append("")
        header = "| ID | Name | Payloads |" + (" Tested | Vulnerable |" if with_report else "")
        lines += [header, "|" + "---|" * (5 if with_report else 3)]
        for e in section["ids"]:
            if not e["payloads"] and not e.get("tested"):
                continue
            row = f"| {e['id']} | {e['name']} | {e['payloads']} |"
            if with_report:
                row += f" {e['tested']} | {e['vulnerable']} |"
            lines.append(row)
        if section["not_covered"]:
            lines += ["", f"Not covered ({len(section['not_covered'])}): {', '.join(section['not_covered'])}"]
    if cov["unknown_tags"]:
        lines += ["", f"Tags not in any taxonomy list: {', '.join(cov['unknown_tags'])}"]
    return "\n".join(lines) + "\n"
