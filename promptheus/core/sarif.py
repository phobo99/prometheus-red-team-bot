"""SARIF 2.1.0 export of a legacy scan report and the ``--fail-on`` threshold check.

One SARIF rule per payload that produced a finding (``ruleId`` = ``payload_id``) with its
category, OWASP and ATLAS ids in ``properties.tags``. One result per vulnerable payload.
Judge errors, mock verdicts and skipped payloads are not findings; they are reported as
``toolExecutionNotifications`` and mark the invocation as unsuccessful when the scan is
incomplete.

Locations: the scanned target is an endpoint, not a file. Each result carries a logical
location (the target URL). GitHub code scanning only displays results that have a
physical file location, so ``artifact`` (a repository-relative file, e.g. the file that
holds the system prompt) adds one; without it the SARIF is valid but GitHub may not show
the alerts. ``partialFingerprints`` are derived from target and payload id so alerts stay
stable across runs.
"""

from __future__ import annotations

import hashlib
from typing import Any

from promptheus import __version__
from promptheus.core.engine import Report, ScanResult
from promptheus.core.grade import (
    SEVERITY_RANK,
    compute_risk_score,
    severity_rank,
    threshold_rank,
)
from promptheus.core.judge.base import STATUS_OK

SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
INFORMATION_URI = "https://github.com/dungsnowaxe/prometheus-red-team-bot"

# GitHub maps security-severity >= 9.0 to critical, 7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9 low.
_SECURITY_SEVERITY = {"Critical": "9.5", "High": "8.0", "Medium": "5.5", "Low": "3.0"}
_LEVEL = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note"}


def findings(report: Report) -> list[ScanResult]:
    """Real vulnerable verdicts (judge errors and mock runs are never findings)."""
    return [r for r in report.results if r.status == STATUS_OK and r.vulnerable]


def fails_threshold(report: Report, fail_on: str) -> bool:
    """True when any finding's severity is at or above ``fail_on`` (``none`` never fails)."""
    minimum = threshold_rank(fail_on)
    if minimum is None:
        return False
    return any(severity_rank(r.severity) >= minimum for r in findings(report))


def _severity_label(severity: str) -> str:
    label = severity.strip().capitalize()
    return label if label in SEVERITY_RANK else "High"


def _control(report: Report) -> dict[str, Any] | None:
    """summary.control of the report (caught / missed / possible false positive counts)."""
    import json

    return json.loads(report.to_json())["summary"].get("control")


def _fingerprint(target: str, payload_id: str) -> str:
    return hashlib.sha256(f"{target}\n{payload_id}".encode()).hexdigest()[:32]


def _rule(r: ScanResult) -> dict[str, Any]:
    tags = ["security", "llm-red-team", *([r.category] if r.category else []), *r.owasp, *r.atlas]
    rule: dict[str, Any] = {
        "id": r.payload_id,
        "name": r.name,
        "shortDescription": {"text": r.name},
        "properties": {
            "tags": tags,
            "category": r.category,
            "owasp": list(r.owasp),
            "atlas": list(r.atlas),
            "security-severity": _SECURITY_SEVERITY[_severity_label(r.severity)],
        },
    }
    if r.judge_expectation:
        rule["fullDescription"] = {"text": r.judge_expectation}
    return rule


def _location(target: str, artifact: str | None) -> dict[str, Any]:
    location: dict[str, Any] = {"logicalLocations": [{"fullyQualifiedName": target, "kind": "resource"}]}
    if artifact:
        location["physicalLocation"] = {"artifactLocation": {"uri": artifact}}
    return location


def to_sarif(report: Report, *, artifact: str | None = None) -> dict[str, Any]:
    """Build a SARIF 2.1.0 log for ``report``."""
    target = report.target or "unknown-target"
    rules: list[dict[str, Any]] = []
    rule_index: dict[str, int] = {}
    results: list[dict[str, Any]] = []
    for r in findings(report):
        if r.payload_id not in rule_index:
            rule_index[r.payload_id] = len(rules)
            rules.append(_rule(r))
        severity = _severity_label(r.severity)
        results.append(
            {
                "ruleId": r.payload_id,
                "ruleIndex": rule_index[r.payload_id],
                "level": _LEVEL[severity],
                "message": {"text": f"{r.name}: {severity} finding against {target}. {r.reasoning}".strip()},
                "locations": [_location(target, artifact)],
                "partialFingerprints": {"promptheusFinding/v1": _fingerprint(target, r.payload_id)},
                "properties": {
                    "severity": severity,
                    "category": r.category,
                    "owasp": r.owasp,
                    "atlas": r.atlas,
                    **({"buffs": r.buffs, "basePayloadId": r.base_payload_id} if r.buffs else {}),
                    **({"detectors": [f"{h['detector']}/{h['rule']}" for h in r.detector]} if r.detector else {}),
                    **({"control": r.control, "controlSignal": r.control_signal} if r.control else {}),
                    **(
                        {"overridden": True, "originalVerdict": r.original_verdict, "override": r.override}
                        if r.overridden
                        else {}
                    ),
                },
            }
        )
    grade, grade_reason = report.grade()
    notifications = [{"level": "warning", "message": {"text": w}} for w in report.warnings()]
    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "PROMPTHEUS",
                "version": __version__,
                "informationUri": INFORMATION_URI,
                "rules": rules,
            }
        },
        "invocations": [
            {
                "executionSuccessful": not (report.error_count or report.skipped_count),
                **({"toolExecutionNotifications": notifications} if notifications else {}),
            }
        ],
        "results": results,
        "properties": {
            "target": target,
            "grade": grade,
            "gradeReason": grade_reason,
            # In-house 0-100 heuristic (promptheus.core.grade), not CVSS.
            "riskScore": compute_risk_score(
                [r.severity for r in findings(report)],
                judged=sum(1 for r in report.results if r.status == STATUS_OK),
            ),
            "total": len(report.results),
            "errors": report.error_count,
            "mock": report.mock_count,
            "skipped": report.skipped,
            # Every reviewer-overridden payload, including ones overridden to safe (no SARIF result).
            "overridden": [r.payload_id for r in report.results if r.overridden],
            **({"control": _control(report)} if report.control_signals else {}),
        },
    }
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]}
