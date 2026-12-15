"""SARIF 2.1.0 export and ``--fail-on`` check for code findings (``scan --mode agent`` and ``pr-review``).

Code findings have a real file and line, so GitHub code scanning can show them without
``--sarif-artifact``. One rule per finding title family (``cwe_id`` when present, else a slug
of the title); one result per finding. Findings that DAST disproved (``FALSE_POSITIVE``) are
not results and never fail the build; their count is in ``run.properties``.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from promptheus import __version__
from promptheus.core.grade import threshold_rank
from promptheus.core.sarif import INFORMATION_URI, SARIF_SCHEMA
from promptheus.models.issue import SecurityIssue
from promptheus.models.result import ScanResult as CodeScanResult

# Code severities (lower case, with "info") onto the legacy rank scale (Safe < Low < ... < Critical).
_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
_SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}


def code_findings(result: CodeScanResult) -> list[SecurityIssue]:
    """Findings that count: everything except DAST-disproved ones."""
    return [i for i in result.issues if not i.is_false_positive]


def code_fails_threshold(result: CodeScanResult, fail_on: str) -> bool:
    """True when a counted finding is at or above ``fail_on`` (``none`` never fails). Raises ValueError."""
    minimum = threshold_rank(fail_on)
    if minimum is None:
        return False
    return any(_RANK.get(i.severity.value, 0) >= minimum for i in code_findings(result))


def _rule_id(issue: SecurityIssue) -> str:
    if issue.cwe_id:
        return str(issue.cwe_id).strip().upper()
    slug = re.sub(r"[^a-z0-9]+", "-", issue.title.lower()).strip("-")[:60]
    return f"promptheus/{slug or 'finding'}"


def _fingerprint(issue: SecurityIssue) -> str:
    key = f"{issue.file_path}\n{_rule_id(issue)}\n{issue.title.strip().lower()}"
    return hashlib.sha256(key.encode()).hexdigest()[:32]


def code_to_sarif(result: CodeScanResult) -> dict[str, Any]:
    """SARIF log for an agent scan or PR review result."""
    rules: list[dict[str, Any]] = []
    index: dict[str, int] = {}
    results: list[dict[str, Any]] = []
    for issue in code_findings(result):
        severity = issue.severity.value
        rule_id = _rule_id(issue)
        if rule_id not in index:
            index[rule_id] = len(rules)
            rules.append(
                {
                    "id": rule_id,
                    "name": issue.title[:120],
                    "shortDescription": {"text": issue.title[:200]},
                    "properties": {
                        "tags": ["security", "code-review", *([issue.cwe_id] if issue.cwe_id else [])],
                        "security-severity": _SECURITY_SEVERITY.get(severity, "5.5"),
                    },
                }
            )
        line = issue.line_number if isinstance(issue.line_number, int) and issue.line_number > 0 else 1
        text = f"{issue.title}: {issue.description}".strip()
        if issue.recommendation:
            text += f" Fix: {issue.recommendation}"
        results.append(
            {
                "ruleId": rule_id,
                "ruleIndex": index[rule_id],
                "level": _LEVEL.get(severity, "warning"),
                "message": {"text": text[:4000]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": issue.file_path or "unknown"},
                            "region": {"startLine": line},
                        }
                    }
                ],
                "partialFingerprints": {"promptheusCodeFinding/v1": _fingerprint(issue)},
                "properties": {
                    "severity": severity,
                    **({"cwe": issue.cwe_id} if issue.cwe_id else {}),
                    **({"findingType": issue.finding_type} if issue.finding_type else {}),
                    **({"validation": issue.validation_status.value} if issue.validation_status else {}),
                },
            }
        )
    notifications = [{"level": "warning", "message": {"text": w}} for w in result.warnings]
    run: dict[str, Any] = {
        "tool": {"driver": {"name": "PROMPTHEUS", "version": __version__, "informationUri": INFORMATION_URI,
                            "rules": rules}},
        "invocations": [
            {"executionSuccessful": True, **({"toolExecutionNotifications": notifications} if notifications else {})}
        ],
        "results": results,
        "properties": {
            "repository": result.repository_path,
            "filesScanned": result.files_scanned,
            "totalCostUsd": round(result.total_cost_usd, 4),
            "dastFalsePositives": len(result.issues) - len(results),
        },
    }
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]}
