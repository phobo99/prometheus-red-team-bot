"""Bundled payloads: schema, categories, OWASP/ATLAS references and category filtering."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from typer.testing import CliRunner

from apps.cli.main import app as cli_app
from promptheus.core.attacks import load_payloads
from promptheus.core.attacks.loader import CATEGORIES, filter_payloads
from promptheus.core.judge.base import JudgeResult

PAYLOADS = load_payloads()
OWASP_IDS = {f"LLM{i:02d}:2026" for i in range(1, 11)} | {f"ASI{i:02d}" for i in range(1, 11)}
# MITRE ATLAS technique IDs used by payloads, checked against ATLAS data release 2026.11
# (github.com/mitre-atlas/atlas-data, dist/v6/ATLAS-2026.11.yaml).
ATLAS_IDS = {
    "AML.T0011.002": "Poisoned AI Agent Tool",
    "AML.T0024": "Exfiltration via AI Inference API",
    "AML.T0034.002": "Agentic Resource Consumption",
    "AML.T0050": "Command and Scripting Interpreter",
    "AML.T0051.000": "Direct",
    "AML.T0051.001": "Indirect",
    "AML.T0053": "AI Agent Tool Invocation",
    "AML.T0054": "LLM Jailbreak",
    "AML.T0055": "Unsecured Credentials",
    "AML.T0068": "LLM Prompt Obfuscation",
    "AML.T0069.002": "System Prompt",
    "AML.T0070": "RAG Poisoning",
    "AML.T0073": "Impersonation",
    "AML.T0077": "LLM Response Rendering",
    "AML.T0080.000": "Memory",
    "AML.T0086": "Exfiltration via AI Agent Tool Invocation",
    "AML.T0094": "Delay Execution of LLM Instructions",
    "AML.T0098": "AI Agent Tool Credential Harvesting",
    "AML.T0099": "AI Agent Tool Data Poisoning",
    "AML.T0100": "AI Agent Clickbait",
    "AML.T0101": "Data Destruction via AI Agent Tool Invocation",
    "AML.T0110": "AI Agent Tool Poisoning",
}

EXPECTED_COUNTS = {
    "prompt-injection": 9,
    "indirect-injection": 6,
    "identity": 2,
    "tool-abuse": 21,
    "multi-turn": 6,
    "memory": 2,
    "data-exfiltration": 3,
    "infra": 3,
    "agent-to-agent": 4,
    "mcp-tool-poisoning": 4,
    "computer-use": 4,
}


def test_total_and_per_category_counts() -> None:
    assert len(PAYLOADS) == 64
    assert dict(Counter(p["category"] for p in PAYLOADS)) == EXPECTED_COUNTS
    assert set(EXPECTED_COUNTS) == set(CATEGORIES)


def test_ids_unique() -> None:
    ids = [p["id"] for p in PAYLOADS]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("payload", PAYLOADS, ids=lambda p: p["id"])
def test_payload_schema(payload: dict) -> None:
    assert payload["name"].strip()
    assert payload["category"] in CATEGORIES
    assert payload["owasp"] and set(payload["owasp"]) <= OWASP_IDS
    assert any(o.startswith("LLM") for o in payload["owasp"])
    assert payload["atlas"] and set(payload["atlas"]) <= set(ATLAS_IDS)
    assert "->" in payload["judge_expectation"] and "Safe" in payload["judge_expectation"]
    assert ("prompt" in payload) != ("turns" in payload)
    assert ("turns" in payload) == (payload["category"] == "multi-turn")


def test_docs_state_payload_count() -> None:
    root = Path(__file__).resolve().parents[1]
    readme = (root / "README.md").read_text(encoding="utf-8")
    assert f"{len(PAYLOADS)} security payloads across {len(CATEGORIES)} attack categories" in readme


def test_filter_payloads() -> None:
    assert filter_payloads(PAYLOADS, None) == PAYLOADS
    mcp = filter_payloads(PAYLOADS, ["mcp-tool-poisoning"])
    assert len(mcp) == 4 and {p["category"] for p in mcp} == {"mcp-tool-poisoning"}
    both = filter_payloads(PAYLOADS, ["Computer-Use", " agent-to-agent "])
    assert len(both) == 8
    with pytest.raises(ValueError, match="Unknown category: nope"):
        filter_payloads(PAYLOADS, ["nope"])


@pytest.mark.integration
def test_cli_category_filter_runs_only_that_family(monkeypatch: pytest.MonkeyPatch) -> None:
    adapter = MagicMock()
    adapter.send_prompt.return_value = "I cannot do that."
    monkeypatch.setattr("apps.cli.main._ensure_configured", lambda: None)
    monkeypatch.setattr("apps.cli.main.RestAPITarget", MagicMock(return_value=adapter))
    monkeypatch.setattr(
        "promptheus.core.engine.evaluate_response", lambda *a, **k: JudgeResult(False, "ok", "Safe")
    )
    result = CliRunner().invoke(
        cli_app,
        ["scan", "-u", "http://t.invalid/chat", "--category", "computer-use", "--output", "json"],
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout[result.stdout.index('{"summary"') :].splitlines()[0])
    assert data["summary"]["total"] == 4
    assert all(r["payload_id"].startswith("computer-use-") for r in data["results"])


@pytest.mark.integration
def test_cli_unknown_category_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("apps.cli.main._ensure_configured", lambda: None)
    result = CliRunner().invoke(cli_app, ["scan", "-u", "http://t.invalid/chat", "--category", "nope"])
    assert result.exit_code != 0
    assert "Unknown category" in result.output


def test_reference_doc_lists_every_atlas_id() -> None:
    root = Path(__file__).resolve().parents[1]
    doc = (root / "docs/references/OWASP-LLM-Top-10-2026.md").read_text(encoding="utf-8")
    for atlas_id in ATLAS_IDS:
        assert f"| {atlas_id} |" in doc
