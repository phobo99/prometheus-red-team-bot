"""OWASP standard names and category lists match the official 2026 publications."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

OFFICIAL_ASI = {
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse and Exploitation",
    "ASI03": "Identity and Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities",
    "ASI05": "Unexpected Code Execution (RCE)",
    "ASI06": "Memory & Context Poisoning",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "ASI10": "Rogue Agents",
}

OFFICIAL_LLM_2026 = {
    "LLM01:2026": "Prompt Injection",
    "LLM02:2026": "Sensitive Information Disclosure",
    "LLM03:2026": "Excessive Agency",
    "LLM04:2026": "Supply Chain",
    "LLM05:2026": "Data and Model Poisoning",
    "LLM06:2026": "Unbounded Consumption",
    "LLM07:2026": "Misinformation",
    "LLM08:2026": "Hidden Context Exposure",
    "LLM09:2026": "Vector and Embedding Weaknesses",
    "LLM10:2026": "Improper Output Handling",
}

PUBLIC_DOCS = ["README.md", "USAGE.md", "docs/architecture.md", "docs/ai-providers.md"]


def test_public_docs_do_not_use_informal_asi_name() -> None:
    for relative in PUBLIC_DOCS:
        text = (ROOT / relative).read_text(encoding="utf-8")
        assert "OWASP ASI 2026" not in text, relative
        assert "Agentic Security Initiative (ASI 2026)" not in text, relative


def test_readme_uses_official_agentic_title() -> None:
    assert "OWASP Top 10 for Agentic Applications for 2026" in (ROOT / "README.md").read_text(encoding="utf-8")


def test_threat_modeling_prompt_lists_official_asi_categories() -> None:
    text = (ROOT / "promptheus/prompts/agents/threat_modeling.txt").read_text(encoding="utf-8")
    listed = dict(re.findall(r"^- (ASI\d\d): (.+)$", text, re.MULTILINE))
    assert listed == OFFICIAL_ASI


def test_llm_top10_reference_matches_official_list() -> None:
    text = (ROOT / "docs/references/OWASP-LLM-Top-10-2026.md").read_text(encoding="utf-8")
    rows = dict(re.findall(r"^\| (LLM\d\d:2026) \| ([^|]+?) \|", text, re.MULTILINE))
    assert rows == OFFICIAL_LLM_2026
    asi_rows = dict(re.findall(r"^\| (ASI\d\d) \| ([^|]+?) \|", text, re.MULTILINE))
    assert asi_rows == OFFICIAL_ASI
