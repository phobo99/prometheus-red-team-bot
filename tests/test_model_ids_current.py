"""Guard against retired model IDs creeping back into defaults, scripts and docs."""

from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

CHECKED_FILES = [
    "USAGE.md",
    "README.md",
    "docs/ai-providers.md",
    "docs/architecture.md",
    "docs/references/AGENT_SKILLS_GUIDE.md",
    "run_glm.sh",
    "apps/cli/wizard.py",
    "promptheus/model_catalog.py",
    "promptheus/config.py",
    "promptheus/core/judge/evaluator.py",
    "tests/conftest.py",
]

# Retired or shut-down IDs. Mentions are allowed only in explicit "retired" notes.
DEAD_IDS = [
    "claude-3-haiku",
    "claude-3-5-",
    "claude-sonnet-4-20250514",
    "glm-4-flash",
    "gemini-4-argon",
]


@pytest.mark.parametrize("relative", CHECKED_FILES)
def test_no_dead_model_ids(relative: str) -> None:
    text = (ROOT / relative).read_text(encoding="utf-8")
    for line in text.splitlines():
        lowered = line.lower()
        if "no longer" in lowered or "retired" in lowered or "deprecated" in lowered or "không còn" in lowered or "đã bị" in lowered:
            continue
        for dead in DEAD_IDS:
            assert dead not in line, f"{relative}: {dead!r} in {line.strip()!r}"


@pytest.mark.parametrize("relative", ["README.md", "docs/ai-providers.md", "USAGE.md", "run_glm.sh", "apps/cli/wizard.py", "promptheus/config.py"])
def test_gpt_4o_mini_is_not_a_default(relative: str) -> None:
    text = (ROOT / relative).read_text(encoding="utf-8")
    assert "gpt-4o-mini" not in text


def test_current_claude_ids_documented() -> None:
    text = (ROOT / "docs/ai-providers.md").read_text(encoding="utf-8")
    for model in ("claude-sonnet-5-5", "claude-haiku-5-5", "claude-opus-5-5"):
        assert model in text
    assert "anthropic/claude-haiku-5.5" in text
