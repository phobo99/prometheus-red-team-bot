"""Repository hygiene: ignored tool directories must not be tracked."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _tracked(path: str) -> list[str]:
    if shutil.which("git") is None or not (ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    out = subprocess.run(
        ["git", "ls-files", "--", path],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return [line for line in out.splitlines() if line]


def test_dot_claude_is_not_tracked() -> None:
    assert _tracked(".claude") == []


def test_threat_modeling_skill_ships_in_package() -> None:
    assert (ROOT / "promptheus/skills/threat-modeling/agentic-security/SKILL.md").is_file()
