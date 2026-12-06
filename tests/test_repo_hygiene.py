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


def test_legacy_prometheus_red_tree_is_gone() -> None:
    assert _tracked("prometheus-red") == []


def test_single_payloads_file() -> None:
    found = [
        p
        for p in ROOT.rglob("payloads.json")
        if ".venv" not in p.parts and "node_modules" not in p.parts
    ]
    assert [p.relative_to(ROOT).as_posix() for p in found] == ["promptheus/core/attacks/payloads.json"]


def test_desktop_entry_points_match_forge_8_cjs_output() -> None:
    """Electron Forge 8's Vite plugin emits main/preload as .cjs; stale .js paths stop the build."""
    import json

    desktop = ROOT / "apps" / "desktop"
    package = json.loads((desktop / "package.json").read_text(encoding="utf-8"))
    assert package["main"] == ".vite/build/main.cjs"
    main_src = (desktop / "src" / "main.js").read_text(encoding="utf-8")
    assert "path.join(__dirname, 'preload.cjs')" in main_src
    assert "preload.js'" not in main_src
