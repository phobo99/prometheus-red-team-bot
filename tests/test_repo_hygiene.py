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


SHARED_SKILLS = ROOT / ".agents" / "skills"
# Per-tool copies that `openspec init` writes by default. One shared tree replaced them.
RETIRED_TOOL_PATHS = [
    ".agent",
    ".clinerules",
    ".factory",
    ".kilocode",
    ".opencode",
    ".windsurf",
    ".github/skills",
    ".github/prompts",
]


@pytest.mark.parametrize("path", RETIRED_TOOL_PATHS)
def test_per_tool_agent_config_copies_stay_gone(path: str) -> None:
    assert _tracked(path) == []


def test_every_shared_skill_is_a_valid_agent_skill() -> None:
    skills = sorted(p for p in SHARED_SKILLS.iterdir() if p.is_dir())
    assert skills, "expected at least one skill in .agents/skills"
    for skill in skills:
        text = (skill / "SKILL.md").read_text(encoding="utf-8")
        assert text.startswith("---\n"), f"{skill.name}: SKILL.md needs YAML frontmatter"
        frontmatter = text.split("---\n", 2)[1]
        fields = dict(line.split(":", 1) for line in frontmatter.splitlines() if ":" in line and not line.startswith(" "))
        assert fields["name"].strip() == skill.name, f"{skill.name}: frontmatter name must equal the folder name"
        assert fields["description"].strip()


@pytest.mark.parametrize("link", [".cline/skills", ".kiro/skills"])
def test_tools_that_cannot_read_agents_skills_get_a_symlink_not_a_copy(link: str) -> None:
    path = ROOT / link
    assert path.is_symlink()
    assert path.resolve() == SHARED_SKILLS.resolve()


def test_claude_md_only_imports_agents_md() -> None:
    assert (ROOT / "CLAUDE.md").read_text(encoding="utf-8").strip() == "@AGENTS.md"
    assert (ROOT / "AGENTS.md").is_file()


def test_agents_md_documents_the_tool_mapping() -> None:
    text = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    for tool in ("Claude Code", "Codex", "Cursor", "GitHub Copilot", "OpenCode", "Gemini CLI", "Cline", "Kiro"):
        assert tool in text


def test_unbuilt_mobile_placeholder_is_not_shipped() -> None:
    assert _tracked("apps/mobile") == []
    assert "**mobile**" not in (ROOT / "apps" / "README.md").read_text(encoding="utf-8")
