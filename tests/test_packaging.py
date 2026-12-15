"""Packaging metadata: Python floor, classifiers and pinned agent SDK."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
REQUIREMENTS = [
    line.strip()
    for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
    if line.strip() and not line.startswith("#")
]


def test_python_floor_is_3_11() -> None:
    assert PYPROJECT["project"]["requires-python"] == ">=3.11"


def test_classifiers_cover_3_11_to_3_14_only() -> None:
    versions = {
        c.rsplit("::", 1)[1].strip()
        for c in PYPROJECT["project"]["classifiers"]
        if re.search(r"Python :: 3\.\d+$", c)
    }
    assert versions == {"3.11", "3.12", "3.13", "3.14"}


def test_readme_states_python_floor() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "Python 3.11+" in readme
    assert "3.10" not in readme


def test_claude_agent_sdk_is_pinned_in_pyproject_and_requirements() -> None:
    pin = "claude-agent-sdk>=0.2.190,<0.3"
    assert pin in PYPROJECT["project"]["dependencies"]
    assert pin in REQUIREMENTS


def test_requirements_include_anthropic_packages() -> None:
    names = {re.split(r"[<>=!~\[ ]", line, 1)[0] for line in REQUIREMENTS}
    assert {"anthropic", "claude-agent-sdk", "openai"} <= names


def test_runtime_dependencies_are_in_requirements() -> None:
    declared = {re.split(r"[<>=!~\[ ]", d, 1)[0] for d in PYPROJECT["project"]["dependencies"]}
    listed = {re.split(r"[<>=!~\[ ]", line, 1)[0] for line in REQUIREMENTS}
    assert declared <= listed


def test_openai_floor_supports_reasoning_effort() -> None:
    dep = next(d for d in PYPROJECT["project"]["dependencies"] if d.startswith("openai"))
    assert dep == "openai>=1.58.1"
