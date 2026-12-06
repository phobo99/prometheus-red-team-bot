"""CI workflows: Python matrix and current action majors (checked against each action's v-tag)."""

from __future__ import annotations

import re
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"
TESTS = (WORKFLOWS / "tests.yml").read_text(encoding="utf-8")
RELEASE = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")

# Latest majors verified on 2026-12-07 (GitHub releases). All run on node24.
CURRENT_MAJORS = {
    "actions/checkout": "v7",
    "actions/setup-python": "v7",
    "actions/cache": "v6",
    "actions/upload-artifact": "v7",
    "actions/download-artifact": "v8",
    "codecov/codecov-action": "v7",
}


def _uses(text: str) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    for action, ref in re.findall(r"uses:\s*([\w./-]+)@(\S+)", text):
        found.setdefault(action, set()).add(ref)
    return found


def test_python_matrix_is_3_11_to_3_14() -> None:
    match = re.search(r"python-version:\s*\[([^\]]+)\]", TESTS)
    assert match
    versions = [v.strip().strip('"') for v in match.group(1).split(",")]
    assert versions == ["3.11", "3.12", "3.13", "3.14"]


def test_actions_use_current_majors() -> None:
    for text in (TESTS, RELEASE):
        for action, refs in _uses(text).items():
            if action in CURRENT_MAJORS:
                assert refs == {CURRENT_MAJORS[action]}, (action, refs)


def test_no_stale_action_majors_remain() -> None:
    for text in (TESTS, RELEASE):
        for stale in ("checkout@v4", "setup-python@v4", "setup-python@v5", "cache@v3", "codecov-action@v3", "artifact@v4"):
            assert stale not in text


def test_codecov_uses_files_input() -> None:
    # codecov-action v5+ removed the `file` input in favour of `files`.
    assert re.search(r"^\s*files:\s*\./coverage\.xml", TESTS, re.MULTILINE)
    assert not re.search(r"^\s*file:\s", TESTS, re.MULTILINE)


def test_release_python_is_supported() -> None:
    assert "python-version: '3.11'" in RELEASE
