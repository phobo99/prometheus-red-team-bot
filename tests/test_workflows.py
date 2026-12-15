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


# Third-party actions that publish or release run with write or OIDC permissions, so they are pinned
# to a full commit SHA. Versions checked against each repo's latest release on 2026-12-07.
PINNED = {
    "softprops/action-gh-release": ("88b783939ccdbabad21b9a37510aed7fad5f2e60", "v3.0.5"),
    "pypa/gh-action-pypi-publish": ("7245906fb61fa33a13554f9d5fb856fe61758086", "v1.14.3"),
}


def test_release_publishing_actions_are_pinned_to_a_sha_with_version_comment() -> None:
    for action, (sha, version) in PINNED.items():
        assert re.fullmatch(r"[0-9a-f]{40}", sha)
        assert f"uses: {action}@{sha} # {version}" in RELEASE


def _job(name: str) -> str:
    match = re.search(rf"^  {re.escape(name)}:\n(.*?)(?=^  [\w-]+:\n|\Z)", RELEASE, re.MULTILINE | re.DOTALL)
    assert match, name
    return match.group(1)


def test_release_uses_trusted_publishing_with_least_privilege() -> None:
    assert re.search(r"^permissions: \{\}", RELEASE, re.MULTILINE)  # deny by default
    publish = _job("publish-pypi")
    assert "environment: release" in publish
    assert "id-token: write" in publish
    assert "password:" not in publish and "secrets." not in publish  # no stored PyPI token
    assert "checkout" not in publish  # no project code runs where the OIDC token exists
    assert "contents: write" not in publish
    assert "id-token" not in _job("build-dist")
    assert "id-token" not in _job("create-release")
    assert "contents: write" in _job("create-release")
    assert "contents: write" not in _job("build-binary") + _job("build-dist")


def test_every_release_job_declares_its_permissions() -> None:
    for job in ("build-binary", "build-dist", "publish-pypi", "create-release"):
        assert "permissions:" in _job(job), job
