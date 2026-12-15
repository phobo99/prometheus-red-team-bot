"""`pytest -m unit` and `pytest -m integration` must select meaningful, disjoint sets."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _collected(expr: str) -> int:
    out = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "--no-cov", "-p", "no:cacheprovider", "-m", expr],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    ).stdout
    match = re.search(r"(\d+)(?:/\d+)? tests? (?:collected|selected)", out)
    if match:
        return int(match.group(1))
    if "no tests" in out or "deselected" in out:
        return 0
    raise AssertionError(out[-2000:])


def test_every_test_is_unit_or_integration() -> None:
    assert _collected("not unit and not integration") == 0


def test_unit_and_integration_sets_are_meaningful_and_disjoint() -> None:
    assert _collected("unit") >= 500
    assert _collected("integration") >= 50
    assert _collected("unit and integration") == 0
