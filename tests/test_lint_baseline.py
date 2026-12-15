"""The lint/type ratchet: counts parse correctly and any increase is reported."""

from __future__ import annotations

import importlib.util
import json
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("check_lint_baseline", ROOT / "scripts" / "check_lint_baseline.py")
assert _spec is not None and _spec.loader is not None
ratchet = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ratchet)


def test_count_ruff_groups_by_rule_code() -> None:
    out = json.dumps([{"code": "F401"}, {"code": "F401"}, {"code": "I001"}, {"code": None}])
    assert ratchet.count_ruff(out) == Counter({"F401": 2, "I001": 1, "syntax-error": 1})
    assert ratchet.count_ruff("") == Counter()


def test_count_mypy_groups_by_error_code_and_skips_notes_and_summary() -> None:
    out = (
        'a.py:3: error: Argument 1 to "int" has incompatible type  [arg-type]\n'
        "a.py:9:5: error: Missing return statement  [return]\n"
        "a.py:9:5: note: See https://mypy.readthedocs.io  [return]\n"
        "b.py:1: error: Incompatible types  [arg-type]\n"
        "Found 3 errors in 2 files (checked 5 source files)"
    )
    assert ratchet.count_mypy(out) == Counter({"arg-type": 2, "return": 1})


def test_compare_passes_when_equal_or_lower() -> None:
    assert ratchet.compare("ruff", Counter({"F401": 2}), {"F401": 2, "I001": 5}, 7) == []


def test_compare_flags_total_increase() -> None:
    problems = ratchet.compare("ruff", Counter({"F401": 3}), {"F401": 3}, 2)
    assert any("baseline is 2 (+1)" in p for p in problems)


def test_compare_flags_a_new_code_even_when_the_total_dropped() -> None:
    problems = ratchet.compare("mypy", Counter({"attr-defined": 1}), {"arg-type": 5}, 5)
    assert problems == ["mypy attr-defined: 1, baseline is 0 (+1)"]


def test_baseline_file_is_well_formed_and_consistent() -> None:
    baseline = json.loads((ROOT / "scripts" / "lint_baseline.json").read_text(encoding="utf-8"))
    assert set(baseline["tools"]) == {"ruff", "mypy"}
    for tool in ("ruff", "mypy"):
        assert baseline[tool]["total"] == sum(baseline[tool]["by_code"].values())


@pytest.mark.parametrize("tool", ["ruff", "mypy"])
def test_check_reports_regression_against_baseline(tool: str) -> None:
    baseline = {t: {"total": 1, "by_code": {"X": 1}} for t in ("ruff", "mypy")}
    current = {t: {"total": 1, "by_code": {"X": 1}} for t in ("ruff", "mypy")}
    assert ratchet.check(current, baseline) == []
    current[tool] = {"total": 2, "by_code": {"X": 2}}
    assert len(ratchet.check(current, baseline)) == 2
