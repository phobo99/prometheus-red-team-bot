"""Lint and type-check ratchet: fail when ruff or mypy findings go up, never mass-fix.

``scripts/lint_baseline.json`` records today's ruff and mypy counts (total and per rule
code) plus the tool versions that produced them. This script re-runs both tools and fails
if the total or any single code is above the baseline. When findings go down, lower the
baseline in the same change:

    python scripts/check_lint_baseline.py            # check (CI)
    python scripts/check_lint_baseline.py --update   # rewrite the baseline (refuses increases)
    python scripts/check_lint_baseline.py --print-pins   # "ruff==X mypy==Y" used by CI

Counts depend on the tool versions, so CI installs the pinned versions first. Bumping a tool
means re-running with ``--update --allow-increase`` and reviewing the diff.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASELINE_FILE = ROOT / "scripts" / "lint_baseline.json"
RUFF_TARGETS = ["."]
MYPY_TARGETS = ["promptheus", "apps"]
_MYPY_LINE = re.compile(r"^.+?:\d+(?::\d+)?: error: .*\[(?P<code>[\w-]+)\]\s*$")


def count_ruff(json_output: str) -> Counter[str]:
    """Per-rule counts from ``ruff check --output-format json``."""
    return Counter(item["code"] or "syntax-error" for item in json.loads(json_output or "[]"))


def count_mypy(output: str) -> Counter[str]:
    """Per-error-code counts from mypy's text output (notes and the summary line are ignored)."""
    counts: Counter[str] = Counter()
    for line in output.splitlines():
        match = _MYPY_LINE.match(line)
        if match:
            counts[match.group("code")] += 1
    return counts


def compare(name: str, current: Counter[str], baseline: dict[str, int], baseline_total: int) -> list[str]:
    """Return human-readable failures: total above baseline, or any single code above it."""
    problems: list[str] = []
    total = sum(current.values())
    if total > baseline_total:
        problems.append(f"{name}: {total} findings, baseline is {baseline_total} (+{total - baseline_total})")
    for code, count in sorted(current.items()):
        allowed = baseline.get(code, 0)
        if count > allowed:
            problems.append(f"{name} {code}: {count}, baseline is {allowed} (+{count - allowed})")
    return problems


def _version(module: str) -> str:
    out = subprocess.run([sys.executable, "-m", module, "--version"], capture_output=True, text=True, check=True)
    return out.stdout.strip().split()[1]


def _run(cmd: list[str]) -> str:
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=False).stdout


def measure() -> dict:
    ruff = count_ruff(_run([sys.executable, "-m", "ruff", "check", *RUFF_TARGETS, "--output-format", "json", "--exit-zero"]))
    mypy = count_mypy(_run([sys.executable, "-m", "mypy", *MYPY_TARGETS, "--no-color-output", "--no-pretty"]))
    return {
        "tools": {"ruff": _version("ruff"), "mypy": _version("mypy")},
        "ruff": {"total": sum(ruff.values()), "by_code": dict(sorted(ruff.items()))},
        "mypy": {"total": sum(mypy.values()), "by_code": dict(sorted(mypy.items()))},
    }


def load_baseline() -> dict:
    return json.loads(BASELINE_FILE.read_text(encoding="utf-8"))


def check(current: dict, baseline: dict) -> list[str]:
    problems: list[str] = []
    for tool in ("ruff", "mypy"):
        problems += compare(
            tool,
            Counter(current[tool]["by_code"]),
            baseline[tool]["by_code"],
            baseline[tool]["total"],
        )
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--update", action="store_true", help="rewrite the baseline from the current counts")
    parser.add_argument("--allow-increase", action="store_true", help="with --update: accept higher counts (tool bump)")
    parser.add_argument("--print-pins", action="store_true", help="print the pinned tool versions and exit")
    args = parser.parse_args(argv)

    baseline = load_baseline() if BASELINE_FILE.exists() else None
    if args.print_pins:
        if baseline is None:
            parser.error("no baseline recorded yet")
        print(" ".join(f"{tool}=={version}" for tool, version in baseline["tools"].items()))
        return 0

    current = measure()
    if args.update:
        if baseline is not None and not args.allow_increase:
            problems = check(current, baseline)
            if problems:
                print("Refusing to raise the baseline (use --allow-increase for a tool bump):", *problems, sep="\n  ")
                return 1
        BASELINE_FILE.write_text(json.dumps(current, indent=2, sort_keys=False) + "\n", encoding="utf-8")
        print(f"Baseline written: ruff {current['ruff']['total']}, mypy {current['mypy']['total']}")
        return 0

    if baseline is None:
        print("No baseline found. Run with --update first.", file=sys.stderr)
        return 1
    if current["tools"] != baseline["tools"]:
        print(f"note: tool versions differ from the baseline ({current['tools']} vs {baseline['tools']}); counts may shift.")
    problems = check(current, baseline)
    for tool in ("ruff", "mypy"):
        print(f"{tool}: {current[tool]['total']} findings (baseline {baseline[tool]['total']})")
    if problems:
        print("\nLint/type findings went up. Fix the new ones (do not raise the baseline):", *problems, sep="\n  ")
        return 1
    improved = [t for t in ("ruff", "mypy") if current[t]["total"] < baseline[t]["total"]]
    if improved:
        print(f"Findings went down for {', '.join(improved)}: lower the baseline with --update.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
