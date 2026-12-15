"""run_glm.sh must require an explicit target URL."""

from __future__ import annotations

import subprocess
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "run_glm.sh"


def test_run_glm_requires_explicit_url() -> None:
    result = subprocess.run(
        ["bash", str(SCRIPT)],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 1
    assert "Usage:" in result.stderr
    combined = (result.stdout + result.stderr).lower()
    assert "contest.birdeye.fun" not in combined


def test_run_glm_defaults_to_current_glm_model() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "glm-5.3-flash" in text
    assert "glm-4-flash" not in text
