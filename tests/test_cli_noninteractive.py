"""The setup wizard never blocks a CI run whose judge key comes from the environment."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

import apps.cli.main as cli


@pytest.mark.parametrize("env", ["PROMPTHEUS_JUDGE_API_KEY", "OPENAI_API_KEY"])
def test_env_key_skips_wizard(monkeypatch: pytest.MonkeyPatch, env: str) -> None:
    for name in ("PROMPTHEUS_JUDGE_API_KEY", "OPENAI_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(env, "sk-test")
    wizard = MagicMock()
    monkeypatch.setattr(cli, "config_exists", lambda: False)
    monkeypatch.setattr(cli, "run_wizard", wizard)
    cli._ensure_configured()
    wizard.assert_not_called()


def test_wizard_still_runs_without_config_or_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("PROMPTHEUS_JUDGE_API_KEY", "OPENAI_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    wizard = MagicMock()
    monkeypatch.setattr(cli, "config_exists", lambda: False)
    monkeypatch.setattr(cli, "run_wizard", wizard)
    monkeypatch.setattr(cli, "reload_config", lambda: None)
    cli._ensure_configured()
    wizard.assert_called_once()
