"""Tests for ~/.config/promptheus/config.json permissions."""

from __future__ import annotations

import stat
from pathlib import Path

from promptheus import config_store


def test_save_config_writes_restrictive_permissions(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    path = config_store.save_config({"api_key": "secret", "provider": "openai"})

    assert path == tmp_path / "promptheus" / "config.json"
    assert path.is_file()
    assert config_store.load_config()["api_key"] == "secret"

    file_mode = stat.S_IMODE(path.stat().st_mode)
    dir_mode = stat.S_IMODE(path.parent.stat().st_mode)
    assert file_mode == 0o600
    assert dir_mode == 0o700


def test_save_config_tightens_existing_world_readable_file(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    config_dir = tmp_path / "promptheus"
    config_dir.mkdir()
    existing = config_dir / "config.json"
    existing.write_text("{}\n", encoding="utf-8")
    existing.chmod(0o644)
    config_dir.chmod(0o755)

    path = config_store.save_config({"model": "glm-5.3-flash"})
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
