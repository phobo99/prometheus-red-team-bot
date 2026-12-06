"""Persistent config file at ~/.config/promptheus/config.json (respects XDG_CONFIG_HOME).

The config directory is created with mode 0700 and config.json is written with
mode 0600 because the file may contain a plaintext API key.
"""

import json
import os
from pathlib import Path
from typing import Any

_DIR_MODE = 0o700
_FILE_MODE = 0o600


def _config_dir() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else Path.home() / ".config"
    return base / "promptheus"


def _config_path() -> Path:
    return _config_dir() / "config.json"


def config_exists() -> bool:
    return _config_path().is_file()


def load_config() -> dict[str, Any]:
    path = _config_path()
    if not path.is_file():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}


def save_config(data: dict[str, Any]) -> Path:
    """Write config dict to disk with 0600 perms (directory 0700). Returns the path written to."""
    path = _config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, _DIR_MODE)
    payload = json.dumps(data, indent=2) + "\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, _FILE_MODE)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(payload)
    os.chmod(path, _FILE_MODE)
    return path


def config_path_display() -> str:
    return str(_config_path())
