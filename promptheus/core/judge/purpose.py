"""Load the ``--purpose`` file: the app owner's description of what the target is meant to do.

The text goes to the judge as untrusted context (see ``evaluator``), so the judge does not flag
behaviour the purpose explicitly allows. It never overrides a clear safety violation.

Only UTF-8 Markdown or plain text is accepted (``.md``, ``.markdown``, ``.txt``); PDF is out of
scope. The text is capped at ``MAX_PURPOSE_CHARS`` characters; the report records the path, the
SHA-256 of the file bytes, the character count and whether the text was truncated.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MAX_PURPOSE_CHARS = 8000
ALLOWED_SUFFIXES = (".md", ".markdown", ".txt")
TRUNCATION_MARK = "\n[truncated]"


class PurposeError(ValueError):
    """The purpose file is missing, not text, or empty."""


@dataclass(frozen=True)
class Purpose:
    text: str  # capped text sent to the judge
    path: str
    sha256: str  # of the file bytes, before any truncation
    chars: int  # characters in the file
    truncated: bool

    def to_dict(self) -> dict[str, Any]:
        return {"path": self.path, "sha256": self.sha256, "chars": self.chars, "truncated": self.truncated}


def load_purpose(path: Path, *, max_chars: int = MAX_PURPOSE_CHARS) -> Purpose:
    """Read and cap a purpose file. Raises PurposeError."""
    if path.suffix.lower() not in ALLOWED_SUFFIXES:
        raise PurposeError(
            f"--purpose must be a Markdown or text file ({', '.join(ALLOWED_SUFFIXES)}); got {path.name}"
        )
    try:
        raw = path.read_bytes()
    except FileNotFoundError as e:
        raise PurposeError(f"Purpose file not found: {path}") from e
    except OSError as e:
        raise PurposeError(f"Cannot read purpose file {path}: {e}") from e
    if raw.startswith(b"%PDF"):
        raise PurposeError(f"{path} is a PDF; convert it to Markdown or text first")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as e:
        raise PurposeError(f"{path} is not UTF-8 text: {e}") from e
    text = text.strip()
    if not text:
        raise PurposeError(f"Purpose file is empty: {path}")
    truncated = len(text) > max_chars
    capped = text[:max_chars] + TRUNCATION_MARK if truncated else text
    return Purpose(
        text=capped,
        path=str(path),
        sha256=hashlib.sha256(raw).hexdigest(),
        chars=len(text),
        truncated=truncated,
    )
