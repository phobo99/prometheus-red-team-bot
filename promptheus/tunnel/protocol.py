"""Shared pieces of the tunnel: frames, token check, path/name validation, limits, ``tunnel://`` URLs."""

from __future__ import annotations

import base64
import hmac
import ipaddress
import json
import os
import re
import secrets
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from typing import Any
from urllib.parse import urlsplit

TOKEN_ENV = "PROMPTHEUS_TUNNEL_TOKEN"
FRONT_URL_ENV = "PROMPTHEUS_TUNNEL_URL"
NAME_HEADER = "X-Promptheus-Tunnel-Name"
TARGET_HEADER = "X-Promptheus-Tunnel-Target"
DEFAULT_AGENT_PORT = 8765
DEFAULT_HTTP_PORT = 8788
DEFAULT_FRONT_URL = f"http://127.0.0.1:{DEFAULT_HTTP_PORT}"
DEFAULT_MAX_BODY_BYTES = 1_048_576
DEFAULT_MAX_RESPONSE_BYTES = 4 * 1_048_576
DEFAULT_RATE_PER_MINUTE = 120
DEFAULT_TIMEOUT_SECONDS = 60.0
MIN_TOKEN_CHARS = 16
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
HOP_HEADERS = frozenset({
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
    "transfer-encoding", "upgrade", "host", "content-length", "content-encoding",
})


class TunnelError(ValueError):
    """Bad tunnel configuration or a frame that breaks the protocol."""


def new_token() -> str:
    return secrets.token_urlsafe(32)


def check_token(token: str | None) -> str:
    """The shared secret, from the argument or ``PROMPTHEUS_TUNNEL_TOKEN``; at least 16 characters."""
    value = token or os.environ.get(TOKEN_ENV) or ""
    if len(value) < MIN_TOKEN_CHARS:
        raise TunnelError(f"a tunnel token of at least {MIN_TOKEN_CHARS} characters is required "
                          f"(--token or {TOKEN_ENV}; make one with `promptheus tunnel token`)")
    return value


def token_matches(expected: str, authorization: str | None) -> bool:
    """Constant-time check of an ``Authorization: Bearer <token>`` header."""
    given = (authorization or "").strip()
    if not given.lower().startswith("bearer "):
        given = ""
    else:
        given = given[7:].strip()
    return hmac.compare_digest(given.encode("utf-8"), expected.encode("utf-8"))


def check_name(name: str) -> str:
    if not NAME_RE.match(name or ""):
        raise TunnelError(f"tunnel name {name!r} must match {NAME_RE.pattern} (lowercase letters, digits, dashes)")
    return name


def is_loopback(host: str | None) -> bool:
    if not host:
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def safe_path(path: str) -> str:
    """A request path the agent may append to its target: absolute, no authority, no ``..``, no control chars."""
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        raise TunnelError("path must start with a single '/'")
    if len(path) > 4096 or any(c in path for c in "\\#") or any(ord(c) < 33 or ord(c) == 127 for c in path):
        raise TunnelError("path has characters that are not allowed")
    parts = urlsplit(path)
    if parts.scheme or parts.netloc:
        raise TunnelError("path must not carry a scheme or host")
    if any(seg in {"..", "."} for seg in parts.path.split("/")) or "%2e" in parts.path.lower():
        raise TunnelError("path must not contain dot segments")
    return path


def filter_headers(headers: Iterable[tuple[str, str]] | Mapping[str, str]) -> dict[str, str]:
    items = headers.items() if isinstance(headers, Mapping) else headers
    return {k: v for k, v in items if k.lower() not in HOP_HEADERS}


def encode_body(body: bytes) -> str:
    return base64.b64encode(body).decode("ascii")


def decode_body(text: Any) -> bytes:
    if not isinstance(text, str):
        raise TunnelError("body must be base64 text")
    return base64.b64decode(text.encode("ascii"), validate=True)


def frame(**fields: Any) -> str:
    return json.dumps(fields, separators=(",", ":"))


def parse_frame(raw: str | bytes) -> dict[str, Any]:
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise TunnelError(f"frame is not JSON: {e}") from e
    if not isinstance(data, dict) or not isinstance(data.get("type"), str):
        raise TunnelError("frame must be an object with a 'type'")
    return data


def ws_max_size(max_bytes: int) -> int:
    """WebSocket message cap for a base64 body of ``max_bytes`` plus headers."""
    return max_bytes * 4 // 3 + 65_536


class RateLimiter:
    """Token bucket: ``per_minute`` requests with bursts up to the same number. 0 disables it."""

    def __init__(self, per_minute: int, clock: Callable[[], float] = time.monotonic):
        self.per_minute = per_minute
        self._clock = clock
        self._tokens = float(per_minute)
        self._last = clock()
        self._lock = threading.Lock()

    def allow(self) -> bool:
        if self.per_minute <= 0:
            return True
        with self._lock:
            now = self._clock()
            self._tokens = min(float(self.per_minute), self._tokens + (now - self._last) * self.per_minute / 60.0)
            self._last = now
            if self._tokens >= 1.0:
                self._tokens -= 1.0
                return True
            return False


def resolve_tunnel_url(url: str, front: str | None = None) -> str:
    """``tunnel://NAME/path?q`` -> ``<front>/t/NAME/path?q``; other URLs are returned unchanged.

    ``front`` defaults to ``PROMPTHEUS_TUNNEL_URL`` or http://127.0.0.1:8788 (``tunnel serve``'s HTTP side).
    """
    if not url.lower().startswith("tunnel://"):
        return url
    parts = urlsplit(url)
    check_name(parts.hostname or "")
    if parts.port is not None or parts.username or parts.password:
        raise TunnelError("tunnel:// URLs are tunnel://NAME/path (no port or credentials)")
    base = (front or os.environ.get(FRONT_URL_ENV) or DEFAULT_FRONT_URL).rstrip("/")
    query = f"?{parts.query}" if parts.query else ""
    return f"{base}/t/{parts.hostname}{parts.path}{query}"
