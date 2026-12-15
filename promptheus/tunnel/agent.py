"""``promptheus tunnel agent``: runs inside the private network and dials out to the relay.

The agent only forwards to the one ``target`` given at start: requests carry a path, never a host,
and the final URL is checked against the target's scheme, host and port before sending. Methods
(default POST only) and optional path prefixes are allowlisted; bodies over ``max_body_bytes`` and
requests over ``rate_per_minute`` are refused locally. The connection to the relay must be ``wss://``
unless the relay is on loopback (tests) or ``allow_plain`` is set. On a dropped connection the agent
reconnects with backoff (1 s doubling to 30 s).
"""

from __future__ import annotations

import ssl
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx
from websockets.exceptions import ConnectionClosed, InvalidHandshake, InvalidStatus
from websockets.sync.client import ClientConnection, connect

from promptheus.guard.server import AuditLog, utc_now
from promptheus.tunnel.protocol import (
    DEFAULT_MAX_BODY_BYTES,
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_RATE_PER_MINUTE,
    DEFAULT_TIMEOUT_SECONDS,
    NAME_HEADER,
    TARGET_HEADER,
    RateLimiter,
    TunnelError,
    check_name,
    decode_body,
    encode_body,
    filter_headers,
    frame,
    is_loopback,
    parse_frame,
    safe_path,
    ws_max_size,
)

DEFAULT_METHODS = ("POST",)


@dataclass(frozen=True)
class Target:
    scheme: str
    host: str
    port: int
    base_path: str

    @classmethod
    def parse(cls, url: str) -> Target:
        parts = urlsplit(url)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise TunnelError("--target must be an http(s) URL with a host")
        if parts.username or parts.password or parts.query or parts.fragment:
            raise TunnelError("--target must not carry credentials, a query or a fragment")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        return cls(parts.scheme, parts.hostname, port, parts.path.rstrip("/"))

    def url_for(self, path: str) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        url = f"{self.scheme}://{host}:{self.port}{self.base_path}{safe_path(path)}"
        parts = urlsplit(url)
        # Defence in depth: whatever the path was, the request still goes to the configured host and port.
        if (parts.scheme, parts.hostname, parts.port) != (self.scheme, self.host.lower(), self.port):
            raise TunnelError("request would leave the configured target")
        return url

    def __str__(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}:{self.port}{self.base_path}"


@dataclass
class AgentConfig:
    target: str
    connect: str
    token: str
    name: str = "default"
    allow_methods: tuple[str, ...] = DEFAULT_METHODS
    allow_paths: tuple[str, ...] = ()
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    rate_per_minute: int = DEFAULT_RATE_PER_MINUTE
    timeout: float = DEFAULT_TIMEOUT_SECONDS
    ca_file: str | None = None
    allow_plain: bool = False
    workers: int = 4


def check_connect_url(url: str, allow_plain: bool) -> str:
    parts = urlsplit(url)
    if parts.scheme not in {"ws", "wss"} or not parts.hostname:
        raise TunnelError("--connect must be a ws:// or wss:// URL")
    if parts.scheme == "ws" and not (allow_plain or is_loopback(parts.hostname)):
        raise TunnelError("--connect must use wss:// (TLS); plain ws:// is only allowed to localhost "
                          "or with --allow-plain")
    return url


class TunnelAgent:
    def __init__(self, config: AgentConfig, audit: AuditLog | None = None,
                 http_client: httpx.Client | None = None, sleep: Callable[[float], Any] | None = None):
        self.config = config
        self.target = Target.parse(config.target)
        check_name(config.name)
        check_connect_url(config.connect, config.allow_plain)
        self.methods = tuple(m.upper() for m in config.allow_methods)
        self.audit = audit or AuditLog(None)
        self.limiter = RateLimiter(config.rate_per_minute)
        self._http = http_client or httpx.Client(timeout=config.timeout, follow_redirects=False, trust_env=False)
        self._stop = threading.Event()
        self._sleep = sleep or self._stop.wait
        self._conn: ClientConnection | None = None
        self._send_lock = threading.Lock()
        self.connected = threading.Event()

    # -- one request -----------------------------------------------------------------------------
    def handle(self, data: dict[str, Any]) -> dict[str, Any]:
        """Turn one request frame into a response frame (no network on refusal)."""
        start = time.monotonic()
        rid = str(data.get("id", ""))[:64]
        method = str(data.get("method", "")).upper()
        path = data.get("path", "")
        entry: dict[str, Any] = {"ts": utc_now(), "event": "request", "id": rid[:12], "method": method,
                                 "path": str(path)[:200], "target": str(self.target)}
        status, headers, body, error = self._forward(method, path, data)
        entry.update(status=status, resp_bytes=len(body), error=error,
                     latency_ms=round((time.monotonic() - start) * 1000, 1))
        self.audit.write(entry)
        reply: dict[str, Any] = {"id": rid, "status": status, "headers": headers, "body": encode_body(body)}
        if error:
            reply["error"] = error
        return reply

    def _forward(self, method: str, path: Any, data: dict[str, Any]) -> tuple[int, dict[str, str], bytes, str | None]:
        def refuse(status: int, error: str) -> tuple[int, dict[str, str], bytes, str]:
            return status, {"Content-Type": "application/json"}, frame(error=error).encode(), error

        if method not in self.methods:
            return refuse(403, f"method {method or '?'} not allowed by the agent")
        try:
            url = self.target.url_for(path)
        except TunnelError as e:
            return refuse(403, str(e))
        if self.config.allow_paths and not any(urlsplit(path).path.startswith(p) for p in self.config.allow_paths):
            return refuse(403, "path not allowed by the agent")
        try:
            body = decode_body(data.get("body", ""))
        except (TunnelError, ValueError):
            return refuse(400, "bad request body")
        if len(body) > self.config.max_body_bytes:
            return refuse(413, "request body too large for the agent")
        if not self.limiter.allow():
            return refuse(429, "agent rate limit")
        raw_headers = data.get("headers")
        pairs = raw_headers.items() if isinstance(raw_headers, dict) else ()
        headers = filter_headers({str(k): str(v) for k, v in pairs})
        try:
            with self._http.stream(method, url, content=body, headers=headers) as resp:
                chunks: list[bytes] = []
                size = 0
                for chunk in resp.iter_bytes():
                    size += len(chunk)
                    if size > self.config.max_response_bytes:
                        return refuse(502, "target response too large")
                    chunks.append(chunk)
                return resp.status_code, filter_headers(resp.headers.items()), b"".join(chunks), None
        except httpx.HTTPError as e:
            return refuse(502, f"target unreachable: {type(e).__name__}")

    # -- connection loop -------------------------------------------------------------------------
    def _ssl(self) -> ssl.SSLContext | None:
        if not self.config.connect.startswith("wss://"):
            return None
        ctx = ssl.create_default_context(cafile=self.config.ca_file)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx

    def _send(self, conn: ClientConnection, reply: dict[str, Any]) -> None:
        with self._send_lock:
            try:
                conn.send(frame(type="response", **reply))
            except ConnectionClosed:
                pass

    def _answer(self, conn: ClientConnection, data: dict[str, Any]) -> None:
        self._send(conn, self.handle(data))

    def run_once(self) -> str:
        """Connect, serve until the connection closes. Returns why it ended."""
        host = urlsplit(self.config.connect).hostname
        try:
            conn = connect(
                self.config.connect,
                additional_headers={"Authorization": f"Bearer {self.config.token}", NAME_HEADER: self.config.name,
                                    TARGET_HEADER: str(self.target)},
                ssl=self._ssl(), compression=None, proxy=None if is_loopback(host) else True,
                max_size=ws_max_size(self.config.max_body_bytes), open_timeout=15,
            )
        except InvalidStatus as e:
            code = e.response.status_code
            self.audit.write({"ts": utc_now(), "event": "rejected", "status": code})
            return f"rejected:{code}"
        except (OSError, InvalidHandshake, TimeoutError) as e:
            self.audit.write({"ts": utc_now(), "event": "connect_failed", "error": type(e).__name__})
            return "connect_failed"
        self._conn = conn
        self.connected.set()
        self.audit.write({"ts": utc_now(), "event": "connected", "relay": self.config.connect,
                          "name": self.config.name, "target": str(self.target)})
        pool = ThreadPoolExecutor(max_workers=max(1, self.config.workers), thread_name_prefix="tunnel-agent")
        try:
            while not self._stop.is_set():
                try:
                    raw = conn.recv(timeout=0.5)
                except TimeoutError:
                    continue
                try:
                    data = parse_frame(raw)
                except TunnelError:
                    continue
                if data["type"] == "request":
                    pool.submit(self._answer, conn, data)
        except ConnectionClosed:
            pass
        finally:
            self.connected.clear()
            pool.shutdown(wait=True)
            conn.close()
            self._conn = None
            self.audit.write({"ts": utc_now(), "event": "disconnected"})
        return "stopped" if self._stop.is_set() else "closed"

    def run(self, max_attempts: int | None = None) -> str:
        """Keep the tunnel up: reconnect with backoff. A 401/403 stops (a wrong token will not fix itself)."""
        delay = 1.0
        attempts = 0
        result = "stopped"
        while not self._stop.is_set():
            attempts += 1
            result = self.run_once()
            if result.startswith("rejected:4") or self._stop.is_set():
                return result
            if max_attempts is not None and attempts >= max_attempts:
                return result
            if result == "closed":
                delay = 1.0
            self._sleep(delay)
            delay = min(delay * 2, 30.0)
        return result

    def stop(self) -> None:
        """Ask the loop to end; it closes the connection within ~0.5 s (safe from a signal handler)."""
        self._stop.set()

