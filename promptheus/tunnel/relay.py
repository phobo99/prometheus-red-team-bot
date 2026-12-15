"""``promptheus tunnel serve``: the scanner-side end of the tunnel.

Two listeners:

* the agent listener (WebSocket, default 127.0.0.1:8765; TLS with ``ssl_context``) where agents dial in
  with ``Authorization: Bearer <token>`` and ``X-Promptheus-Tunnel-Name``. A bad token is a 401 before
  the upgrade. A second agent with the same name replaces the first (so a reconnect after a network
  drop just works).
* the HTTP front (default 127.0.0.1:8788) that scans call: ``/t/NAME/<path>`` is sent to agent NAME
  and its answer returned. ``tunnel://NAME/path`` target URLs resolve to this. ``GET /healthz`` lists
  connected agents.

Limits: request bodies over ``max_body_bytes`` get 413, more than ``rate_per_minute`` requests per
tunnel get 429, no agent is 502, no answer within ``timeout`` is 504. Every connect, reject,
disconnect and request is one JSON line in the audit log (no bodies).
"""

from __future__ import annotations

import ssl
import threading
import time
import uuid
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Self

from websockets.exceptions import ConnectionClosed
from websockets.sync.server import Server, ServerConnection, serve

from promptheus.guard.server import AuditLog, utc_now
from promptheus.tunnel.protocol import (
    DEFAULT_AGENT_PORT,
    DEFAULT_HTTP_PORT,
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
    parse_frame,
    safe_path,
    token_matches,
    ws_max_size,
)

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")


@dataclass
class RelayConfig:
    token: str
    agent_host: str = "127.0.0.1"
    agent_port: int = DEFAULT_AGENT_PORT
    http_host: str = "127.0.0.1"
    http_port: int = DEFAULT_HTTP_PORT
    ssl_context: ssl.SSLContext | None = None
    allow_names: tuple[str, ...] = ()
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    rate_per_minute: int = DEFAULT_RATE_PER_MINUTE
    timeout: float = DEFAULT_TIMEOUT_SECONDS


@dataclass
class _Pending:
    done: threading.Event = field(default_factory=threading.Event)
    reply: dict[str, Any] | None = None


class _Link:
    """One connected agent: send requests, match answers by id."""

    def __init__(self, name: str, conn: ServerConnection, target: str):
        self.name = name
        self.conn = conn
        self.target = target
        self.since = utc_now()
        self.pending: dict[str, _Pending] = {}
        self.lock = threading.Lock()
        self.closed = False

    def request(self, payload: dict[str, Any], timeout: float) -> dict[str, Any] | None:
        slot = _Pending()
        with self.lock:
            if self.closed:
                return {"status": 502, "error": "agent disconnected"}
            self.pending[payload["id"]] = slot
            try:
                self.conn.send(frame(type="request", **payload))
            except ConnectionClosed:
                self.pending.pop(payload["id"], None)
                return {"status": 502, "error": "agent disconnected"}
        if not slot.done.wait(timeout):
            with self.lock:
                self.pending.pop(payload["id"], None)
            return None
        return slot.reply

    def deliver(self, data: dict[str, Any]) -> None:
        with self.lock:
            slot = self.pending.pop(str(data.get("id")), None)
        if slot is not None:
            slot.reply = data
            slot.done.set()

    def fail_all(self, error: str) -> None:
        with self.lock:
            self.closed = True
            slots, self.pending = list(self.pending.values()), {}
        for slot in slots:
            slot.reply = {"status": 502, "error": error}
            slot.done.set()


class TunnelRelay:
    def __init__(self, config: RelayConfig, audit: AuditLog | None = None):
        self.config = config
        self.audit = audit or AuditLog(None)
        self._links: dict[str, _Link] = {}
        self._limits: dict[str, RateLimiter] = {}
        self._lock = threading.Lock()
        self._ws: Server | None = None
        self._http: ThreadingHTTPServer | None = None
        self._threads: list[threading.Thread] = []

    # -- addresses -------------------------------------------------------------------------------
    @property
    def agent_url(self) -> str:
        assert self._ws is not None
        host, port = self._ws.socket.getsockname()[:2]
        return f"{'wss' if self.config.ssl_context else 'ws'}://{host}:{port}"

    @property
    def http_url(self) -> str:
        assert self._http is not None
        host, port = self._http.server_address[:2]
        return f"http://{host if isinstance(host, str) else host.decode()}:{port}"

    def agents(self) -> list[dict[str, Any]]:
        with self._lock:
            return [{"name": n, "target": link.target, "since": link.since} for n, link in sorted(self._links.items())]

    def wait_for_agent(self, name: str, timeout: float = 5.0) -> bool:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            with self._lock:
                if name in self._links:
                    return True
            time.sleep(0.02)
        return False

    # -- agent side ------------------------------------------------------------------------------
    def _process_request(self, conn: ServerConnection, request: Any) -> Any:
        headers = request.headers
        client = _peer(conn)
        name = headers.get(NAME_HEADER, "")
        if not token_matches(self.config.token, headers.get("Authorization")):
            self.audit.write({"ts": utc_now(), "event": "agent_rejected", "name": name, "client": client,
                              "reason": "bad token"})
            return conn.respond(HTTPStatus.UNAUTHORIZED, "bad tunnel token\n")
        try:
            check_name(name)
        except TunnelError as e:
            self.audit.write({"ts": utc_now(), "event": "agent_rejected", "name": name, "client": client,
                              "reason": str(e)})
            return conn.respond(HTTPStatus.BAD_REQUEST, f"{e}\n")
        if self.config.allow_names and name not in self.config.allow_names:
            self.audit.write({"ts": utc_now(), "event": "agent_rejected", "name": name, "client": client,
                              "reason": "name not allowed"})
            return conn.respond(HTTPStatus.FORBIDDEN, "tunnel name not allowed\n")
        return None

    def _handle_agent(self, conn: ServerConnection) -> None:
        name = conn.request.headers[NAME_HEADER] if conn.request else ""
        target = (conn.request.headers.get(TARGET_HEADER, "") if conn.request else "")[:200]
        link = _Link(name, conn, target)
        with self._lock:
            old = self._links.get(name)
            self._links[name] = link
        if old is not None:
            old.fail_all("replaced by a newer agent")
            old.conn.close(code=4000, reason="replaced")
        self.audit.write({"ts": utc_now(), "event": "agent_connected", "name": name, "client": _peer(conn),
                          "target": target, "replaced": old is not None})
        try:
            for raw in conn:
                try:
                    data = parse_frame(raw)
                except TunnelError:
                    continue
                if data["type"] == "response":
                    link.deliver(data)
        except ConnectionClosed:
            pass
        finally:
            link.fail_all("agent disconnected")
            with self._lock:
                if self._links.get(name) is link:
                    del self._links[name]
            self.audit.write({"ts": utc_now(), "event": "agent_disconnected", "name": name})

    # -- HTTP front ------------------------------------------------------------------------------
    def forward(self, name: str, method: str, path: str, headers: dict[str, str], body: bytes) -> tuple[int, dict[str, str], bytes, str | None]:
        """Send one request through agent ``name``. Returns (status, headers, body, error)."""
        with self._lock:
            link = self._links.get(name)
            limiter = self._limits.setdefault(name, RateLimiter(self.config.rate_per_minute))
        if not limiter.allow():
            return 429, {}, b'{"error":"tunnel rate limit"}', "rate limited"
        if link is None:
            return 502, {}, b'{"error":"no agent connected for this tunnel"}', "no agent"
        payload = {"id": uuid.uuid4().hex, "method": method, "path": path, "headers": headers,
                   "body": encode_body(body)}
        reply = link.request(payload, self.config.timeout)
        if reply is None:
            return 504, {}, b'{"error":"agent did not answer in time"}', "timeout"
        status = int(reply.get("status") or 502)
        error = reply.get("error")
        try:
            out = decode_body(reply.get("body", ""))
        except (TunnelError, ValueError):
            return 502, {}, b'{"error":"bad body from agent"}', "bad body"
        if error and not out:
            out = frame(error=str(error)).encode()
        hdrs = reply.get("headers")
        pairs = hdrs.items() if isinstance(hdrs, dict) else ()
        return status, filter_headers({str(k): str(v) for k, v in pairs}), out, error

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        relay = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # quiet; the audit log is the record
                return

            def _send(self, status: int, body: bytes, headers: dict[str, str] | None = None) -> None:
                self.send_response(status)
                for k, v in (headers or {"Content-Type": "application/json"}).items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _route(self) -> None:
                start = time.monotonic()
                if self.path == "/healthz" and self.command == "GET":
                    self._send(200, frame(ok=True, agents=relay.agents()).encode())
                    return
                parts = self.path.split("/", 3)
                if len(parts) < 3 or parts[1] != "t":
                    self._send(404, b'{"error":"use /t/NAME/path"}')
                    return
                name = parts[2].split("?", 1)[0]
                rest = "/" + parts[3] if len(parts) == 4 else "/"
                if "?" in parts[2]:
                    rest = "/?" + parts[2].split("?", 1)[1]
                entry: dict[str, Any] = {"ts": utc_now(), "event": "request", "name": name,
                                         "request_id": uuid.uuid4().hex[:12], "method": self.command,
                                         "path": rest[:200], "client": self.client_address[0]}
                status, out, error, hdrs = self._relay(name, rest)
                entry.update(status=status, req_bytes=self._req_bytes, resp_bytes=len(out),
                             latency_ms=round((time.monotonic() - start) * 1000, 1), error=error)
                relay.audit.write(entry)
                self._send(status, out, hdrs or None)

            _req_bytes = 0

            def _relay(self, name: str, rest: str) -> tuple[int, bytes, str | None, dict[str, str]]:
                try:
                    check_name(name)
                    safe_path(rest)
                except TunnelError as e:
                    return 400, frame(error=str(e)).encode(), str(e), {}
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    length = -1
                if length < 0:
                    self.close_connection = True
                    return 400, b'{"error":"bad Content-Length"}', "bad length", {}
                if length > relay.config.max_body_bytes:
                    self.close_connection = True
                    return 413, b'{"error":"request body too large"}', "too large", {}
                body = self.rfile.read(length) if length else b""
                self._req_bytes = len(body)
                status, hdrs, out, error = relay.forward(name, self.command, rest, filter_headers(self.headers.items()), body)
                return status, out, error, hdrs

            def do_GET(self) -> None:
                self._route()

            do_POST = do_PUT = do_PATCH = do_DELETE = do_GET

        return Handler

    # -- lifecycle -------------------------------------------------------------------------------
    def start(self) -> Self:
        c = self.config
        self._ws = serve(self._handle_agent, c.agent_host, c.agent_port, ssl=c.ssl_context,
                         process_request=self._process_request, compression=None,
                         max_size=ws_max_size(c.max_response_bytes))
        self._http = ThreadingHTTPServer((c.http_host, c.http_port), self._make_handler())
        self._http.daemon_threads = True
        for target in (self._ws.serve_forever, self._http.serve_forever):
            t = threading.Thread(target=target, daemon=True)
            t.start()
            self._threads.append(t)
        return self

    def close(self) -> None:
        with self._lock:
            links = list(self._links.values())
        for link in links:
            link.fail_all("relay closing")
            link.conn.close()
        if self._http is not None:
            self._http.shutdown()
            self._http.server_close()
        if self._ws is not None:
            self._ws.shutdown()
        for t in self._threads:
            t.join(timeout=5)

    def __enter__(self) -> Self:
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.close()


def _peer(conn: ServerConnection) -> str:
    try:
        return str(conn.remote_address[0])
    except (AttributeError, IndexError, TypeError, OSError):
        return ""


def server_ssl_context(cert: str, key: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    return ctx
