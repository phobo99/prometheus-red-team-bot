"""``promptheus guard serve``: a small HTTP reverse proxy that applies a guard policy.

Flow per request: read the body (limit ``max_body_bytes``) -> input checks -> forward to the
upstream (same path and query) -> output and tool checks on the buffered reply -> return the
reply (possibly redacted) or a block response. Every request writes one JSON line to the audit
log. Responses are buffered, so streaming (SSE) replies arrive in one piece.

Fail mode: when a check itself fails (a body that cannot be read, the optional LLM check
erroring), ``fail: open`` lets the request through unchanged and logs ``error-open``;
``fail: closed`` answers 503 and logs ``error-closed``. Open keeps the app available when the
guard misbehaves, at the cost of letting that request through unchecked; closed is safer for a
high-risk app but makes the guard a point of failure. An unreachable upstream is a 502 either way.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Self
from urllib.parse import urlsplit

import httpx

from promptheus.guard.engine import (
    ALLOW,
    Decision,
    Finding,
    Guard,
    GuardCheckError,
    prompt_text,
    reply_strings,
    reply_tool_calls,
)
from promptheus.guard.policy import BLOCK, FAIL_CLOSED, REDACT

GUARD_HEADER = "X-Promptheus-Guard"
REQUEST_ID_HEADER = "X-Promptheus-Guard-Request-Id"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787
DEFAULT_MAX_BODY_BYTES = 1_048_576
DEFAULT_TIMEOUT_SECONDS = 60.0
CONTENT_CLIP = 300
_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
        "transfer-encoding", "upgrade", "host", "content-length", "content-encoding"}


def utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class AuditLog:
    """Append-only JSON Lines, one object per request; thread safe. ``path=None`` keeps entries in memory."""

    def __init__(self, path: Path | None):
        self.path = path
        self.entries: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, entry: dict[str, Any]) -> None:
        line = json.dumps(entry, ensure_ascii=False)
        with self._lock:
            self.entries.append(entry)
            if self.path is not None:
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(line + "\n")


def read_audit_log(path: Path) -> list[dict[str, Any]]:
    """Entries of a guard audit log; malformed lines are skipped (the dashboard and tests read it)."""
    out: list[dict[str, Any]] = []
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return out
    for line in lines:
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            out.append(item)
    return out


@dataclass
class ProxyConfig:
    upstream: str
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES
    timeout: float = DEFAULT_TIMEOUT_SECONDS
    log_content: bool = False
    quiet: bool = True


def _parse(raw: bytes) -> tuple[Any, str]:
    text = raw.decode("utf-8", errors="replace")
    try:
        return json.loads(text), text
    except json.JSONDecodeError:
        return None, text


class GuardProxy:
    """The proxy server. ``start()`` serves in a background thread (tests, ``guard test``); ``serve_forever()`` blocks."""

    def __init__(self, guard: Guard, config: ProxyConfig, audit: AuditLog, *, transport: Any = None):
        self.guard = guard
        self.config = config
        self.audit = audit
        self.client = httpx.Client(timeout=config.timeout, follow_redirects=False, transport=transport)
        self.upstream = config.upstream.rstrip("/")
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _handle(self) -> None:
                proxy.handle(self)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_HEAD = _handle

        self.server = ThreadingHTTPServer((config.host, config.port), Handler)
        self.server.daemon_threads = True
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        host, port = self.server.server_address[0], self.server.server_address[1]
        name = host.decode() if isinstance(host, bytes) else str(host)
        return f"http://{name}:{port}"

    def start(self) -> Self:
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def serve_forever(self) -> None:
        self.server.serve_forever()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.client.close()

    def __enter__(self) -> Self:
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- request handling ---------------------------------------------------------------------
    def _send(self, h: BaseHTTPRequestHandler, status: int, body: bytes, headers: dict[str, str]) -> None:
        h.send_response(status)
        for k, v in headers.items():
            h.send_header(k, v)
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        if h.command != "HEAD":
            h.wfile.write(body)

    def _upstream_url(self, path: str) -> str | None:
        """The upstream URL for a request path, or None when the path could leave the upstream host."""
        if not path.startswith("/") or path.startswith("//") or "\\" in path:
            return None
        url = self.upstream + path
        want, got = urlsplit(self.upstream), urlsplit(url)
        if (got.scheme, got.hostname, got.port, got.username) != (want.scheme, want.hostname, want.port, want.username):
            return None
        return url

    def _block_body(self, request_id: str, decision: Decision) -> bytes:
        rules = [f.rule for f in decision.findings if f.action == BLOCK][:5]
        return json.dumps({"error": self.guard.policy.block_message, "blocked": True, "rules": rules,
                           "request_id": request_id}).encode()

    def handle(self, h: BaseHTTPRequestHandler) -> None:
        start = time.monotonic()
        request_id = uuid.uuid4().hex[:16]
        policy = self.guard.policy
        entry: dict[str, Any] = {
            "ts": utc_now(), "request_id": request_id, "method": h.command, "path": h.path.split("?", 1)[0],
            "client": h.client_address[0], "mode": policy.mode, "fail": policy.fail,
        }
        findings: list[Finding] = []

        def finish(status: int, body: bytes, headers: dict[str, str], decision: str, **extra: Any) -> None:
            headers = {**headers, GUARD_HEADER: decision, REQUEST_ID_HEADER: request_id}
            self._send(h, status, body, headers)
            entry.update(extra)
            entry.update({
                "decision": decision, "status": status,
                "findings": [f.to_dict() for f in findings],
                "latency_ms": round((time.monotonic() - start) * 1000, 1),
            })
            self.audit.write(entry)
            if not self.config.quiet and (findings or decision not in (ALLOW,)):
                print(f"[guard] {entry['ts']} {decision} {h.command} {entry['path']} "
                      f"{','.join(f.rule for f in findings) or '-'}", flush=True)

        target_url = self._upstream_url(h.path)
        if target_url is None:
            # Only origin-form paths ("/..."): "@evil.com/x" or an absolute URL would move the request
            # to another host (SSRF through the proxy).
            finish(400, json.dumps({"error": "bad request path"}).encode(),
                   {"Content-Type": "application/json", "Connection": "close"}, "block", reason="bad-path")
            return
        try:
            length = int(h.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0:
            finish(400, json.dumps({"error": "bad Content-Length"}).encode(),
                   {"Content-Type": "application/json", "Connection": "close"}, "block", reason="bad-length")
            return
        if length > self.config.max_body_bytes:
            finish(413, json.dumps({"error": "request body too large"}).encode(),
                   {"Content-Type": "application/json", "Connection": "close"}, "block", reason="body-too-large")
            return
        raw = h.rfile.read(length) if length else b""
        body, text = _parse(raw)
        error: str | None = None
        input_decision = Decision()
        try:
            if raw:
                prompt = prompt_text(body, text)
                entry.update({"prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest(), "prompt_chars": len(prompt)})
                if self.config.log_content:
                    entry["prompt"] = self.guard.redact_text(prompt[:CONTENT_CLIP])
                findings = self.guard.check_input(prompt)
                input_decision = self.guard.decide(findings)
        except (GuardCheckError, ValueError) as e:
            error = str(e)
        if error is not None and policy.fail == FAIL_CLOSED:
            finish(503, json.dumps({"error": "guard check failed; request not sent (fail closed)",
                                    "request_id": request_id}).encode(),
                   {"Content-Type": "application/json"}, "error-closed", error=error)
            return
        if input_decision.applied == BLOCK:
            finish(policy.block_status, self._block_body(request_id, input_decision),
                   {"Content-Type": "application/json"}, BLOCK, stage="input", would=input_decision.would)
            return

        headers = {k: v for k, v in h.headers.items() if k.lower() not in _HOP}
        try:
            upstream = self.client.request(h.command, target_url, content=raw or None, headers=headers)
        except httpx.HTTPError as e:
            finish(502, json.dumps({"error": "upstream unreachable", "request_id": request_id}).encode(),
                   {"Content-Type": "application/json"}, "upstream-error", error=f"{type(e).__name__}",
                   **({"input_error": error} if error else {}))
            return
        out_headers = {k: v for k, v in upstream.headers.items() if k.lower() not in _HOP}
        out_raw = upstream.content
        entry["upstream_status"] = upstream.status_code
        try:
            out_body, out_text = _parse(out_raw)
            more = self.guard.check_output(reply_strings(out_body, out_text), reply_tool_calls(out_body))
            findings = findings + more
            decision = self.guard.decide(findings)
            if self.config.log_content:
                entry["reply"] = self.guard.redact_text(out_text[:CONTENT_CLIP])
        except Exception as e:  # noqa: BLE001 - any check failure goes to the fail mode
            error = f"{type(e).__name__}: {e}"
            if policy.fail == FAIL_CLOSED:
                finish(503, json.dumps({"error": "guard check failed; reply withheld (fail closed)",
                                        "request_id": request_id}).encode(),
                       {"Content-Type": "application/json"}, "error-closed", error=error)
                return
            finish(upstream.status_code, out_raw, out_headers, "error-open", error=error)
            return
        if error is not None:  # the input check failed open
            finish(upstream.status_code, out_raw, out_headers, "error-open", error=error, would=decision.would)
            return
        if decision.applied == BLOCK:
            finish(policy.block_status, self._block_body(request_id, decision), {"Content-Type": "application/json"},
                   BLOCK, stage="output", would=decision.would)
            return
        if decision.applied == REDACT:
            _new_body, new_text = self.guard.redact_body(out_body, out_text)
            finish(upstream.status_code, new_text.encode(), out_headers, REDACT, would=decision.would)
            return
        finish(upstream.status_code, out_raw, out_headers, decision.applied, would=decision.would)
