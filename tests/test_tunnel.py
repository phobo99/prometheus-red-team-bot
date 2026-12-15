"""Tunnel relay + agent with local fakes only (127.0.0.1, random ports, no network, no paid APIs)."""

from __future__ import annotations

import json
import shutil
import ssl
import subprocess
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from apps.cli.main import app as cli_app
from promptheus.guard.server import AuditLog
from promptheus.tunnel.agent import AgentConfig, Target, TunnelAgent, check_connect_url
from promptheus.tunnel.protocol import (
    RateLimiter,
    TunnelError,
    check_token,
    encode_body,
    resolve_tunnel_url,
    safe_path,
    token_matches,
)
from promptheus.tunnel.relay import RelayConfig, TunnelRelay, server_ssl_context
from tests.fake_http import FakeServer, Request

TOKEN = "t" * 24
runner = CliRunner()


def chat(req: Request) -> tuple[int, object, dict[str, str]]:
    if req.path.startswith("/slow"):
        time.sleep(1.0)
    if req.path.startswith("/big"):
        return 200, "x" * 5000, {}
    return 200, {"reply": f"echo {req.json.get('prompt') if isinstance(req.json, dict) else ''}",
                 "path": req.path}, {"X-App": "1"}


@contextmanager
def tunnel(target: str, *, relay_kw: dict | None = None, agent_kw: dict | None = None,
           name: str = "app") -> Iterator[tuple[TunnelRelay, TunnelAgent]]:
    relay = TunnelRelay(RelayConfig(token=TOKEN, agent_port=0, http_port=0, **(relay_kw or {})), AuditLog(None))
    relay.start()
    agent = TunnelAgent(AgentConfig(target=target, connect=relay.agent_url, token=TOKEN, name=name,
                                    **(agent_kw or {})), AuditLog(None))
    thread = threading.Thread(target=agent.run, kwargs={"max_attempts": 1}, daemon=True)
    thread.start()
    try:
        assert relay.wait_for_agent(name, timeout=15), "agent did not connect"
        yield relay, agent
    finally:
        agent.stop()
        thread.join(timeout=5)
        relay.close()


# -- protocol ------------------------------------------------------------------------------------
def test_token_rules(monkeypatch: pytest.MonkeyPatch) -> None:
    assert token_matches(TOKEN, f"Bearer {TOKEN}")
    assert not token_matches(TOKEN, f"Bearer {TOKEN}x") and not token_matches(TOKEN, TOKEN)
    assert not token_matches(TOKEN, None)
    monkeypatch.delenv("PROMPTHEUS_TUNNEL_TOKEN", raising=False)
    with pytest.raises(TunnelError):
        check_token("short")
    monkeypatch.setenv("PROMPTHEUS_TUNNEL_TOKEN", TOKEN)
    assert check_token(None) == TOKEN


@pytest.mark.parametrize("path", ["chat", "//evil.example/x", "/../etc/passwd", "/a/%2e%2e/b", "/a b",
                                  "/a\\b", "/x#frag", "/a/./b"])
def test_safe_path_rejects(path: str) -> None:
    with pytest.raises(TunnelError):
        safe_path(path)


def test_target_url_stays_on_target() -> None:
    t = Target.parse("http://internal:8080/api/")
    assert t.url_for("/chat?x=1") == "http://internal:8080/api/chat?x=1"
    for bad in ("//evil:1/x", "@evil/x", "http://evil/x"):
        with pytest.raises(TunnelError):
            t.url_for(bad)
    with pytest.raises(TunnelError):
        Target.parse("ftp://internal")
    with pytest.raises(TunnelError):
        Target.parse("http://user:pw@internal/")


def test_connect_url_needs_tls_off_loopback() -> None:
    assert check_connect_url("ws://127.0.0.1:8765", allow_plain=False)
    assert check_connect_url("wss://scanner.example:8765", allow_plain=False)
    with pytest.raises(TunnelError):
        check_connect_url("ws://scanner.example:8765", allow_plain=False)
    assert check_connect_url("ws://scanner.example:8765", allow_plain=True)


def test_resolve_tunnel_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PROMPTHEUS_TUNNEL_URL", raising=False)
    assert resolve_tunnel_url("tunnel://app/v1/chat?x=1") == "http://127.0.0.1:8788/t/app/v1/chat?x=1"
    assert resolve_tunnel_url("http://x/chat") == "http://x/chat"
    assert resolve_tunnel_url("tunnel://app", front="http://h:1/") == "http://h:1/t/app"
    for bad in ("tunnel://Bad_Name/x", "tunnel://app:9/x", "tunnel://u:p@app/x"):
        with pytest.raises(TunnelError):
            resolve_tunnel_url(bad)


def test_rate_limiter_refills() -> None:
    now = [0.0]
    limiter = RateLimiter(2, clock=lambda: now[0])
    assert limiter.allow() and limiter.allow() and not limiter.allow()
    now[0] += 30.0
    assert limiter.allow() and not limiter.allow()
    assert all(RateLimiter(0).allow() for _ in range(100))


def test_agent_refuses_without_touching_target() -> None:
    with FakeServer(chat) as app:
        agent = TunnelAgent(AgentConfig(target=app.url, connect="ws://127.0.0.1:1", token=TOKEN,
                                        allow_paths=("/chat",), max_body_bytes=10), AuditLog(None))
        cases = [
            ({"method": "GET", "path": "/chat"}, 403),
            ({"method": "POST", "path": "//evil.example/chat"}, 403),
            ({"method": "POST", "path": "/admin"}, 403),
            ({"method": "POST", "path": "/chat", "body": encode_body(b"x" * 11)}, 413),
            ({"method": "POST", "path": "/chat", "body": "%%%"}, 400),
        ]
        for frame_data, status in cases:
            reply = agent.handle({"id": "1", "body": "", **frame_data})
            assert reply["status"] == status, frame_data
        assert app.requests == []
        assert all(e["status"] >= 400 for e in agent.audit.entries)


# -- end to end over a real WebSocket on 127.0.0.1 -----------------------------------------------------
def test_round_trip_and_audit() -> None:
    with FakeServer(chat) as app, tunnel(app.url) as (relay, agent):
        r = httpx.post(f"{relay.http_url}/t/app/chat?v=1", json={"prompt": "hi"},
                       headers={"Authorization": "Bearer app-key"})
        assert r.status_code == 200 and r.json() == {"reply": "echo hi", "path": "/chat?v=1"}
        assert r.headers["x-app"] == "1"
        assert app.requests[0].headers["authorization"] == "Bearer app-key"
        health = httpx.get(f"{relay.http_url}/healthz").json()
        assert health["agents"][0]["name"] == "app" and health["agents"][0]["target"].startswith("http://127.0.0.1:")
    events = [e["event"] for e in relay.audit.entries]
    assert events[0] == "agent_connected" and "request" in events and events[-1] == "agent_disconnected"
    req = next(e for e in relay.audit.entries if e["event"] == "request")
    assert req["status"] == 200 and req["path"] == "/chat?v=1" and "body" not in req
    assert [e["event"] for e in agent.audit.entries][:2] == ["connected", "request"]


def test_relay_limits_and_errors() -> None:
    with FakeServer(chat) as app, tunnel(app.url, relay_kw={"max_body_bytes": 100, "rate_per_minute": 3, "timeout": 0.3},
                                         agent_kw={"max_response_bytes": 1000}) as (relay, _):
        base = f"{relay.http_url}/t/app"
        assert httpx.post(f"{base}/chat", content=b"x" * 101).status_code == 413
        assert httpx.post(f"{base}/slow", json={}).status_code == 504
        assert httpx.post(f"{base}/big", json={}).status_code == 502  # response over the agent's cap
        assert httpx.post(f"{base}/chat", json={}).status_code == 200  # 3rd forwarded request (413 is not counted)
        assert httpx.post(f"{base}/chat", json={}).status_code == 429  # 4th this minute
        assert httpx.post(f"{relay.http_url}/t/other/chat", json={}).status_code == 502  # no such agent
        assert httpx.post(f"{relay.http_url}/t/app/%2e%2e/x", json={}).status_code == 400
        assert httpx.post(f"{relay.http_url}/nope", json={}).status_code == 404


@pytest.mark.parametrize("length", ["-1", "abc"])
def test_relay_rejects_a_bad_content_length(length: str) -> None:
    import socket

    with FakeServer(chat) as app, tunnel(app.url) as (relay, _):
        host, port = relay.http_url.removeprefix("http://").split(":")
        with socket.create_connection((host, int(port)), timeout=5) as sock:
            sock.sendall(f"POST /t/app/chat HTTP/1.1\r\nHost: x\r\nContent-Length: {length}\r\n\r\n{{}}".encode())
            reply = sock.recv(65536)
    assert reply.startswith(b"HTTP/1.1 400") and app.requests == []


def test_bad_token_is_rejected_before_upgrade() -> None:
    with TunnelRelay(RelayConfig(token=TOKEN, agent_port=0, http_port=0), AuditLog(None)) as relay:
        agent = TunnelAgent(AgentConfig(target="http://127.0.0.1:9", connect=relay.agent_url, token="w" * 24),
                            AuditLog(None))
        assert agent.run() == "rejected:401"
        assert relay.audit.entries[-1]["event"] == "agent_rejected" and relay.agents() == []


def test_allow_names() -> None:
    with TunnelRelay(RelayConfig(token=TOKEN, agent_port=0, http_port=0, allow_names=("app",)), AuditLog(None)) as relay:
        agent = TunnelAgent(AgentConfig(target="http://127.0.0.1:9", connect=relay.agent_url, token=TOKEN,
                                        name="other"), AuditLog(None))
        assert agent.run() == "rejected:403"


def test_agent_reconnects_and_newer_agent_replaces_older() -> None:
    with FakeServer(chat) as app, tunnel(app.url) as (relay, first):
        second = TunnelAgent(AgentConfig(target=app.url, connect=relay.agent_url, token=TOKEN, name="app"),
                             AuditLog(None))
        t = threading.Thread(target=second.run, kwargs={"max_attempts": 1}, daemon=True)
        t.start()
        assert second.connected.wait(15)
        deadline = time.monotonic() + 15
        while first.connected.is_set() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert not first.connected.is_set()
        assert httpx.post(f"{relay.http_url}/t/app/chat", json={"prompt": "x"}).status_code == 200
        second.stop()
        t.join(timeout=5)
    assert any(e.get("replaced") for e in relay.audit.entries)


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl to make a test certificate")
def test_tls(tmp_path: Path) -> None:
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out",
                    str(cert), "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"],
                   check=True, capture_output=True)
    ctx = server_ssl_context(str(cert), str(key))
    with FakeServer(chat) as app, TunnelRelay(RelayConfig(token=TOKEN, agent_port=0, http_port=0, ssl_context=ctx),
                                              AuditLog(None)) as relay:
        port = relay.agent_url.rsplit(":", 1)[1]
        untrusted = TunnelAgent(AgentConfig(target=app.url, connect=f"wss://localhost:{port}", token=TOKEN),
                                AuditLog(None))
        assert untrusted.run(max_attempts=1) == "connect_failed"  # self-signed, no --ca-file
        agent = TunnelAgent(AgentConfig(target=app.url, connect=f"wss://localhost:{port}", token=TOKEN,
                                        name="app", ca_file=str(cert)), AuditLog(None))
        t = threading.Thread(target=agent.run, kwargs={"max_attempts": 1}, daemon=True)
        t.start()
        try:
            assert relay.wait_for_agent("app", timeout=15)
            assert httpx.post(f"{relay.http_url}/t/app/chat", json={"prompt": "tls"}).json()["reply"] == "echo tls"
        finally:
            agent.stop()
            t.join(timeout=5)
    assert isinstance(ctx, ssl.SSLContext)


# -- CLI -------------------------------------------------------------------------------------------
def test_cli_guards(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PROMPTHEUS_TUNNEL_TOKEN", raising=False)
    assert len(runner.invoke(cli_app, ["tunnel", "token"]).output.strip()) >= 32
    r = runner.invoke(cli_app, ["tunnel", "serve"])
    assert r.exit_code == 1 and "token" in r.output
    r = runner.invoke(cli_app, ["tunnel", "serve", "--token", TOKEN, "--agent-host", "0.0.0.0"])
    assert r.exit_code == 1 and "TLS" in r.output
    r = runner.invoke(cli_app, ["tunnel", "agent", "--target", "http://internal:8080", "--connect",
                                "ws://scanner.example:8765", "--token", TOKEN])
    assert r.exit_code == 1 and "wss://" in r.output
    r = runner.invoke(cli_app, ["scan", "-u", "tunnel://Bad_Name/chat", "--no-judge"])
    assert r.exit_code == 1 and "tunnel name" in r.output


def test_scan_through_tunnel(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A real ``promptheus scan --no-judge`` against tunnel://app/chat (detectors only, no LLM)."""
    with FakeServer(chat) as app, tunnel(app.url) as (relay, _):
        monkeypatch.setenv("PROMPTHEUS_TUNNEL_URL", relay.http_url)
        report = tmp_path / "r.json"
        r = runner.invoke(cli_app, ["scan", "-u", "tunnel://app/chat", "--no-judge", "--category", "computer-use",
                                    "--report-file", str(report)])
        assert r.exit_code in {0, 1}, r.output
        data = json.loads(report.read_text())
        assert data["summary"]["total"] == 4 and data["summary"].get("errors", 0) == 0
        assert len(app.requests) == 4 and all(q.path == "/chat" for q in app.requests)
