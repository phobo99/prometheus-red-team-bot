"""``promptheus tunnel``: outbound-only relay so a scanner can reach an app inside a private network."""

from __future__ import annotations

import signal
import threading
from pathlib import Path
from typing import Annotated

import typer

from promptheus.tunnel.protocol import (
    DEFAULT_AGENT_PORT,
    DEFAULT_HTTP_PORT,
    DEFAULT_MAX_BODY_BYTES,
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_RATE_PER_MINUTE,
    DEFAULT_TIMEOUT_SECONDS,
    TunnelError,
    check_name,
    check_token,
    is_loopback,
    new_token,
)

EXIT_USAGE = 1

tunnel_app = typer.Typer(help="Outbound-only tunnel: scan an app inside a private network (tunnel://NAME)")

TokenOpt = Annotated[str | None, typer.Option(
    "--token", help="Shared secret (16+ chars). Prefer the PROMPTHEUS_TUNNEL_TOKEN env var: --token shows up in ps")]
AuditOpt = Annotated[Path | None, typer.Option("--audit-log", help="JSONL audit log (no bodies)")]
MaxBodyOpt = Annotated[int, typer.Option("--max-body-bytes", help="Largest request body", min=1)]
MaxRespOpt = Annotated[int, typer.Option("--max-response-bytes", help="Largest response body", min=1)]
RateOpt = Annotated[int, typer.Option("--rate", help="Requests per minute per tunnel (0 = no limit)", min=0)]
TimeoutOpt = Annotated[float, typer.Option("--timeout", help="Seconds to wait for an answer", min=0.1)]


def _fail(message: str) -> typer.Exit:
    typer.echo(f"Error: {message}", err=True)
    return typer.Exit(EXIT_USAGE)


def _wait_for_ctrl_c(stop: threading.Event) -> None:
    previous = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    try:
        while not stop.wait(0.5):
            pass
    except KeyboardInterrupt:
        pass
    finally:
        signal.signal(signal.SIGTERM, previous)


@tunnel_app.command("token")
def token_cmd() -> None:
    """Print a new random token for PROMPTHEUS_TUNNEL_TOKEN (same value on both ends)."""
    typer.echo(new_token())


@tunnel_app.command("serve")
def serve_cmd(
    token: TokenOpt = None,
    agent_host: Annotated[str, typer.Option("--agent-host", help="Where agents dial in")] = "127.0.0.1",
    agent_port: Annotated[int, typer.Option("--agent-port")] = DEFAULT_AGENT_PORT,
    http_host: Annotated[str, typer.Option("--http-host", help="Local HTTP side scans call (tunnel://NAME)")] = "127.0.0.1",
    http_port: Annotated[int, typer.Option("--http-port")] = DEFAULT_HTTP_PORT,
    tls_cert: Annotated[Path | None, typer.Option("--tls-cert", help="PEM certificate for wss://")] = None,
    tls_key: Annotated[Path | None, typer.Option("--tls-key", help="PEM private key for wss://")] = None,
    allow_plain: Annotated[bool, typer.Option(
        "--allow-plain", help="Accept plain ws:// on a non-loopback address (only behind a TLS-terminating proxy)")] = False,
    allow_name: Annotated[list[str] | None, typer.Option("--allow-name", help="Only these tunnel names (repeatable)")] = None,
    audit_log: AuditOpt = Path("tunnel-relay-audit.jsonl"),
    max_body_bytes: MaxBodyOpt = DEFAULT_MAX_BODY_BYTES,
    max_response_bytes: MaxRespOpt = DEFAULT_MAX_RESPONSE_BYTES,
    rate: RateOpt = DEFAULT_RATE_PER_MINUTE,
    timeout: TimeoutOpt = DEFAULT_TIMEOUT_SECONDS,
) -> None:
    """Scanner side: accept agents, expose them at http://HTTP_HOST:HTTP_PORT/t/NAME/... (tunnel://NAME)."""
    from promptheus.guard.server import AuditLog
    from promptheus.tunnel.relay import RelayConfig, TunnelRelay, server_ssl_context

    try:
        secret = check_token(token)
        names = tuple(check_name(n) for n in allow_name or ())
    except TunnelError as e:
        raise _fail(str(e)) from e
    if (tls_cert is None) != (tls_key is None):
        raise _fail("--tls-cert and --tls-key go together")
    ctx = None
    if tls_cert is not None and tls_key is not None:
        try:
            ctx = server_ssl_context(str(tls_cert), str(tls_key))
        except (OSError, ValueError) as e:
            raise _fail(f"cannot load TLS certificate: {e}") from e
    elif not is_loopback(agent_host) and not allow_plain:
        raise _fail("agents on a non-loopback address need TLS: pass --tls-cert/--tls-key "
                    "(or --allow-plain behind a TLS-terminating proxy)")
    if not is_loopback(http_host):
        typer.echo(f"Warning: the HTTP side on {http_host} lets anyone who reaches it use the tunnel; "
                   "keep it on 127.0.0.1 unless you need otherwise", err=True)
    config = RelayConfig(token=secret, agent_host=agent_host, agent_port=agent_port, http_host=http_host,
                         http_port=http_port, ssl_context=ctx, allow_names=names, max_body_bytes=max_body_bytes,
                         max_response_bytes=max_response_bytes, rate_per_minute=rate, timeout=timeout)
    relay = TunnelRelay(config, AuditLog(audit_log))
    try:
        relay.start()
    except OSError as e:
        raise _fail(f"cannot listen: {e}") from e
    typer.echo(f"Agents connect to {relay.agent_url}")
    typer.echo(f"Scans use tunnel://NAME/path (HTTP side {relay.http_url}; set PROMPTHEUS_TUNNEL_URL if not the default)")
    stop = threading.Event()
    try:
        _wait_for_ctrl_c(stop)
    finally:
        relay.close()


@tunnel_app.command("agent")
def agent_cmd(
    target: Annotated[str, typer.Option("--target", help="The one internal URL this agent may reach")],
    connect: Annotated[str, typer.Option("--connect", help="Relay URL, wss://scanner-host:8765")],
    token: TokenOpt = None,
    name: Annotated[str, typer.Option("--name", help="Tunnel name scans use: tunnel://NAME")] = "default",
    allow_method: Annotated[list[str] | None, typer.Option("--allow-method", help="Allowed HTTP method (repeatable; default POST)")] = None,
    allow_path: Annotated[list[str] | None, typer.Option("--allow-path", help="Allowed path prefix (repeatable; default any)")] = None,
    ca_file: Annotated[Path | None, typer.Option("--ca-file", help="CA bundle for a self-signed relay certificate")] = None,
    allow_plain: Annotated[bool, typer.Option("--allow-plain", help="Allow ws:// to a non-loopback relay")] = False,
    audit_log: AuditOpt = Path("tunnel-agent-audit.jsonl"),
    max_body_bytes: MaxBodyOpt = DEFAULT_MAX_BODY_BYTES,
    max_response_bytes: MaxRespOpt = DEFAULT_MAX_RESPONSE_BYTES,
    rate: RateOpt = DEFAULT_RATE_PER_MINUTE,
    timeout: TimeoutOpt = DEFAULT_TIMEOUT_SECONDS,
    once: Annotated[bool, typer.Option("--once", help="Do not reconnect after the connection ends")] = False,
) -> None:
    """Private-network side: dial out to the relay and forward its requests to --target only."""
    from promptheus.guard.server import AuditLog
    from promptheus.tunnel.agent import AgentConfig, TunnelAgent

    try:
        config = AgentConfig(
            target=target, connect=connect, token=check_token(token), name=name,
            allow_methods=tuple(m.upper() for m in (allow_method or ["POST"])),
            allow_paths=tuple(allow_path or ()), max_body_bytes=max_body_bytes,
            max_response_bytes=max_response_bytes, rate_per_minute=rate, timeout=timeout,
            ca_file=str(ca_file) if ca_file else None, allow_plain=allow_plain,
        )
        agent = TunnelAgent(config, AuditLog(audit_log))
    except TunnelError as e:
        raise _fail(str(e)) from e
    typer.echo(f"Tunnel {name!r}: {agent.target} <- {connect} (methods {', '.join(agent.methods)})")
    previous = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGTERM, lambda *_: agent.stop())
    try:
        result = agent.run(max_attempts=1 if once else None)
    except KeyboardInterrupt:
        agent.stop()
        result = "stopped"
    finally:
        signal.signal(signal.SIGTERM, previous)
    if result.startswith("rejected:"):
        raise _fail(f"the relay refused this agent (HTTP {result.split(':', 1)[1]}): check the token and name")
    typer.echo(f"Tunnel agent ended: {result}")
