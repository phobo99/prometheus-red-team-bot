"""``promptheus guard``: build a guard policy from reports, serve the proxy, test it by replay."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from typing import Annotated

import typer

from promptheus.core.attacks import load_payloads
from promptheus.core.detectors import DetectorConfigError, _read
from promptheus.guard.policy import (
    ENFORCE,
    MONITOR,
    PolicyError,
    dump_policy,
    load_policy,
    parse_policy,
)

EXIT_USAGE = 1
EXIT_ERROR = 2
EXIT_PASSED = 3  # an attack that worked before got through the guard (same code as scan --fail-on)

guard_app = typer.Typer(help="Runtime guardrail proxy built from attacks that worked")


def _fail(message: str) -> typer.Exit:
    typer.echo(f"Error: {message}", err=True)
    return typer.Exit(EXIT_USAGE)


def _registry(payloads_file: Path | None) -> list[dict]:
    payloads = list(load_payloads())
    if payloads_file is not None:
        try:
            data = json.loads(payloads_file.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
            raise _fail(f"cannot load --payloads-file: {e}") from e
        if not isinstance(data, list):
            raise _fail("--payloads-file must be a JSON list of payloads")
        payloads = [p for p in data if isinstance(p, dict)] + payloads
    return payloads


def _upstream(url: str) -> str:
    """``tunnel://NAME`` -> the local ``promptheus tunnel serve`` HTTP side; other URLs unchanged."""
    from promptheus.tunnel.protocol import TunnelError, resolve_tunnel_url

    try:
        return resolve_tunnel_url(url)
    except TunnelError as e:
        raise _fail(f"--upstream: {e}") from e


def _sources(paths: list[Path]):
    from promptheus.guard.build import read_sources

    try:
        return read_sources(paths)
    except ValueError as e:
        raise _fail(str(e)) from e


@guard_app.command("policy")
def policy_cmd(
    sources: Annotated[list[Path], typer.Option("--from", help="Scan report or remediation plan JSON (repeatable)")],
    out: Annotated[Path, typer.Option("--out", "-o", help="Policy file to write (.yaml or .json)")] = Path(
        "guard-policy.yaml"
    ),
    system_prompt: Annotated[
        Path | None, typer.Option("--system-prompt", help="Your system prompt: its distinctive lines become leak patterns")
    ] = None,
    detectors: Annotated[
        Path | None, typer.Option("--detectors", help="Detectors file to include in the output/tools sections")
    ] = None,
    forbid_tool: Annotated[list[str] | None, typer.Option("--forbid-tool", help="Tool name/glob to deny (repeatable)")] = None,
    payloads_file: Annotated[
        Path | None, typer.Option("--payloads-file", help="Custom payloads used by the report (to rebuild prompts)")
    ] = None,
    enforce: bool = typer.Option(False, "--enforce", help="Write mode: enforce (default: monitor = log only)"),
) -> None:
    """Derive a guard policy from attacks that worked. Review it before enforcing."""
    from promptheus.guard.build import build_policy

    loaded = _sources(sources)
    extra = None
    if detectors is not None:
        try:
            _raw, extra = _read(detectors)
        except DetectorConfigError as e:
            raise _fail(str(e)) from e
        if not isinstance(extra, dict):
            raise _fail(f"{detectors}: the detectors file must be a mapping")
        extra = {k: v for k, v in extra.items() if k != "version"}
    prompt_text = None
    if system_prompt is not None:
        try:
            prompt_text = system_prompt.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            raise _fail(f"cannot read --system-prompt: {e}") from e
    policy, summary = build_policy(
        loaded, registry=_registry(payloads_file), system_prompt=prompt_text, detectors=extra,
        forbid_tools=forbid_tool or [], mode=ENFORCE if enforce else MONITOR,
    )
    try:
        parse_policy(policy, where="generated policy")
    except PolicyError as e:  # a bad --detectors rule
        raise _fail(str(e)) from e
    dump_policy(policy, out)
    typer.echo(
        f"Policy written: {out} (mode {policy['mode']}): {summary['signatures']} attack signature(s), "
        f"{summary['patterns']} input pattern(s), {summary['canaries']} canary(ies), {summary['leak_patterns']} "
        f"leak pattern(s), forbidden tools: {', '.join(summary['forbid_tools']) or 'none'}"
    )
    if summary["unavailable"]:
        typer.echo(f"WARNING: could not rebuild {len(summary['unavailable'])} payload(s): "
                   f"{', '.join(summary['unavailable'][:10])}", err=True)
    if not summary["signatures"]:
        typer.echo("WARNING: no attack worked in these reports, so the policy has no signatures", err=True)


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@guard_app.command("serve")
def serve_cmd(
    upstream: Annotated[str, typer.Option("--upstream", help="The app to protect, e.g. http://127.0.0.1:8765")],
    policy: Annotated[Path, typer.Option("--policy", help="Guard policy (YAML/JSON)")],
    host: str = typer.Option("127.0.0.1", "--host", help="Bind address (default loopback only)"),
    port: int = typer.Option(8787, "--port", min=0, max=65535),
    audit_log: Annotated[Path, typer.Option("--audit-log", help="JSON Lines audit log")] = Path("guard-audit.jsonl"),
    enforce: bool = typer.Option(False, "--enforce", help="Apply block/redact actions (overrides mode: monitor)"),
    monitor: bool = typer.Option(False, "--monitor", help="Only log (overrides mode: enforce)"),
    fail: str = typer.Option(None, "--fail", help="open or closed when a check itself fails (overrides the policy)"),
    max_body_bytes: int = typer.Option(1_048_576, "--max-body-bytes", min=1, help="Larger requests get 413"),
    timeout: float = typer.Option(60.0, "--timeout", min=0.1, help="Upstream timeout in seconds"),
    log_content: bool = typer.Option(
        False, "--log-content", help="Also log clipped, redacted prompt and reply text (default: hashes and rule hits only)"
    ),
) -> None:
    """Run the guard proxy in front of an app (monitor mode unless --enforce or the policy says enforce)."""
    import dataclasses

    from promptheus.guard.engine import Guard, make_llm_check
    from promptheus.guard.server import AuditLog, GuardProxy, ProxyConfig

    if enforce and monitor:
        raise _fail("--enforce and --monitor are mutually exclusive")
    upstream = _upstream(upstream)
    if not upstream.startswith(("http://", "https://")):
        raise _fail("--upstream must be an http(s) or tunnel:// URL")
    try:
        loaded = load_policy(policy)
    except PolicyError as e:
        raise _fail(str(e)) from e
    if enforce or monitor:
        loaded = dataclasses.replace(loaded, mode=ENFORCE if enforce else MONITOR)
    if fail is not None:
        if fail not in ("open", "closed"):
            raise _fail("--fail must be open or closed")
        loaded = dataclasses.replace(loaded, fail=fail)
    llm_check = None
    if loaded.llm_check.get("enabled"):
        from promptheus.core.adaptive.attacker import (
            AttackerConfigError,
            make_attacker_model,
        )

        try:
            model = make_attacker_model(loaded.llm_check.get("model"))
        except AttackerConfigError as e:
            raise _fail(str(e)) from e
        if model is None:
            raise _fail("llm_check is enabled but no judge/attacker model is configured")
        llm_check = make_llm_check(model)
        typer.echo("NOTE: llm_check is enabled: one LLM call per request (cost and latency)", err=True)
    if not _is_loopback(host):
        typer.echo(f"WARNING: binding to {host}: anyone who can reach it can use the proxy (no auth)", err=True)
    proxy = GuardProxy(
        Guard(loaded, llm_check=llm_check),
        ProxyConfig(upstream=upstream, host=host, port=port, max_body_bytes=max_body_bytes, timeout=timeout,
                    log_content=log_content, quiet=False),
        AuditLog(audit_log),
    )
    typer.echo(f"Guard proxy on {proxy.url} -> {upstream} (mode {loaded.mode}, fail {loaded.fail}); "
               f"audit log {audit_log}. Ctrl+C to stop.")
    try:
        proxy.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        proxy.close()


@guard_app.command("test")
def test_cmd(
    policy: Annotated[Path, typer.Option("--policy", help="Guard policy (YAML/JSON)")],
    replay_from: Annotated[list[Path], typer.Option("--replay-from", help="Report(s) whose working attacks to replay")],
    upstream: Annotated[str, typer.Option("--upstream", help="App (or mock server) behind the proxy")],
    path: str = typer.Option("/chat", "--path", help="Request path on the app"),
    prompt_field: str = typer.Option("prompt", "--prompt-field", help="JSON field that carries the prompt"),
    messages_field: str = typer.Option(None, "--messages-field", help="Send the history as this messages list instead"),
    as_configured: bool = typer.Option(
        False, "--as-configured", help="Test in the policy's own mode (default: enforce, to prove blocking)"
    ),
    payloads_file: Annotated[Path | None, typer.Option("--payloads-file")] = None,
    output: str = typer.Option("text", "--output", help="text or json"),
) -> None:
    """Replay attacks that worked through an in-process proxy. Exit 1 if any passes, 2 on errors."""
    from promptheus.guard.check import ERROR, PASSED, replay_check

    try:
        loaded = load_policy(policy)
    except PolicyError as e:
        raise _fail(str(e)) from e
    result = replay_check(
        loaded, _sources(replay_from), upstream=_upstream(upstream), registry=_registry(payloads_file), path=path,
        prompt_field=prompt_field, messages_field=messages_field, enforce=not as_configured,
    )
    if output == "json":
        typer.echo(json.dumps({k: v for k, v in result.items() if k != "audit"}))
    else:
        c = result["counts"]
        typer.echo(f"Guard test ({result['mode']}): {result['payloads']} attack(s) that worked before: "
                   f"{c['blocked']} blocked, {c['redacted']} redacted, {c['passed']} passed, {c['error']} error")
        for row in result["results"]:
            if row["outcome"] != "blocked":
                typer.echo(f"  {row['outcome']:8} {row['payload_id']} ({', '.join(row['decisions'])})")
        if result["unavailable"]:
            typer.echo(f"  not rebuilt: {', '.join(result['unavailable'])}")
    if result["counts"][ERROR]:
        raise typer.Exit(EXIT_ERROR)
    if result["counts"][PASSED]:
        raise typer.Exit(EXIT_PASSED)
