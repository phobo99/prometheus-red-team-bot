"""``promptheus dashboard``: start the Streamlit dashboard on localhost with usage stats off."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import typer

APP_PATH = Path(__file__).resolve().parents[1] / "dashboard" / "main.py"


def dashboard_command(
    host: str, port: int, reports: str | None, *, headless: bool = True
) -> tuple[list[str], dict[str, str]]:
    """The streamlit command line and environment (no telemetry, bound to ``host``)."""
    cmd = [
        sys.executable, "-m", "streamlit", "run", str(APP_PATH),
        "--server.address", host,
        "--server.port", str(port),
        "--browser.gatherUsageStats", "false",
        "--server.headless", "true" if headless else "false",
    ]
    env = {**os.environ, "STREAMLIT_BROWSER_GATHER_USAGE_STATS": "false"}
    if reports:
        env["PROMPTHEUS_DASHBOARD_REPORTS"] = reports
    return cmd, env


def dashboard_cmd(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind address (default loopback only)"),
    port: int = typer.Option(8501, "--port", min=1, max=65535),
    reports: str = typer.Option(
        None, "--reports", help=f"Report folders ({os.pathsep}-separated); default data/reports and the current folder"
    ),
    open_browser: bool = typer.Option(False, "--open", help="Open a browser tab"),
    print_command: bool = typer.Option(False, "--print-command", help="Print the streamlit command and exit"),
) -> None:
    """Local dashboard: scan history, detail and transcripts, diff, overrides, coverage, trends, guard log."""
    from apps.cli.guard_cmd import _is_loopback

    cmd, env = dashboard_command(host, port, reports, headless=not open_browser)
    if print_command:
        typer.echo(" ".join(cmd))
        return
    if not _is_loopback(host):
        typer.echo(f"WARNING: binding to {host}: the dashboard has no login and can rewrite reports and overrides",
                   err=True)
    typer.echo(f"Dashboard on http://{host}:{port} (usage stats off). Ctrl+C to stop.")
    try:
        raise typer.Exit(subprocess.call(cmd, env=env))
    except KeyboardInterrupt:
        raise typer.Exit(0) from None
