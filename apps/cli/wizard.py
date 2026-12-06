"""First-run interactive setup wizard for choosing AI provider and credentials."""

from __future__ import annotations

from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt, Confirm
from rich.table import Table

from promptheus.config_store import config_path_display, save_config
from promptheus.model_catalog import PROVIDER_SPECS

PROVIDERS: list[dict[str, Any]] = [
    {
        "key": spec.key,
        "label": spec.label,
        "base_url": spec.base_url,
        "api_key_required": spec.api_key_required,
        "default_model": spec.default_model,
        "models": [(m.id, m.tier, m.note) for m in spec.models],
        "source_url": spec.source_url,
        "note": spec.note,
    }
    for spec in PROVIDER_SPECS
]


def _show_provider_menu(console: Console) -> dict[str, Any]:
    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column("No.", style="bold cyan", width=4)
    table.add_column("Provider")
    for i, p in enumerate(PROVIDERS, 1):
        table.add_row(str(i), str(p["label"]))
    console.print(table)

    while True:
        choice = Prompt.ask(
            "\n[bold]Select provider[/bold]",
            default="1",
        )
        try:
            idx = int(choice) - 1
            if 0 <= idx < len(PROVIDERS):
                return PROVIDERS[idx]
        except ValueError:
            pass
        console.print(f"[red]Enter a number between 1 and {len(PROVIDERS)}[/red]")


def _choose_model(console: Console, provider: dict[str, Any]) -> str:
    """Show the curated model menu (cheap judge first) and return the chosen model ID.

    Accepts a menu number, "c" for a custom ID, or a model ID typed directly.
    """
    models: list[tuple[str, str, str]] = list(provider.get("models") or [])
    default_model = str(provider["default_model"])
    if not models:
        return Prompt.ask("[bold]Model name[/bold]").strip()

    table = Table(show_header=True, box=None, padding=(0, 2))
    table.add_column("No.", style="bold cyan", width=4)
    table.add_column("Model")
    table.add_column("Tier")
    table.add_column("Notes", style="dim")
    default_index = 1
    for i, (model_id, tier, note) in enumerate(models, 1):
        label = f"{model_id} [green](default)[/green]" if model_id == default_model else model_id
        if model_id == default_model:
            default_index = i
        table.add_row(str(i), label, tier, note)
    table.add_row("c", "custom model ID", "", "")
    console.print(table)
    if provider.get("note"):
        console.print(f"[yellow]Note:[/yellow] {provider['note']}")

    while True:
        choice = Prompt.ask("[bold]Select model[/bold]", default=str(default_index)).strip()
        if choice.lower() == "c":
            custom = Prompt.ask("[bold]Model name[/bold]").strip()
            if custom:
                return custom
            continue
        if choice.isdigit():
            idx = int(choice) - 1
            if 0 <= idx < len(models):
                return models[idx][0]
            console.print(f"[red]Enter 1-{len(models)}, 'c', or a model ID[/red]")
            continue
        if choice:
            return choice


def run_wizard(console: Console | None = None) -> dict[str, str]:
    """Run interactive setup. Returns the saved config dict."""
    if console is None:
        console = Console()

    console.print(
        Panel(
            "[bold]Welcome to PROMPTHEUS setup![/bold]\n"
            "Configure your AI provider for the Judge LLM.",
            title="PROMPTHEUS",
            border_style="cyan",
        )
    )

    provider = _show_provider_menu(console)
    provider_key = str(provider["key"])
    console.print(f"\n  Selected: [bold cyan]{provider['label']}[/bold cyan]\n")

    base_url = str(provider["base_url"])
    if provider_key == "custom":
        base_url = Prompt.ask("[bold]Base URL[/bold] (e.g. https://api.example.com/v1)")
    elif base_url:
        if Confirm.ask(f"  Base URL: [dim]{base_url}[/dim]  — change it?", default=False):
            base_url = Prompt.ask("[bold]Base URL[/bold]", default=base_url)

    api_key = ""
    if provider["api_key_required"]:
        api_key = Prompt.ask("[bold]API key[/bold]", password=True)
        if not api_key.strip():
            console.print("[yellow]No API key entered. Judge will run in Mock mode until configured.[/yellow]")
            api_key = ""

    model = _choose_model(console, provider)

    config = {
        "provider": provider_key,
        "api_key": api_key.strip(),
        "base_url": base_url.strip(),
        "model": model.strip(),
    }

    path = save_config(config)
    console.print(f"\n[green]Config saved to {path}[/green]\n")
    return config
