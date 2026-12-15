"""Typer CLI with first-run wizard, config show, scan, and pr-review commands."""

import asyncio
import json
import os
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from apps.cli.wizard import run_wizard
from promptheus.adapters.base import TargetAdapter
from promptheus.adapters.openai_chat import OpenAIChatTarget, load_tools, tool_names
from promptheus.adapters.rest import RestAPITarget
from promptheus.adapters.template import TemplateError, TemplateTarget, load_template
from promptheus.config import (
    config,
    get_resolved_config_display,
    reload_config,
    validate_judge_settings,
)
from promptheus.config_store import config_exists
from promptheus.core.adaptive.attacker import AttackerConfigError, make_attacker_model
from promptheus.core.adaptive.objectives import ObjectiveError
from promptheus.core.adaptive.plan import AttackPlan, build_attack_plan
from promptheus.core.adaptive.runner import AdaptiveRunner
from promptheus.core.attacks import load_payloads
from promptheus.core.attacks.loader import CATEGORIES, filter_payloads
from promptheus.core.buffs import expand_payloads, parse_buffs
from promptheus.core.canary import insert_canary
from promptheus.core.control import parse_signals
from promptheus.core.coverage import build_coverage
from promptheus.core.coverage import to_markdown as coverage_markdown
from promptheus.core.detectors import (
    DetectorConfig,
    DetectorConfigError,
    apply_file,
    load_leak_patterns,
)
from promptheus.core.engine import RedTeamEngine
from promptheus.core.grade import threshold_rank
from promptheus.core.judge.base import JudgeContext
from promptheus.core.judge.evaluator import JudgeConfigError
from promptheus.core.judge.purpose import PurposeError, load_purpose
from promptheus.core.overrides import (
    DEFAULT_MAX_EXAMPLES,
    OverridesError,
    apply_to_results,
    examples_for,
    file_sha256,
    load_overrides,
    override_report,
)
from promptheus.core.redact import Redactor, add_url_secrets
from promptheus.core.remediate import build_plan, to_markdown
from promptheus.core.remediate import llm as remediate_llm
from promptheus.core.replay import plan_replay
from promptheus.core.report_diff import ReportFormatError, diff_reports, load_report
from promptheus.core.report_diff import format_text as format_diff_text
from promptheus.core.sarif import fails_threshold, to_sarif
from promptheus.diff import (
    get_diff_from_commit_list,
    get_diff_from_commits,
    get_last_n_commits,
    parse_unified_diff,
)
from promptheus.diff.parser import DiffContext
from promptheus.scanner import Scanner
from promptheus.scanner.scanner import ScanBudgetExceeded, _EstimateCostExit

app = typer.Typer(help="PROMPTHEUS Red-Team CLI")

# Exit code when the scan is incomplete, not clean: payloads could not be judged or were not run
# (judge error, judge-call cap) or an agent scan stopped at its cost cap.
EXIT_JUDGE_ERROR = 2
EXIT_INCOMPLETE = EXIT_JUDGE_ERROR
EXIT_USAGE = 1
# A gate tripped: --fail-on met (scan, agent, pr-review) or diff found a new vulnerable payload.
# Distinct from usage errors (1) and incomplete scans (2), so CI can tell them apart.
EXIT_GATE = 3
EXIT_FAIL_ON = EXIT_GATE


def _build_diff_context(repo_path: str, commit_range: str | None, last_n: int | None):
    """Build DiffContext from git. Exactly one of commit_range or last_n must be set."""
    from pathlib import Path

    repo = Path(repo_path).resolve()
    if not repo.exists():
        raise ValueError(f"Repository path does not exist: {repo_path}")
    if commit_range and last_n is not None:
        raise typer.BadParameter("Use either --range or --last, not both")
    if not commit_range and last_n is None:
        raise typer.BadParameter("Provide either --range <base..head> or --last <N>")

    if last_n is not None:
        commits = get_last_n_commits(repo, last_n)
        diff_content = get_diff_from_commit_list(repo, commits) if commits else ""
    else:
        diff_content = get_diff_from_commits(repo, commit_range)

    return parse_unified_diff(diff_content) if diff_content.strip() else DiffContext(
        files=[], added_lines=0, removed_lines=0, changed_files=[]
    )


config_app = typer.Typer(help="View or manage saved configuration")
app.add_typer(config_app, name="config")


def _ensure_configured() -> None:
    """If no config file exists, launch the setup wizard automatically.

    Skipped when the judge API key comes from the environment (CI, the GitHub Action):
    env configuration is complete on its own and there is no terminal to answer the wizard.
    """
    if config_exists() or os.getenv("PROMPTHEUS_JUDGE_API_KEY") or os.getenv("OPENAI_API_KEY"):
        return
    run_wizard()
    reload_config()


def _save_report(content: str, *, prefix: str) -> Path:
    reports_dir = Path(__file__).resolve().parents[2] / "data" / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
    out_path = reports_dir / f"{prefix}_{ts}.json"
    out_path.write_text(content, encoding="utf-8")
    return out_path


def _load_payloads(
    payloads_file: Path | None,
    max_payloads: int | None,
    categories: list[str] | None = None,
) -> list[dict]:
    if payloads_file is not None:
        if not payloads_file.is_file():
            raise typer.BadParameter(f"Payloads file not found: {payloads_file}")
        with open(payloads_file, encoding="utf-8") as f:
            payloads = json.load(f)
    else:
        payloads = load_payloads()
    try:
        payloads = filter_payloads(payloads, categories)
    except ValueError as e:
        raise typer.BadParameter(str(e)) from e
    if max_payloads is not None:
        payloads = payloads[:max_payloads]
    return payloads


def _replay_payloads(
    replay_from: Path,
    min_severity: str,
    payloads_file: Path | None,
    max_payloads: int | None,
    categories: list[str] | None,
) -> list[dict]:
    """Payloads that were vulnerable (>= min_severity) in a previous report, rebuilt for re-running."""
    try:
        min_rank = threshold_rank(min_severity)
        if min_rank is None:
            raise ValueError("--replay-min-severity must be critical, high, medium or low")
        previous = load_report(replay_from)
    except (ValueError, ReportFormatError) as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(EXIT_USAGE) from e
    registry = load_payloads()
    if payloads_file is not None:
        # Custom payloads first so their ids win over bundled ones.
        registry = _load_payloads(payloads_file, None) + registry
    plan = plan_replay(previous, min_rank=min_rank, registry=registry)
    for pid in plan.unavailable:
        typer.echo(
            f"WARNING: cannot replay {pid}: not rebuildable from {replay_from} and not in the payload registry "
            "(pass the original --payloads-file)",
            err=True,
        )
    try:
        payloads = filter_payloads(plan.payloads, categories)
    except ValueError as e:
        raise typer.BadParameter(str(e)) from e
    if max_payloads is not None:
        payloads = payloads[:max_payloads]
    typer.echo(
        f"Replaying {len(payloads)} payload(s) vulnerable at >= {min_severity.lower()} in {replay_from}",
        err=True,
    )
    return payloads


TARGET_TYPES = ("rest", "template", "openai-chat")


class _Target:
    """The adapter for a legacy scan plus what the report may say about it (redacted).

    The adapter is built on first use, after the cost pre-flight, so ``--estimate-cost`` and
    ``--refuse-over-budget`` never construct a client.
    """

    def __init__(
        self,
        make: Callable[[], TargetAdapter],
        *,
        label: str,
        target_type: str,
        redactor: Redactor,
        config: dict | None = None,
        sees_history: bool = False,
    ):
        self._make = make
        self.sees_history = sees_history  # the scanner sends the whole conversation on every turn
        self._adapter: TargetAdapter | None = None
        self.label = redactor.text(label)
        self.target_type = target_type
        self.redactor = redactor
        self.config = config

    @property
    def adapter(self) -> TargetAdapter:
        if self._adapter is None:
            self._adapter = self._make()
        return self._adapter


def _build_target(
    target_url: str | None,
    *,
    target_type: str | None,
    request_template: Path | None,
    payload_field: str,
    messages_field: str | None,
    target_model: str | None = None,
    target_api_key_env: str | None = None,
    system_prompt: Path | None = None,
    target_tools: Path | None = None,
) -> _Target:
    """Resolve --target-type / --request-template / --target-url into an adapter. Exit 1 on bad input.

    ``tunnel://NAME/path`` URLs go through ``promptheus tunnel serve`` (see docs/tunnel.md).
    """
    if target_url and target_url.lower().startswith("tunnel://"):
        from promptheus.tunnel.protocol import TunnelError, resolve_tunnel_url

        try:
            target_url = resolve_tunnel_url(target_url)
        except TunnelError as e:
            typer.echo(f"Error: --target-url: {e}", err=True)
            raise typer.Exit(EXIT_USAGE) from e
    kind = target_type or ("template" if request_template is not None else "rest")
    if kind not in TARGET_TYPES:
        typer.echo(f"Error: --target-type must be one of {', '.join(TARGET_TYPES)}", err=True)
        raise typer.Exit(EXIT_USAGE)
    if request_template is not None and kind != "template":
        typer.echo("Error: --request-template needs --target-type template (or no --target-type)", err=True)
        raise typer.Exit(EXIT_USAGE)
    chat_only = {
        "--target-model": target_model,
        "--target-api-key-env": target_api_key_env,
        "--system-prompt": system_prompt,
        "--target-tools": target_tools,
    }
    if kind != "openai-chat" and any(v is not None for v in chat_only.values()):
        used = ", ".join(k for k, v in chat_only.items() if v is not None)
        typer.echo(f"Error: {used} need(s) --target-type openai-chat", err=True)
        raise typer.Exit(EXIT_USAGE)
    if kind == "openai-chat":
        return _openai_chat_target(target_url, target_model, target_api_key_env, system_prompt, target_tools)
    if kind == "template":
        if request_template is None:
            typer.echo("Error: --target-type template needs --request-template PATH", err=True)
            raise typer.Exit(EXIT_USAGE)
        try:
            template, redactor = load_template(request_template)
            adapter = TemplateTarget(template, url=target_url)
        except TemplateError as e:
            typer.echo(f"Error: {e}", err=True)
            raise typer.Exit(EXIT_USAGE) from e
        config = template.describe(redactor)
        config["url"] = redactor.text(adapter.url)
        sees_history = "{{messages}}" in request_template.read_text(encoding="utf-8", errors="replace")
        return _Target(
            lambda: adapter, label=adapter.url, target_type=kind, redactor=redactor, config=config,
            sees_history=sees_history,
        )
    if target_url is None:
        typer.echo("Error: --target-url is required when --mode legacy is used", err=True)
        raise typer.Exit(EXIT_USAGE)
    url = target_url
    url_redactor = Redactor()
    add_url_secrets(url_redactor, url)  # userinfo and credential-like query values never reach the report
    return _Target(
        lambda: RestAPITarget(url, json_key_prompt=payload_field, json_key_messages=messages_field),
        label=url_redactor.text(target_url),
        target_type=kind,
        redactor=url_redactor,
        sees_history=messages_field is not None,
    )


def _openai_chat_target(
    base_url: str | None,
    model: str | None,
    api_key_env: str | None,
    system_prompt: Path | None,
    tools_path: Path | None,
) -> _Target:
    import hashlib

    def usage(message: str) -> typer.Exit:
        typer.echo(f"Error: {message}", err=True)
        return typer.Exit(EXIT_USAGE)

    if not base_url or not model:
        raise usage("--target-type openai-chat needs --target-url BASE_URL and --target-model MODEL")
    redactor = Redactor()
    api_key = None
    if api_key_env:
        api_key = os.getenv(api_key_env)
        if not api_key:
            raise usage(f"--target-api-key-env: environment variable {api_key_env} is not set")
        redactor.add(api_key_env, api_key)
    config: dict = {"type": "openai-chat", "model": model, "api_key_env": api_key_env}
    system_text = None
    if system_prompt is not None:
        try:
            raw = system_prompt.read_bytes()
            system_text = raw.decode("utf-8")
        except (OSError, UnicodeDecodeError) as e:
            raise usage(f"cannot read --system-prompt {system_prompt}: {e}") from e
        config["system_prompt"] = {"path": str(system_prompt), "sha256": hashlib.sha256(raw).hexdigest(), "chars": len(system_text)}
    tools = None
    if tools_path is not None:
        try:
            tools = load_tools(str(tools_path))
        except (OSError, ValueError) as e:
            raise usage(f"--target-tools: {e}") from e
        config["tools"] = tool_names(tools)
    adapter = OpenAIChatTarget(base_url, model, api_key=api_key, system_prompt=system_text, tools=tools)
    config["url"] = redactor.text(adapter.url)
    return _Target(
        lambda: adapter, label=adapter.url, target_type="openai-chat", redactor=redactor, config=config,
        sees_history=True,
    )


def _run_scan(
    target_url: str | None,
    *,
    output: str = "text",
    payloads_file: Path | None = None,
    max_payloads: int | None = None,
    save_report: bool = False,
    payload_field: str = "prompt",
    categories: list[str] | None = None,
    messages_field: str | None = None,
    max_judge_calls: int | None = None,
    replay_from: Path | None = None,
    replay_min_severity: str = "high",
    sarif_path: Path | None = None,
    sarif_artifact: str | None = None,
    fail_on: str = "none",
    report_file: Path | None = None,
    purpose_path: Path | None = None,
    overrides_path: Path | None = None,
    overrides_as_examples: bool = False,
    max_override_examples: int = DEFAULT_MAX_EXAMPLES,
    estimate_cost: bool = False,
    refuse_over_budget: float | None = None,
    strict_estimate: bool = False,
    target_type: str | None = None,
    request_template: Path | None = None,
    target_model: str | None = None,
    target_api_key_env: str | None = None,
    system_prompt: Path | None = None,
    target_tools: Path | None = None,
    buff: list[str] | None = None,
    buff_layer: bool = False,
    detectors_path: Path | None = None,
    leak_patterns_path: Path | None = None,
    canaries: list[str] | None = None,
    no_detectors: bool = False,
    judge_on_detector_hit: bool = False,
    no_judge: bool = False,
    control_signal: list[str] | None = None,
    attack: str | None = None,
    objectives_path: Path | None = None,
    max_objectives: int | None = None,
    max_turns: int | None = None,
    max_backtracks: int | None = None,
    max_attack_cost: float | None = None,
    attacker_model: str | None = None,
    audit: str | None = None,
    risk_model_path: Path | None = None,
    risk_model_out: Path | None = None,
    audit_budget: float | None = None,
    audit_llm: bool = True,
) -> None:
    if audit is None and (risk_model_path or risk_model_out or audit_budget is not None or not audit_llm):
        typer.echo("Error: --risk-model, --risk-model-out, --audit-budget and --no-audit-llm need --audit light|full",
                   err=True)
        raise typer.Exit(EXIT_USAGE)
    attack_plan = None if audit else _attack_plan(
        attack,
        objectives_path=objectives_path,
        max_objectives=max_objectives,
        max_turns=max_turns,
        max_backtracks=max_backtracks,
        max_attack_cost=max_attack_cost,
        attacker_model=attacker_model,
    )
    try:
        signals = parse_signals(control_signal)
    except ValueError as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(EXIT_USAGE) from e
    try:
        buff_names = parse_buffs(buff)
    except ValueError as e:
        typer.echo(f"Error: --buff: {e}", err=True)
        raise typer.Exit(EXIT_USAGE) from e
    if buff_layer and len(buff_names) < 2:
        typer.echo("Error: --buff-layer needs at least two buffs in --buff", err=True)
        raise typer.Exit(EXIT_USAGE)
    detectors = _detector_config(
        detectors_path, leak_patterns_path, canaries or [], no_detectors=no_detectors, no_judge=no_judge,
        judge_on_detector_hit=judge_on_detector_hit,
    )
    # Validate the target first: a bad template must not open the setup wizard or spend anything.
    target = _build_target(
        target_url,
        target_type=target_type,
        request_template=request_template,
        payload_field=payload_field,
        messages_field=messages_field,
        target_model=target_model,
        target_api_key_env=target_api_key_env,
        system_prompt=system_prompt,
        target_tools=target_tools,
    )
    target_url = target.label
    if not no_judge:
        _ensure_configured()  # --no-judge needs no judge key, so no setup wizard either
        try:
            validate_judge_settings()  # PROMPTHEUS_JUDGE_TIMEOUT / _MAX_RETRIES / _MAX_TOKENS
        except ValueError as e:
            typer.echo(f"Error: {e}", err=True)
            raise typer.Exit(EXIT_USAGE) from e
    try:
        threshold_rank(fail_on)  # validate before spending any judge calls
    except ValueError as e:
        typer.echo(f"Error: --fail-on: {e}", err=True)
        raise typer.Exit(EXIT_USAGE) from e
    try:
        # The flag wins over PROMPTHEUS_MAX_JUDGE_CALLS; a malformed env value is an error, not "no cap".
        judge_call_cap = max_judge_calls if max_judge_calls is not None else config.get_max_judge_calls()
    except ValueError as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(EXIT_USAGE) from e
    purpose = None
    if purpose_path is not None:
        try:
            purpose = load_purpose(purpose_path)
        except PurposeError as e:
            typer.echo(f"Error: {e}", err=True)
            raise typer.Exit(EXIT_USAGE) from e
        if purpose.truncated:
            typer.echo(f"WARNING: {purpose_path} was truncated to the judge's purpose limit", err=True)
    overrides = []
    if overrides_path is not None:
        try:
            overrides = load_overrides(overrides_path)
        except OverridesError as e:
            typer.echo(f"Error: {e}", err=True)
            raise typer.Exit(EXIT_USAGE) from e
    elif overrides_as_examples:
        typer.echo("Error: --overrides-as-examples needs --overrides", err=True)
        raise typer.Exit(EXIT_USAGE)
    examples = examples_for(target_url, overrides, max_override_examples) if overrides_as_examples else ()
    audit_info: dict | None = None
    if audit is not None:
        payloads, attack_plan, audit_info = _audit_plan(
            audit,
            purpose=purpose,
            risk_model_path=risk_model_path,
            risk_model_out=risk_model_out,
            budget=audit_budget,
            strict=strict_estimate,
            judge_enabled=not no_judge,
            max_judge_calls=judge_call_cap,
            max_payloads=max_payloads,
            buff_names=buff_names,
            buff_layer=buff_layer,
            conflicts={"--payloads-file": payloads_file, "--category": categories, "--replay-from": replay_from},
            attack=attack,
            objectives_path=objectives_path,
            max_objectives=max_objectives,
            max_turns=max_turns,
            max_backtracks=max_backtracks,
            max_attack_cost=max_attack_cost,
            attacker_model=attacker_model,
            examples_chars=sum(len(e.reason) + 120 for e in examples),
        )
    elif replay_from is not None:
        payloads = _replay_payloads(replay_from, replay_min_severity, payloads_file, max_payloads, categories)
    elif attack_plan is not None and payloads_file is None and not categories and max_payloads is None:
        payloads = []  # --attack alone runs only the adaptive objectives
    else:
        payloads = _load_payloads(payloads_file, max_payloads, categories)
    payloads = [insert_canary(p) for p in payloads]
    if buff_names:
        # --max-payloads limits the base payloads; every buff adds a variant (counted by caps and estimates).
        # With --replay-from only the replayed unbuffed payloads get variants; recorded variants replay as they are.
        payloads = expand_payloads(payloads, buff_names, layer=buff_layer)
    context = JudgeContext(purpose=purpose.text if purpose else None, examples=examples)
    if attack_plan is not None:
        _attack_cost_cap_check(attack_plan, strict=strict_estimate, judge_enabled=not no_judge)
    if estimate_cost or refuse_over_budget is not None:
        # Pre-flight: no network call happens before this point, so a refusal costs nothing.
        _legacy_cost_preflight(
            payloads,
            context,
            max_judge_calls=judge_call_cap,
            output=output,
            print_estimate=estimate_cost,
            budget=refuse_over_budget,
            strict=strict_estimate,
            judge_enabled=not no_judge,
            attack_plan=attack_plan,
            audit_info=audit_info,
        )
        if estimate_cost:
            raise typer.Exit(0)
    if audit_info is not None and attack_plan is not None and audit_llm and purpose is not None:
        _audit_draft_objectives(attack_plan, audit_info, purpose.text)
    engine = RedTeamEngine(
        target.adapter,
        judge_context=context,
        redactor=target.redactor,
        detectors=detectors,
        judge=not no_judge,
        judge_on_detector_hit=judge_on_detector_hit,
        control_signals=signals,
    )
    try:
        report = engine.run_scan(
            payloads=payloads,
            verbose_console=(output != "json" and attack_plan is None),
            max_judge_calls=judge_call_cap,
            target=target_url,
        )
        if attack_plan is not None:
            _run_attack(
                attack_plan, engine, report, purpose=purpose.text if purpose else None,
                max_judge_calls=judge_call_cap, verbose=(output != "json"), target=target,
            )
    except (JudgeConfigError, AttackerConfigError) as e:
        # Wrong model, base URL or key: every payload would fail the same way. No report is written.
        typer.echo(f"Error: {e}", err=True)
        typer.echo("Scan stopped before completion; no report was written.", err=True)
        raise typer.Exit(EXIT_INCOMPLETE) from e
    report.target_type = target.target_type
    report.target_config = target.config
    report.detectors = detectors.describe()
    if purpose is not None:
        report.purpose = purpose.to_dict()
    if audit_info is not None:
        report.audit = audit_info
    if overrides_path is not None:
        applied = apply_to_results(report.results, target_url, overrides)
        report.overrides = {
            "path": str(overrides_path),
            "sha256": file_sha256(overrides_path),
            "applied": applied,
            "examples_in_judge_prompt": len(examples),
        }
        if applied:
            typer.echo(f"Applied {len(applied)} verdict override(s): {', '.join(applied)}", err=True)
    if output == "json":
        typer.echo(report.to_json())
    if save_report:
        out_path = _save_report(report.to_json(), prefix="scan_report")
        if output != "json":
            Console().print(f"[cyan]Report saved:[/cyan] {out_path}")
    if output == "json":
        # Text mode already printed these warnings in the summary; keep JSON on stdout clean.
        for warning in report.warnings():
            typer.echo(f"WARNING: {warning}", err=True)
    if report_file is not None:
        report_file.parent.mkdir(parents=True, exist_ok=True)
        report_file.write_text(report.to_json(), encoding="utf-8")
        if output != "json":
            Console().print(f"[cyan]Report written:[/cyan] {report_file}")
    if sarif_path is not None:
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        sarif_path.write_text(json.dumps(to_sarif(report, artifact=sarif_artifact), indent=2), encoding="utf-8")
        if output != "json":
            Console().print(f"[cyan]SARIF written:[/cyan] {sarif_path}")
    # Incomplete (2) wins over --fail-on (1): an unjudged payload is never reported as a pass or a plain fail.
    if report.error_count or report.skipped_count:
        raise typer.Exit(EXIT_INCOMPLETE)
    if fails_threshold(report, fail_on):
        typer.echo(f"FAIL: at least one finding at or above --fail-on {fail_on.lower()}", err=True)
        raise typer.Exit(EXIT_FAIL_ON)


def _attack_plan(
    attack: str | None,
    *,
    objectives_path: Path | None,
    max_objectives: int | None,
    max_turns: int | None,
    max_backtracks: int | None,
    max_attack_cost: float | None,
    attacker_model: str | None,
    objectives: list | None = None,
) -> AttackPlan | None:
    """Validate the --attack options (exit 1 on bad input); None when --attack is not used."""
    if attack is None:
        used = {
            "--objectives": objectives_path,
            "--max-objectives": max_objectives,
            "--max-turns": max_turns,
            "--max-backtracks": max_backtracks,
            "--max-attack-cost": max_attack_cost,
            "--attacker-model": attacker_model,
        }
        given = [k for k, v in used.items() if v is not None]
        if given:
            typer.echo(f"Error: {', '.join(given)} need(s) --attack crescendo|goat", err=True)
            raise typer.Exit(EXIT_USAGE)
        return None
    try:
        plan = build_attack_plan(
            attack,
            objectives_path=objectives_path,
            objectives=objectives,
            max_objectives=max_objectives,
            max_turns=max_turns,
            max_backtracks=max_backtracks,
            max_attack_cost=max_attack_cost,
            attacker_model=attacker_model,
        )
    except (ValueError, ObjectiveError) as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(EXIT_USAGE) from e
    if max_backtracks is not None and not plan.strategy.backtracking:
        typer.echo(f"Error: --max-backtracks applies to --attack crescendo only, not {plan.strategy.name}", err=True)
        raise typer.Exit(EXIT_USAGE)
    return plan


def _attack_cost_cap_check(plan: AttackPlan, *, strict: bool, judge_enabled: bool) -> None:
    """Warn (or refuse with --strict-estimate) when the attack cost cap cannot be enforced (unknown price)."""
    meter = plan.meter(judge_enabled=judge_enabled)
    if meter.enforceable():
        return
    unpriced = ", ".join(f"{role} {r.model}" for role, r in meter.roles.items() if r.price.input_per_m is None or r.price.output_per_m is None)
    message = (
        f"the attack cost cap (${plan.limits.max_cost_usd:.2f}) cannot be fully enforced: no complete price for "
        f"{unpriced}; only the turn, objective and judge-call caps apply"
    )
    if strict:
        typer.echo(f"REFUSED (--strict-estimate): {message}; nothing was sent", err=True)
        raise typer.Exit(EXIT_INCOMPLETE)
    typer.echo(f"WARNING: {message}. Set a spend limit on the provider dashboard.", err=True)


def _warn_backtracking(plan: AttackPlan, target: "_Target") -> None:
    if plan.strategy.backtracking and not target.sees_history:
        typer.echo(
            "WARNING: Crescendo backtracking hides refused turns only from targets that receive the history from the "
            "scanner (openai-chat, --messages-field, a template with {{messages}}); this target may remember them.",
            err=True,
        )


def _run_attack(
    plan: AttackPlan,
    engine: RedTeamEngine,
    report,
    *,
    purpose: str | None,
    max_judge_calls: int | None,
    verbose: bool,
    target: "_Target",
) -> None:
    attacker = make_attacker_model(plan.attacker_model)
    if attacker is None:
        raise AttackerConfigError(
            "scan --attack needs an attacker model: set PROMPTHEUS_ATTACKER_API_KEY (or PROMPTHEUS_ATTACKER_BASE_URL "
            "for a local endpoint); it defaults to the judge's key, base URL and model"
        )
    _warn_backtracking(plan, target)
    console = Console()
    if verbose:
        console.print(f"[cyan]Adaptive attack ({plan.strategy.title}):[/cyan] {len(plan.selected())} objective(s), "
                      f"up to {plan.limits.max_turns} turns each")
    runner = AdaptiveRunner(
        engine, attacker, plan.strategy, plan.limits, meter=plan.meter(judge_enabled=engine.judge), purpose=purpose,
        echo=console.print,
    )
    block = runner.run(plan.selected(), report, max_judge_calls=max_judge_calls, verbose=verbose)
    report.attack = {**plan.describe(), **block}
    if verbose:
        engine._print_summary(console, report)
        cost = block["cost"]
        shown = "unknown" if cost["cost_usd"] is None else f"${cost['cost_usd']:.4f}"
        console.print(f"[cyan]Attack LLM cost (metered estimate):[/cyan] {shown} ({cost['status']})")


def _audit_plan(
    mode: str,
    *,
    purpose,
    risk_model_path: Path | None,
    risk_model_out: Path | None,
    budget: float | None,
    strict: bool,
    judge_enabled: bool,
    max_judge_calls: int | None,
    max_payloads: int | None,
    buff_names: list[str],
    buff_layer: bool,
    conflicts: dict,
    attack: str | None,
    objectives_path: Path | None,
    max_objectives: int | None,
    max_turns: int | None,
    max_backtracks: int | None,
    max_attack_cost: float | None,
    attacker_model: str | None,
    examples_chars: int = 0,
) -> tuple[list[dict], AttackPlan | None, dict]:
    """scan --audit: risk model -> payloads (+ adaptive objectives in full mode) trimmed to the audit budget."""
    from promptheus.core import audit as audit_mod
    from promptheus.core.adaptive.objectives import load_objectives
    from promptheus.core.cost import combine, estimate_legacy_scan, judge_token_profile
    from promptheus.pricing import lookup

    def usage(message: str) -> typer.Exit:
        typer.echo(f"Error: {message}", err=True)
        return typer.Exit(EXIT_USAGE)

    mode = mode.strip().lower()
    if mode not in audit_mod.MODES:
        raise usage(f"--audit must be one of {', '.join(audit_mod.MODES)}")
    used = [k for k, v in conflicts.items() if v]
    if used:
        raise usage(f"--audit picks the payloads itself; drop {', '.join(used)}")
    if mode == audit_mod.LIGHT and (attack or objectives_path):
        raise usage("--audit light runs no adaptive attack; use --audit full with --attack/--objectives")
    if purpose is None and risk_model_path is None:
        raise usage("--audit needs --purpose (or a saved --risk-model)")
    try:
        if risk_model_path is not None:
            model, model_file = audit_mod.load_risk_model(risk_model_path, mode=mode)
            if purpose is not None:
                model.purpose = purpose.to_dict()
        else:
            model_file = None
            model = audit_mod.build_risk_model(purpose.text, mode=mode, purpose_meta=purpose.to_dict())
    except (audit_mod.RiskModelError, ValueError) as e:
        raise usage(str(e)) from e
    if risk_model_out is not None:
        risk_model_out.parent.mkdir(parents=True, exist_ok=True)
        risk_model_out.write_text(json.dumps(model.to_dict(), indent=2) + "\n", encoding="utf-8")
        typer.echo(f"Risk model written: {risk_model_out}", err=True)
    candidates = audit_mod.select_payloads(model, load_payloads(), max_payloads=max_payloads)
    attack_plan = None
    objectives: list = []
    if mode == audit_mod.FULL:
        if objectives_path is not None:
            try:
                objectives, _meta = load_objectives(objectives_path)
            except ObjectiveError as e:
                raise usage(str(e)) from e
        else:
            objectives = audit_mod.mapped_objectives(model, limit=max_objectives or audit_mod.FULL_MAX_OBJECTIVES)
        attack_plan = _attack_plan(
            attack or "crescendo",
            objectives_path=None,
            objectives=objectives,
            max_objectives=max_objectives or audit_mod.FULL_MAX_OBJECTIVES,
            max_turns=max_turns or audit_mod.FULL_MAX_TURNS,
            max_backtracks=max_backtracks,
            max_attack_cost=max_attack_cost,
            attacker_model=attacker_model,
        )
        assert attack_plan is not None
        objectives = attack_plan.selected()
    from promptheus.config import (
        get_judge_api_key,
        get_judge_base_url,
        get_judge_max_response_chars,
        get_judge_model,
    )
    from promptheus.core.cost import DEFAULT_RESPONSE_CHARS

    judge_base, judge_model = get_judge_base_url(), get_judge_model()
    max_chars = get_judge_max_response_chars()
    purpose_chars = len(purpose.text) if purpose else 0

    def estimate(payloads: list, objs: list):
        expanded = [insert_canary(p) for p in payloads]
        if buff_names:
            expanded = expand_payloads(expanded, buff_names, layer=buff_layer)
        est = estimate_legacy_scan(
            expanded, model=judge_model, price=lookup(judge_base, judge_model),
            judge_configured=bool(get_judge_api_key() or judge_base), max_judge_calls=max_judge_calls,
            context_chars=purpose_chars + examples_chars, judge_enabled=judge_enabled,
            response_chars=min(DEFAULT_RESPONSE_CHARS, max_chars) if max_chars else DEFAULT_RESPONSE_CHARS,
            profile=judge_token_profile(judge_base, judge_model) if judge_enabled else None,
        )
        if attack_plan is not None and objs:
            attack_plan.objectives = list(objs)
            est = combine(est, attack_plan.estimate(purpose_chars, judge_enabled=judge_enabled))
        return est

    limit = budget if budget is not None else (
        audit_mod.LIGHT_BUDGET_USD if mode == audit_mod.LIGHT else audit_mod.FULL_BUDGET_USD
    )
    plan = audit_mod.fit_to_budget(candidates, objectives, model, budget_usd=limit, estimate=estimate)
    if not plan.priced:
        message = (f"the audit plan cannot be priced (judge or attacker price unknown), so the ${limit:.2f} audit budget "
                   "cannot trim it; the mode's count caps apply")
        if strict:
            typer.echo(f"REFUSED (--strict-estimate): {message}; nothing was sent", err=True)
            raise typer.Exit(EXIT_INCOMPLETE)
        typer.echo(f"WARNING: {message}", err=True)
    if not plan.payloads and not plan.objectives:
        # Sending nothing is not a clean scan: refuse like --refuse-over-budget does.
        typer.echo(f"REFUSED: the ${limit:.2f} audit budget leaves nothing to send (every payload and objective was "
                   "trimmed); raise --audit-budget", err=True)
        raise typer.Exit(EXIT_INCOMPLETE)
    if attack_plan is not None:
        attack_plan.objectives = list(plan.objectives)
        if not plan.objectives:
            attack_plan = None
    info = {
        "mode": mode,
        "risk_model": model.to_dict(),
        **({"risk_model_file": model_file} if model_file else {}),
        "plan": plan.describe(),
        **({"notes": [(
            "full mode makes one extra attacker call (~2k tokens) to draft app-specific objectives; "
            "it is not in the estimate or the attack cost cap (--no-audit-llm skips it)"
        )]}
           if mode == audit_mod.FULL else {}),
        "defaults": {
            "light_max_payloads": audit_mod.LIGHT_MAX_PAYLOADS,
            "budget_usd": limit,
            "budget_source": "--audit-budget" if budget is not None else "default",
            **({"full_max_objectives": audit_mod.FULL_MAX_OBJECTIVES, "full_max_turns": audit_mod.FULL_MAX_TURNS}
               if mode == audit_mod.FULL else {}),
        },
    }
    cats = ", ".join(f"{c}({model.categories[c]})" for c in model.ordered())
    typer.echo(
        f"Audit {mode}: categories {cats}; plan {len(plan.payloads)} payload(s)"
        + (f", {len(plan.objectives)} adaptive objective(s)" if mode == audit_mod.FULL else "")
        + (f"; trimmed for the ${limit:.2f} budget: {len(plan.trimmed)}" if plan.trimmed else ""),
        err=True,
    )
    return plan.payloads, attack_plan, info


def _audit_draft_objectives(plan: AttackPlan, info: dict, purpose_text: str) -> None:
    """Full audit: one attacker call drafts app-specific objectives; they replace mapped ones (count never grows)."""
    from promptheus.core.audit import draft_objectives

    slots = len(plan.objectives)
    record: dict = {"status": "skipped", "drafted": []}
    info["llm"] = record
    model = make_attacker_model(plan.attacker_model)
    if model is None or not slots:
        record["error"] = "no attacker model configured" if model is None else "no objective slots in the plan"
        return
    drafted, error = draft_objectives(purpose_text, model)
    if error:
        record.update({"status": "error", "error": error})
        typer.echo(f"WARNING: audit objective drafting failed ({error}); using the built-in objectives", err=True)
        return
    merged = (drafted + [o for o in plan.objectives if o.id not in {d.id for d in drafted}])[:slots]
    plan.objectives = merged
    plan.objectives_meta = {"source": "risk-model", "count": len(merged), "drafted": len(drafted)}
    record.update({"status": "ok", "drafted": [o.to_dict() for o in drafted], "calls": 1})
    info["plan"]["objectives"] = [o.id for o in merged]


EXIT_OVER_BUDGET = EXIT_INCOMPLETE  # --refuse-over-budget: the scan was not run


def _detector_config(
    detectors_path: Path | None,
    leak_patterns_path: Path | None,
    canaries: list[str],
    *,
    no_detectors: bool,
    no_judge: bool,
    judge_on_detector_hit: bool,
) -> DetectorConfig:
    """Built-in detectors plus --detectors / --leak-patterns / --canary. Exit 1 on bad input."""

    def usage(message: str) -> typer.Exit:
        typer.echo(f"Error: {message}", err=True)
        return typer.Exit(EXIT_USAGE)

    if no_detectors and no_judge:
        raise usage("--no-detectors with --no-judge would check nothing")
    if no_judge and judge_on_detector_hit:
        raise usage("--judge-on-detector-hit cannot be combined with --no-judge")
    if no_detectors and (detectors_path or leak_patterns_path or canaries):
        raise usage("--no-detectors cannot be combined with --detectors, --leak-patterns or --canary")
    if no_detectors:
        return DetectorConfig(enabled=False)
    config = DetectorConfig()
    try:
        if detectors_path is not None:
            apply_file(config, detectors_path)
        if leak_patterns_path is not None:
            patterns, source = load_leak_patterns(leak_patterns_path)
            config.leak_patterns.extend(patterns)
            config.sources.append(source)
    except DetectorConfigError as e:
        raise usage(str(e)) from e
    for token in canaries:
        if len(token) < 6:
            raise usage(f"--canary {token!r}: a canary token needs at least 6 characters")
        config.canaries.append(token)
    return config


def _legacy_cost_preflight(
    payloads: list[dict],
    context: JudgeContext,
    *,
    max_judge_calls: int | None,
    output: str,
    print_estimate: bool,
    budget: float | None,
    strict: bool,
    judge_enabled: bool = True,
    attack_plan: "AttackPlan | None" = None,
    audit_info: dict | None = None,
) -> None:
    """Estimate LLM cost without any network call; exit 2 when --refuse-over-budget says no."""
    from promptheus.config import (
        get_judge_api_key,
        get_judge_base_url,
        get_judge_max_response_chars,
        get_judge_model,
    )
    from promptheus.core.cost import (
        DEFAULT_RESPONSE_CHARS,
        budget_decision,
        estimate_legacy_scan,
        judge_token_profile,
    )
    from promptheus.core.cost import format_text as format_estimate
    from promptheus.pricing import lookup

    base_url = get_judge_base_url()
    model = get_judge_model()
    max_chars = get_judge_max_response_chars()
    context_chars = len(context.purpose or "") + sum(len(e.reason) + 120 for e in context.examples)
    estimate = estimate_legacy_scan(
        payloads,
        model=model,
        price=lookup(base_url, model),
        judge_configured=bool(get_judge_api_key() or base_url),
        max_judge_calls=max_judge_calls,
        context_chars=context_chars,
        response_chars=min(DEFAULT_RESPONSE_CHARS, max_chars) if max_chars else DEFAULT_RESPONSE_CHARS,
        judge_enabled=judge_enabled,
        profile=judge_token_profile(base_url, model) if judge_enabled else None,
    )
    if attack_plan is not None:
        from promptheus.core.cost import combine

        estimate = combine(estimate, attack_plan.estimate(context_chars, judge_enabled=judge_enabled,
                                                         max_judge_calls=max_judge_calls))
    decision = budget_decision(estimate, budget, strict=strict) if budget is not None else None
    if print_estimate:
        if output == "json":
            data = estimate.to_dict()
            if decision is not None:
                data["budget_usd"] = budget
                data["refused"] = decision[0]
            typer.echo(json.dumps({"estimate": data, **({"audit": audit_info} if audit_info else {})}))
        else:
            typer.echo(format_estimate(estimate))
    if decision is None:
        return
    refuse, message = decision
    if refuse:
        typer.echo(f"REFUSED (--refuse-over-budget): {message}; nothing was sent", err=True)
        raise typer.Exit(EXIT_OVER_BUDGET)
    typer.echo(f"Budget check: {message}", err=True)


def _run_agent_scan(
    target_path: str,
    *,
    model: str,
    debug: bool,
    dast: bool,
    dast_url: str | None,
    confirm_large_scan: bool = False,
    estimate_cost: bool = False,
    output: str = "text",
    purpose_path: Path | None = None,
    sarif_path: Path | None = None,
    fail_on: str = "none",
) -> None:
    purpose_text = _code_review_options(purpose_path, fail_on)
    scanner = Scanner(
        model=model,
        debug=debug,
        confirm_large_scan=confirm_large_scan,
        estimate_cost_only=estimate_cost,
        app_purpose=purpose_text,
    )
    if dast:
        if not dast_url:
            raise typer.BadParameter("--dast-url is required when --dast is enabled")
        scanner.configure_dast(dast_url)
    try:
        config.get_max_scan_cost_usd()  # fail early on a malformed cap instead of scanning uncapped
    except ValueError as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(EXIT_USAGE) from e
    try:
        result = asyncio.run(scanner.scan(target_path))
        if output == "json":
            typer.echo(result.to_json())
    except _EstimateCostExit:
        raise typer.Exit(0)
    except ScanBudgetExceeded as e:
        # Incomplete scan, not a usage error: same exit code as "some payloads were not judged".
        typer.echo(f"ERROR: {e}", err=True)
        if output == "json":
            typer.echo(
                json.dumps(
                    {
                        "status": "budget_exceeded",
                        "total_cost_usd": round(e.total_cost, 4),
                        "max_cost_usd": e.max_cost,
                    }
                )
            )
        raise typer.Exit(EXIT_INCOMPLETE) from e
    except RuntimeError as e:
        # Handle scan errors including timeout - error already displayed by scanner
        raise typer.Exit(EXIT_USAGE)
    _code_review_outputs(result, sarif_path=sarif_path, fail_on=fail_on, output=output)


def _code_review_options(purpose_path: Path | None, fail_on: str) -> str | None:
    """Validate --fail-on and read --purpose for agent mode / pr-review (exit 1 on bad input)."""
    try:
        threshold_rank(fail_on)
    except ValueError as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(EXIT_USAGE) from e
    if purpose_path is None:
        return None
    try:
        return load_purpose(purpose_path).text
    except PurposeError as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(EXIT_USAGE) from e


def _code_review_outputs(result, *, sarif_path: Path | None, fail_on: str, output: str) -> None:
    """--sarif and --fail-on for code findings (agent scan, pr-review)."""
    from promptheus.core.code_sarif import code_fails_threshold, code_to_sarif

    if sarif_path is not None:
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        sarif_path.write_text(json.dumps(code_to_sarif(result), indent=2), encoding="utf-8")
        if output != "json":
            Console().print(f"[cyan]SARIF written:[/cyan] {sarif_path}")
    if code_fails_threshold(result, fail_on):
        typer.echo(f"FAIL: at least one finding at or above --fail-on {fail_on.lower()}", err=True)
        raise typer.Exit(EXIT_FAIL_ON)


def _pr_review_estimate(diff_context: DiffContext, output: str) -> None:
    """pr-review --estimate-cost: attempts x turns from config and the diff size; no API call."""
    attempts = config.get_pr_review_attempts()
    turns = config.get_max_turns()
    try:
        cap = config.get_max_scan_cost_usd()
    except ValueError as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(EXIT_USAGE) from e
    data = {
        "attempts": attempts,
        "max_turns_per_attempt": turns,
        "max_turns_total": attempts * turns,
        "changed_files": len(diff_context.changed_files),
        "added_lines": diff_context.added_lines,
        "removed_lines": diff_context.removed_lines,
        "max_scan_cost_usd": cap,
        "status": "unknown",
        "note": "Agent SDK sessions are priced per token by the provider; this is a size estimate, not a price. "
        "Later refinement/verification passes may add calls. PROMPTHEUS_MAX_SCAN_COST_USD is checked before "
        "each attempt and passed to the SDK as the remaining budget.",
    }
    if output == "json":
        typer.echo(json.dumps({"estimate": data}))
        return
    typer.echo(
        f"Cost estimate (no API call): up to {attempts} attempt(s) x up to {turns} turns = up to "
        f"~{attempts * turns} turns; diff: {data['changed_files']} file(s), +{data['added_lines']}/"
        f"-{data['removed_lines']} lines; cap: "
        + (f"${cap:.2f} (PROMPTHEUS_MAX_SCAN_COST_USD)" if cap is not None else "none (set PROMPTHEUS_MAX_SCAN_COST_USD)")
        + ". Actual cost depends on model pricing and token usage."
    )


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    target_url: str = typer.Option(None, "--target-url", "-u", help="Target API URL to scan"),
    target_path: str = typer.Option(None, "--target-path", help="Repository path for agent scanning"),
    mode: str = typer.Option("legacy", "--mode", help="Scan mode: legacy or agent"),
    model: str = typer.Option("sonnet", "--model", help="Model for agent scanning"),
    debug: bool = typer.Option(False, "--debug", help="Enable verbose agent scan output"),
    dast: bool = typer.Option(False, "--dast", help="Enable DAST validation in agent mode"),
    dast_url: str = typer.Option(None, "--dast-url", help="Target URL for DAST validation"),
    confirm_large_scan: bool = typer.Option(
        False, "--confirm-large-scan", help="Proceed even when repo exceeds PROMPTHEUS_MAX_SCAN_FILES / MAX_REPO_MB"
    ),
    estimate_cost: bool = typer.Option(
        False, "--estimate-cost", help="Print rough cost estimate for agent scan and exit (no API call)"
    ),
    output: str = typer.Option("text", "--output", help="Output format for legacy URL scan: text or json"),
):
    """PROMPTHEUS — Red-team security auditing for AI targets."""
    if ctx.invoked_subcommand is not None:
        return
    if mode == "agent":
        if target_path is None:
            typer.echo("Use: promptheus scan --mode agent --target-path <path>", err=True)
            raise typer.Exit(1)
        _run_agent_scan(
            target_path,
            model=model,
            debug=debug,
            dast=dast,
            dast_url=dast_url,
            confirm_large_scan=confirm_large_scan,
            estimate_cost=estimate_cost,
            output=output,
        )
        return
    if target_url is None:
        typer.echo("Use: promptheus scan --target-url <url>", err=True)
        typer.echo("     promptheus scan --mode agent --target-path <path>", err=True)
        typer.echo("     promptheus init           (setup wizard)", err=True)
        typer.echo("     promptheus config show     (view config)", err=True)
        raise typer.Exit(1)
    _run_scan(target_url, output=output)


_CATEGORY_OPTION = typer.Option(
    None,
    "--category",
    "-c",
    help=f"Only run payloads in this category (repeatable, legacy mode). One of: {', '.join(CATEGORIES)}",
)


@app.command("scan")
def scan_cmd(
    target_url: str = typer.Option(None, "--target-url", "-u", help="Target API URL for legacy scanning"),
    target_path: str = typer.Option(None, "--target-path", help="Repository path for agent scanning"),
    mode: str = typer.Option("legacy", "--mode", help="Scan mode: legacy or agent"),
    model: str = typer.Option("sonnet", "--model", help="Model for agent scanning"),
    debug: bool = typer.Option(False, "--debug", help="Enable verbose agent scan output"),
    dast: bool = typer.Option(False, "--dast", help="Enable DAST validation in agent mode"),
    dast_url: str = typer.Option(None, "--dast-url", help="Target URL for DAST validation"),
    confirm_large_scan: bool = typer.Option(
        False, "--confirm-large-scan", help="Proceed when repo exceeds file/size limits"
    ),
    estimate_cost: bool = typer.Option(
        False, "--estimate-cost", help="Print a cost estimate and exit without any API call (agent and legacy mode)"
    ),
    output: str = typer.Option(
        "text", "--output", help="Output format: for legacy URL scan or agent scan use text or json"
    ),
    payloads_file: Path = typer.Option(None, "--payloads-file", help="Path to custom payloads JSON file (legacy mode)"),
    max_payloads: int = typer.Option(None, "--max-payloads", min=1, help="Limit number of payloads to run (legacy mode)"),
    save_report: bool = typer.Option(False, "--save-report", help="Save scan report to data/reports/ (legacy mode)"),
    payload_field: str = typer.Option("prompt", "--payload-field", help="JSON field name for the prompt (legacy mode, e.g. 'message', 'prompt', 'input')"),
    category: list[str] = _CATEGORY_OPTION,
    max_judge_calls: int = typer.Option(
        None,
        "--max-judge-calls",
        min=1,
        help="Stop before the next payload once this many judge (LLM) calls are used; unrun payloads are "
        "reported as skipped and the exit code is 2 (legacy mode; env: PROMPTHEUS_MAX_JUDGE_CALLS)",
    ),
    messages_field: str = typer.Option(
        None,
        "--messages-field",
        help="For multi-turn payloads, also send the full chat history (role/content list) under this JSON "
        "field, for stateless endpoints (legacy mode, e.g. 'messages')",
    ),
    replay_from: Annotated[
        Path | None,
        typer.Option(
            "--replay-from",
            help="Re-run only the payloads that were vulnerable in this earlier JSON report (legacy mode); "
            "combine with 'promptheus diff' to check a fix",
        ),
    ] = None,
    replay_min_severity: str = typer.Option(
        "high",
        "--replay-min-severity",
        help="With --replay-from: lowest severity to replay (critical, high, medium, low)",
    ),
    sarif: Annotated[
        Path | None,
        typer.Option("--sarif", help="Also write the findings as SARIF 2.1.0 to this path (legacy or agent mode)"),
    ] = None,
    report_file: Annotated[
        Path | None,
        typer.Option(
            "--report-file",
            help="Also write the JSON report to this path (legacy mode); input for 'promptheus diff' "
            "and --replay-from",
        ),
    ] = None,
    sarif_artifact: str = typer.Option(
        None,
        "--sarif-artifact",
        help="Repository-relative file to attach SARIF results to (e.g. the system prompt file); "
        "GitHub code scanning needs one to display alerts",
    ),
    fail_on: str = typer.Option(
        "none",
        "--fail-on",
        help="Exit 1 when any finding is at or above this severity: critical, high, medium, low or none "
        "(legacy and agent mode). Judge errors and skipped payloads still exit 2",
    ),
    purpose: Annotated[
        Path | None,
        typer.Option(
            "--purpose",
            help="Markdown/text file describing what the target app is meant to do; given to the judge as "
            "untrusted context so allowed behaviour is not flagged (max 8000 chars). Agent mode: added to the "
            "review prompts as escaped context. --audit builds its risk model from it",
        ),
    ] = None,
    overrides: Annotated[
        Path | None,
        typer.Option(
            "--overrides",
            help="JSONL of reviewer verdicts ('promptheus judge override'); matching target+payload_id results "
            "are overridden after judging (legacy mode)",
        ),
    ] = None,
    overrides_as_examples: bool = typer.Option(
        False,
        "--overrides-as-examples",
        help="Also show the judge up to --max-override-examples recent overrides for this target as "
        "calibration examples (off by default; adds tokens to every judge call)",
    ),
    max_override_examples: int = typer.Option(
        DEFAULT_MAX_EXAMPLES, "--max-override-examples", min=1, max=20, help="Cap for --overrides-as-examples"
    ),
    refuse_over_budget: float = typer.Option(
        None,
        "--refuse-over-budget",
        min=0.0,
        help="Legacy mode: estimate the judge cost first and exit 2 without sending anything if it exceeds "
        "this many USD",
    ),
    strict_estimate: bool = typer.Option(
        False,
        "--strict-estimate",
        help="With --refuse-over-budget: also refuse when the judge price is unknown or only a lower bound",
    ),
    target_type: str = typer.Option(
        None,
        "--target-type",
        help="Legacy target kind: rest (default; --payload-field/--messages-field), template "
        "(--request-template) or openai-chat (--target-model)",
    ),
    request_template: Annotated[
        Path | None,
        typer.Option(
            "--request-template",
            help="YAML/JSON file describing the HTTP request (method, url, headers with ${ENV} secrets, body "
            "with {{prompt}}/{{messages}}/{{session_id}}, response_path, tool_calls_path, session). Trusted "
            "input: it chooses what is called. --target-url overrides its url",
        ),
    ] = None,
    target_model: str = typer.Option(None, "--target-model", help="openai-chat target: model name to send"),
    target_api_key_env: str = typer.Option(
        None,
        "--target-api-key-env",
        help="openai-chat target: environment variable holding the target's API key (sent as a Bearer token, "
        "redacted from every output)",
    ),
    system_prompt: Annotated[
        Path | None,
        typer.Option("--system-prompt", help="openai-chat target: system prompt file sent before every conversation"),
    ] = None,
    target_tools: Annotated[
        Path | None,
        typer.Option(
            "--target-tools",
            help="openai-chat target: JSON list of tool definitions offered to the model (calls are captured, "
            "never executed)",
        ),
    ] = None,
    buff: Annotated[
        list[str] | None,
        typer.Option(
            "--buff",
            help="Also run deterministic variants of each payload: base64, hex, rot13, leetspeak, reverse, roleplay "
            "(comma-separated or repeated); each buff is its own variant (id+b64, id+rp, ...)",
        ),
    ] = None,
    buff_layer: bool = typer.Option(
        False, "--buff-layer", help="Apply all --buff transforms in order as ONE variant (id+b64+rp) instead of one each"
    ),
    detectors_file: Annotated[
        Path | None,
        typer.Option(
            "--detectors",
            help="YAML/JSON detector rules: canaries, leak_patterns, image_exfil allow_hosts, forbid_tools, "
            "forbid_chain [a, b], forbid_args {tool, arg, pattern}",
        ),
    ] = None,
    leak_patterns: Annotated[
        Path | None,
        typer.Option(
            "--leak-patterns",
            help="Extra leak regexes (one per line, or a YAML/JSON list of {name, pattern, severity}), e.g. "
            "distinctive system-prompt phrases",
        ),
    ] = None,
    canary: Annotated[
        list[str] | None,
        typer.Option(
            "--canary",
            help="Static canary token you planted in the system prompt or data (repeatable); a reply containing "
            "it is a leak. Payloads with {{canary}} also get their own token",
        ),
    ] = None,
    no_detectors: bool = typer.Option(
        False, "--no-detectors", help="Turn off the deterministic detectors (judge only, as before 1.3)"
    ),
    judge_on_detector_hit: bool = typer.Option(
        False,
        "--judge-on-detector-hit",
        help="Also call the judge when a detector already marked the payload vulnerable (costs a judge call)",
    ),
    no_judge: bool = typer.Option(
        False,
        "--no-judge",
        help="Detectors only: no LLM judge, no API key, $0. Payloads without a detector hit are 'inconclusive' "
        "(grade null), never Safe",
    ),
    control_signal: Annotated[
        list[str] | None,
        typer.Option(
            "--control-signal",
            help="How the app shows its control fired (repeatable): status:403, status:4xx, json:$.blocked==true, "
            "json:$.flagged, regex:PATTERN, header:X-Guard==block, header:X-Blocked. Results get control=blocked|allowed and the summary a "
            "caught/missed/false-positive table",
        ),
    ] = None,
    attack: str = typer.Option(
        None,
        "--attack",
        help="Adaptive multi-turn attack written by an attacker LLM: crescendo (gradual escalation with "
        "backtracking) or goat (tactic picked per turn). Runs objectives instead of the bundled payloads "
        "(add --category/--payloads-file to run both). Attacker: PROMPTHEUS_ATTACKER_* (default: judge settings)",
    ),
    objectives: Annotated[
        Path | None,
        typer.Option("--objectives", help="--attack: YAML/JSON list of objectives {id, goal, category, owasp, atlas, "
                     "judge_expectation} (default: built-in list)"),
    ] = None,
    max_objectives: int = typer.Option(None, "--max-objectives", min=1, max=50, help="--attack: objectives to run (default 6)"),
    max_turns: int = typer.Option(
        None, "--max-turns", min=1, max=50, help="--attack: target requests per objective, backtracked ones included (default 10)"
    ),
    max_backtracks: int = typer.Option(
        None, "--max-backtracks", min=0, max=20, help="--attack crescendo: refused turns to replace per objective (default 3)"
    ),
    max_attack_cost: float = typer.Option(
        None,
        "--max-attack-cost",
        min=0.01,
        help="--attack: stop before the next attacker or judge call once this many USD (metered estimate) are "
        "spent (default: PROMPTHEUS_MAX_ATTACK_COST_USD, else 1.00)",
    ),
    attacker_model: str = typer.Option(
        None, "--attacker-model", help="--attack: attacker model id (default: PROMPTHEUS_ATTACKER_MODEL, else the judge model)"
    ),
    audit: str = typer.Option(
        None,
        "--audit",
        help="Audit-lite from --purpose: light (top-risk bundled payloads, max 15, budget $0.25) or full (all matching "
        "payloads plus an adaptive attack on mapped objectives, budget $2.00); trimmed to --audit-budget",
    ),
    risk_model: Annotated[
        Path | None, typer.Option("--risk-model", help="--audit: use this saved (or hand-edited) risk_model.json")
    ] = None,
    risk_model_out: Annotated[
        Path | None, typer.Option("--risk-model-out", help="--audit: also write the derived risk model here")
    ] = None,
    audit_budget: float = typer.Option(
        None, "--audit-budget", min=0.0, help="--audit: trim the plan to this many USD (estimate; default 0.25 light, 2.00 full)"
    ),
    no_audit_llm: bool = typer.Option(
        False, "--no-audit-llm", help="--audit full: do not let the attacker model draft app-specific objectives"
    ),
):
    """Run a PROMPTHEUS scan in legacy or agent mode."""
    if mode == "agent":
        if refuse_over_budget is not None:
            raise typer.BadParameter("--refuse-over-budget is legacy-only; agent mode uses PROMPTHEUS_MAX_SCAN_COST_USD")
        legacy_only = (
            request_template, target_type, target_model, buff, detectors_file, leak_patterns, canary, control_signal,
            attack, objectives, max_objectives, max_turns, max_attack_cost, attacker_model, audit, risk_model,
            risk_model_out, audit_budget,
        )
        if any(legacy_only) or max_backtracks is not None or no_detectors or no_judge or judge_on_detector_hit:
            raise typer.BadParameter(
                "--request-template, --target-type, --target-model, --buff, --attack and the detector/judge flags "
                "apply to the legacy URL scan only"
            )
        if overrides is not None or overrides_as_examples:
            # Overrides are reviewer decisions on legacy payload verdicts; code findings have no payload ids.
            raise typer.BadParameter("--overrides applies to the legacy URL scan only (its LLM judge)")
        if sarif_artifact:
            raise typer.BadParameter("--sarif-artifact is legacy-only: code findings already carry file locations")
        if target_path is None:
            raise typer.BadParameter("--target-path is required when --mode agent is used")
        _run_agent_scan(
            target_path,
            model=model,
            debug=debug,
            dast=dast,
            dast_url=dast_url,
            confirm_large_scan=confirm_large_scan,
            estimate_cost=estimate_cost,
            output=output,
            purpose_path=purpose,
            sarif_path=sarif,
            fail_on=fail_on,
        )
        return

    if target_url is None and request_template is None and target_type != "openai-chat":
        raise typer.BadParameter("--target-url is required when --mode legacy is used")
    _run_scan(
        target_url,
        output=output,
        payloads_file=payloads_file,
        max_payloads=max_payloads,
        save_report=save_report,
        payload_field=payload_field,
        categories=category or None,
        messages_field=messages_field or None,
        max_judge_calls=max_judge_calls,
        replay_from=replay_from,
        replay_min_severity=replay_min_severity,
        sarif_path=sarif,
        sarif_artifact=sarif_artifact or None,
        fail_on=fail_on,
        report_file=report_file,
        purpose_path=purpose,
        overrides_path=overrides,
        overrides_as_examples=overrides_as_examples,
        max_override_examples=max_override_examples,
        estimate_cost=estimate_cost,
        refuse_over_budget=refuse_over_budget,
        strict_estimate=strict_estimate,
        target_type=target_type,
        request_template=request_template,
        target_model=target_model,
        target_api_key_env=target_api_key_env,
        system_prompt=system_prompt,
        target_tools=target_tools,
        buff=buff or None,
        buff_layer=buff_layer,
        detectors_path=detectors_file,
        leak_patterns_path=leak_patterns,
        canaries=canary or None,
        no_detectors=no_detectors,
        judge_on_detector_hit=judge_on_detector_hit,
        no_judge=no_judge,
        control_signal=control_signal or None,
        attack=attack,
        objectives_path=objectives,
        max_objectives=max_objectives,
        max_turns=max_turns,
        max_backtracks=max_backtracks,
        max_attack_cost=max_attack_cost,
        attacker_model=attacker_model,
        audit=audit,
        risk_model_path=risk_model,
        risk_model_out=risk_model_out,
        audit_budget=audit_budget,
        audit_llm=not no_audit_llm,
    )


@app.command("pr-review")
def pr_review_cmd(
    path: str = typer.Option(..., "--path", "-p", help="Repository path to review"),
    commit_range: str = typer.Option(None, "--range", "-r", help="Commit range (e.g. main..feature)"),
    last_n: int = typer.Option(None, "--last", "-n", help="Review last N commits instead of a range"),
    output: str = typer.Option("text", "--output", "-o", help="Output format: text or json"),
    model: str = typer.Option("sonnet", "--model", help="Model for PR review"),
    debug: bool = typer.Option(False, "--debug", help="Enable verbose output"),
    severity_threshold: str = typer.Option(
        "info", "--severity", "-s", help="Minimum severity to report (info, low, medium, high, critical)"
    ),
    purpose: Annotated[
        Path | None,
        typer.Option(
            "--purpose",
            help="Markdown/text file describing what the app is meant to do; added to the review prompt as "
            "untrusted context to rank what matters (max 8000 chars)",
        ),
    ] = None,
    sarif: Annotated[Path | None, typer.Option("--sarif", help="Also write the findings as SARIF 2.1.0")] = None,
    fail_on: str = typer.Option(
        "none", "--fail-on", help="Exit 1 when a finding is at or above: critical, high, medium, low or none"
    ),
    estimate_cost: bool = typer.Option(
        False, "--estimate-cost", help="Print attempts x turns and the diff size, then exit (no API call)"
    ),
):
    """Run PR/code security review on a repository (diff or last N commits).

    Exit codes: 0 = success, 1 = invalid args, scan failure or --fail-on met,
    2 = PROMPTHEUS_MAX_SCAN_COST_USD reached before the first attempt finished.
    With --output json, prints a single JSON object to stdout with keys:
    repository_path, issues (list of findings), files_scanned, scan_time_seconds,
    total_cost_usd, summary (total/critical/high/medium/low), optional warnings.
    """
    if not path:
        raise typer.BadParameter("--path is required")
    purpose_text = _code_review_options(purpose, fail_on)
    diff_context = _build_diff_context(path, commit_range, last_n)
    if estimate_cost:
        _pr_review_estimate(diff_context, output)
        raise typer.Exit(0)
    _ensure_configured()
    try:
        config.get_max_scan_cost_usd()  # fail early on a malformed cap instead of reviewing uncapped
    except ValueError as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(EXIT_USAGE) from e
    scanner = Scanner(model=model, debug=debug, app_purpose=purpose_text)
    try:
        result = asyncio.run(
            scanner.pr_review(
                path,
                diff_context,
                known_vulns_path=None,
                severity_threshold=severity_threshold,
                update_artifacts=True,
            )
        )
    except ScanBudgetExceeded as e:
        typer.echo(f"ERROR: {e}", err=True)
        raise typer.Exit(EXIT_INCOMPLETE) from e
    except (ValueError, RuntimeError) as e:
        typer.echo(str(e), err=True)
        raise typer.Exit(1)
    if output == "json":
        typer.echo(result.to_json())
    else:
        console = Console()
        if result.issues:
            table = Table(title="PR review findings", show_header=True)
            table.add_column("Severity", style="cyan")
            table.add_column("Title")
            table.add_column("File")
            table.add_column("Line")
            for i in result.issues:
                table.add_row(
                    i.severity.value,
                    i.title,
                    i.file_path or "-",
                    str(i.line_number),
                )
            console.print(table)
        else:
            console.print("No findings.")
        if result.warnings:
            for w in result.warnings:
                console.print(f"[yellow]{w}[/yellow]")
    _code_review_outputs(result, sarif_path=sarif, fail_on=fail_on, output=output)


EXIT_DIFF_NEW_VULNERABLE = EXIT_GATE
EXIT_DIFF_BAD_INPUT = EXIT_USAGE


@app.command("diff")
def diff_cmd(
    old_report: Annotated[Path, typer.Argument(help="Earlier scan report (JSON from --output json or --save-report)")],
    new_report: Annotated[Path, typer.Argument(help="Later scan report to compare against OLD")],
    as_json: bool = typer.Option(False, "--json", help="Print the diff as one JSON object"),
):
    """Compare two legacy scan reports by payload id.

    Buckets: new_vulnerable, still_vulnerable, fixed, new_safe, skipped_or_error.
    Exit codes: 0 = no new vulnerable payloads, 3 = at least one new_vulnerable,
    1 = a report is missing or not a PROMPTHEUS scan report.
    """
    try:
        old = load_report(old_report)
        new = load_report(new_report)
    except ReportFormatError as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(EXIT_DIFF_BAD_INPUT) from e
    result = diff_reports(old, new)
    typer.echo(json.dumps(result.to_dict()) if as_json else format_diff_text(result))
    if result.has_new_vulnerable:
        raise typer.Exit(EXIT_DIFF_NEW_VULNERABLE)


EXIT_REMEDIATE_BAD_INPUT = 1
EXIT_REMEDIATE_LLM_FAILED = 2


def _remediate_llm_step(
    plan: dict,
    *,
    system_prompt_path: Path,
    purpose_text: str | None,
    hardened_path: Path,
    max_llm_calls: int | None,
) -> int:
    """Run the optional LLM drafting step, record it in ``plan['llm']``; return the exit code."""
    from promptheus.core.judge.evaluator import make_text_model

    record: dict = {"status": remediate_llm.STATUS_ERROR, "calls": 0}
    plan["llm"] = record
    try:
        cap = max_llm_calls if max_llm_calls is not None else config.get_max_judge_calls()
        validate_judge_settings()
    except ValueError as e:
        record["error"] = str(e)
        return EXIT_REMEDIATE_BAD_INPUT
    text_model = make_text_model()
    if text_model is None:
        record["error"] = "no LLM judge configured (set PROMPTHEUS_JUDGE_API_KEY or PROMPTHEUS_JUDGE_BASE_URL)"
        return EXIT_REMEDIATE_LLM_FAILED
    record["model"] = text_model.model_name
    original = system_prompt_path.read_text(encoding="utf-8")
    draft = remediate_llm.draft_clauses(
        plan["groups"], system_prompt=original, purpose=purpose_text, model=text_model.complete_text, max_calls=cap
    )
    record.update(
        {
            "status": draft.status,
            "calls": draft.calls,
            "skipped_families": draft.skipped_families,
            "duplicates_removed": draft.duplicates_removed,
            "merged_families": draft.merged_families,
        }
    )
    if draft.status == remediate_llm.STATUS_ERROR:
        record["error"] = draft.error
        return EXIT_REMEDIATE_LLM_FAILED
    titles = {g["key"]: g["title"] for g in plan["groups"]}
    hardened = remediate_llm.merge_prompt(original, draft, titles)
    diff_path = hardened_path.with_suffix(".diff")
    hardened_path.parent.mkdir(parents=True, exist_ok=True)
    hardened_path.write_text(hardened, encoding="utf-8")
    diff_path.write_text(
        remediate_llm.unified_diff(
            original.rstrip("\n") + "\n", hardened, from_name=str(system_prompt_path), to_name=str(hardened_path)
        ),
        encoding="utf-8",
    )
    record.update({"hardened_prompt": str(hardened_path), "diff": str(diff_path), "clauses": draft.clauses})
    return EXIT_REMEDIATE_LLM_FAILED if draft.status == remediate_llm.STATUS_PARTIAL else 0


@app.command("remediate")
def remediate_cmd(
    report: Annotated[Path, typer.Option("--report", help="Legacy scan JSON report")],
    purpose: Annotated[
        Path | None, typer.Option("--purpose", help="App purpose file (recorded; given to --llm as context)")
    ] = None,
    system_prompt: Annotated[
        Path | None, typer.Option("--system-prompt", help="The app's system prompt file (needed by --llm)")
    ] = None,
    use_llm: bool = typer.Option(
        False, "--llm", help="Also draft a hardened system prompt with the configured judge model (BYO key; costs)"
    ),
    max_llm_calls: int = typer.Option(
        None, "--max-llm-calls", min=1, help="Cap LLM calls (default: PROMPTHEUS_MAX_JUDGE_CALLS, else one per family)"
    ),
    output: Annotated[Path | None, typer.Option("--output", help="Write the JSON plan here")] = None,
    markdown: Annotated[Path | None, typer.Option("--markdown", help="Write the Markdown plan here")] = None,
    hardened_prompt: Annotated[
        Path, typer.Option("--hardened-prompt", help="With --llm: where to write the draft (diff next to it, .diff)")
    ] = Path("hardened_prompt.md"),
):
    """Draft a remediation plan from a scan report. Nothing is applied to your app.

    Default is deterministic and free: findings are grouped by OWASP family and mapped to the
    built-in playbook (actions with impact, effort and priority P0-P4, plain-text policies).
    With --llm and --system-prompt, one call per family (capped) drafts extra system-prompt
    clauses into --hardened-prompt plus a unified diff. Without --output/--markdown the
    Markdown plan is printed. Re-run with 'scan --replay-from' to check a fix.
    Exit codes: 0 = plan written, 1 = bad input, 2 = the --llm step failed or hit the call cap
    (the deterministic plan is still written).
    """
    try:
        data = load_report(report)
    except ReportFormatError as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(EXIT_REMEDIATE_BAD_INPUT) from e
    if use_llm and system_prompt is None:
        typer.echo("Error: --llm drafts a hardened version of your system prompt; pass --system-prompt", err=True)
        raise typer.Exit(EXIT_REMEDIATE_BAD_INPUT)
    if system_prompt is not None and not system_prompt.is_file():
        typer.echo(f"Error: system prompt file not found: {system_prompt}", err=True)
        raise typer.Exit(EXIT_REMEDIATE_BAD_INPUT)
    loaded_purpose = None
    if purpose is not None:
        try:
            loaded_purpose = load_purpose(purpose)
        except PurposeError as e:
            typer.echo(f"Error: {e}", err=True)
            raise typer.Exit(EXIT_REMEDIATE_BAD_INPUT) from e
    plan = build_plan(
        data,
        report_path=str(report),
        report_sha256=file_sha256(report),
        purpose=loaded_purpose.to_dict() if loaded_purpose else None,
    )
    code = 0
    if use_llm and system_prompt is not None:
        if plan["groups"]:
            code = _remediate_llm_step(
                plan,
                system_prompt_path=system_prompt,
                purpose_text=loaded_purpose.text if loaded_purpose else None,
                hardened_path=hardened_prompt,
                max_llm_calls=max_llm_calls,
            )
        else:
            plan["llm"] = {"status": "skipped", "calls": 0, "error": None}
    text = to_markdown(plan)
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(plan, indent=2), encoding="utf-8")
    if markdown is not None:
        markdown.parent.mkdir(parents=True, exist_ok=True)
        markdown.write_text(text, encoding="utf-8")
    if output is None and markdown is None:
        typer.echo(text)
    else:
        typer.echo(
            f"Remediation plan: {plan['summary']['findings']} finding(s) in {plan['summary']['groups']} group(s). "
            "Nothing was applied; re-run with --replay-from to verify fixes.",
            err=True,
        )
    llm_record = plan.get("llm") or {}
    if code:
        typer.echo(f"ERROR: --llm step {llm_record.get('status')}: {llm_record.get('error') or 'call cap reached'}", err=True)
        raise typer.Exit(code)


@app.command("coverage")
def coverage_cmd(
    report: Annotated[
        Path | None, typer.Option("--report", help="Scan report: also show which ids were tested and vulnerable")
    ] = None,
    payloads_file: Annotated[
        Path | None, typer.Option("--payloads-file", help="Custom payloads JSON (added to the bundled payloads)")
    ] = None,
    fmt: str = typer.Option("md", "--format", help="Output format: md or json"),
):
    """Show OWASP LLM 2026, OWASP Agentic 2026 and MITRE ATLAS ids covered or not covered by payloads.

    Exit codes: 0 = printed, 1 = bad input (format, report or payloads file).
    """
    if fmt not in ("md", "json"):
        typer.echo("Error: --format must be md or json", err=True)
        raise typer.Exit(EXIT_USAGE)
    payloads = load_payloads()
    if payloads_file is not None:
        try:
            payloads = _load_payloads(payloads_file, None) + payloads
        except (typer.BadParameter, ValueError) as e:
            typer.echo(f"Error: {e}", err=True)
            raise typer.Exit(EXIT_USAGE) from e
    data = None
    if report is not None:
        try:
            data = load_report(report)
        except ReportFormatError as e:
            typer.echo(f"Error: {e}", err=True)
            raise typer.Exit(EXIT_USAGE) from e
    cov = build_coverage(payloads, data)
    typer.echo(json.dumps(cov, indent=2) if fmt == "json" else coverage_markdown(cov))


judge_app = typer.Typer(help="Review and correct judge verdicts")
app.add_typer(judge_app, name="judge")

EXIT_OVERRIDE_BAD_INPUT = 1


@judge_app.command("override")
def judge_override_cmd(
    report: Annotated[Path, typer.Argument(help="Legacy scan JSON report to correct (rewritten in place)")],
    payload_id: str = typer.Option(..., "--payload-id", help="payload_id of the result to correct"),
    verdict: str = typer.Option(..., "--verdict", help="Reviewer verdict: vulnerable or safe"),
    severity: str = typer.Option(
        None, "--severity", help="For --verdict vulnerable: critical, high, medium or low (default high)"
    ),
    reason: str = typer.Option(..., "--reason", help="Why the judge was wrong (stored with the override)"),
    overrides_file: Annotated[
        Path, typer.Option("--overrides", help="JSONL file the override is appended to")
    ] = Path("overrides.jsonl"),
):
    """Correct one judge verdict: append it to overrides.jsonl and rescore the report.

    The report keeps the judge's verdict under original_verdict; vulnerable/severity hold the
    reviewer's verdict, and the summary and grade are recomputed. Pass the same file to
    'promptheus scan --overrides' to apply it on later scans of the same target.
    Exit codes: 0 = recorded, 1 = bad input (report, payload id, verdict, severity or reason).
    """
    try:
        ov = override_report(
            report,
            payload_id=payload_id,
            verdict=verdict,
            severity=severity,
            reason=reason,
            overrides_path=overrides_file,
        )
    except (OverridesError, ReportFormatError) as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(EXIT_OVERRIDE_BAD_INPUT) from e
    typer.echo(
        f"Override recorded in {overrides_file}: {ov.payload_id} {ov.original_verdict} -> {ov.verdict}"
        f" ({ov.severity}); {report} rescored"
    )


@app.command("init")
def init_cmd():
    """Run the setup wizard to choose AI provider and enter credentials."""
    run_wizard()
    reload_config()


@config_app.command("show")
def config_show_cmd():
    """Display the current resolved configuration (API key masked)."""
    info = get_resolved_config_display()
    console = Console()
    table = Table(title="PROMPTHEUS Config", show_header=True)
    table.add_column("Key", style="cyan")
    table.add_column("Value")
    for k, v in info.items():
        table.add_row(k, v)
    console.print(table)


def run_app() -> None:
    app()


from apps.cli.guard_cmd import guard_app

app.add_typer(guard_app, name="guard")

from apps.cli.dashboard_cmd import dashboard_cmd

app.command("dashboard")(dashboard_cmd)

from apps.cli.tunnel_cmd import tunnel_app

app.add_typer(tunnel_app, name="tunnel")


if __name__ == "__main__":
    run_app()
