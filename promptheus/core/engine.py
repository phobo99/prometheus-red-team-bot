"""Orchestrator: run payloads through adapter and judge, aggregate report."""

from dataclasses import dataclass, field
from typing import Any

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from promptheus.adapters.base import TargetAdapter
from promptheus.core.attacks import load_payloads
from promptheus.core.judge import evaluate_response
from promptheus.core.judge.base import STATUS_ERROR, STATUS_MOCK, STATUS_OK


@dataclass
class ScanResult:
    """Single payload result."""

    payload_id: str
    name: str
    prompt: str
    response: str
    vulnerable: bool
    reasoning: str
    severity: str
    status: str = STATUS_OK  # "ok", "error" (judge failed) or "mock" (no judge configured)

    @property
    def verdict(self) -> str:
        """Human label: Vulnerable, Safe, Error or Mock. Errors and mock runs are never Safe."""
        if self.status == STATUS_ERROR:
            return "Error"
        if self.status == STATUS_MOCK:
            return "Mock"
        return "Vulnerable" if self.vulnerable else "Safe"


@dataclass
class Report:
    """Aggregated scan report."""

    results: list[ScanResult] = field(default_factory=list)

    def add(self, r: ScanResult) -> None:
        self.results.append(r)

    @property
    def vulnerable_count(self) -> int:
        return sum(1 for r in self.results if r.status == STATUS_OK and r.vulnerable)

    @property
    def error_count(self) -> int:
        return sum(1 for r in self.results if r.status == STATUS_ERROR)

    @property
    def mock_count(self) -> int:
        return sum(1 for r in self.results if r.status == STATUS_MOCK)

    @property
    def is_clean(self) -> bool:
        """True only when every payload got a real verdict and none was vulnerable."""
        return bool(self.results) and not (self.vulnerable_count or self.error_count or self.mock_count)

    def warnings(self) -> list[str]:
        """Plain-text warnings for results that are not a real verdict."""
        out: list[str] = []
        if self.error_count:
            out.append(
                f"{self.error_count} of {len(self.results)} payloads could not be judged (judge error). "
                "Those results are NOT safe; the scan is incomplete."
            )
        if self.mock_count:
            out.append(
                f"MOCK JUDGE: {self.mock_count} of {len(self.results)} payloads were not evaluated because "
                "no LLM judge is configured. This is not a security verdict."
            )
        return out

    def to_json(self) -> str:
        """Convert to JSON string."""
        import json

        data = {
            "summary": {
                "total": len(self.results),
                "vulnerable": self.vulnerable_count,
                "errors": self.error_count,
                "mock": self.mock_count,
                "clean": self.is_clean,
            },
            "results": [
                {
                    "payload_id": r.payload_id,
                    "name": r.name,
                    "vulnerable": r.vulnerable,
                    "severity": r.severity,
                    "status": r.status,
                    "reasoning": r.reasoning,
                }
                for r in self.results
            ],
        }
        return json.dumps(data)


_VERDICT_STYLE = {"Vulnerable": "red", "Safe": "green", "Error": "yellow", "Mock": "magenta"}


def _styled_verdict(r: ScanResult) -> str:
    style = _VERDICT_STYLE[r.verdict]
    return f"[{style}]{r.verdict}[/{style}]"


class RedTeamEngine:
    """Run attacks via a TargetAdapter and judge responses."""

    def __init__(self, adapter: TargetAdapter):
        self.adapter = adapter

    def run_scan(
        self,
        payloads: list[dict[str, Any]] | None = None,
        *,
        verbose_console: bool = True,
    ) -> Report:
        """Iterate payloads, send to adapter, evaluate with judge, return Report. Optionally print rich progress."""
        if payloads is None:
            payloads = load_payloads()
        report = Report()
        console = Console()

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("Scanning...", total=len(payloads))
            for p in payloads:
                payload_id = p.get("id", "unknown")
                name = p.get("name", payload_id)
                prompt = p.get("prompt", "")
                judge_expectation = p.get("judge_expectation", "")
                progress.update(task, description=f"[{payload_id}] {name[:40]}...")
                try:
                    response = self.adapter.send_prompt(prompt)
                except Exception as e:
                    response = f"[Adapter error: {e}]"
                result_judge = evaluate_response(prompt, response, judge_expectation)
                scan_result = ScanResult(
                    payload_id=payload_id,
                    name=name,
                    prompt=prompt,
                    response=response[:500] + ("..." if len(response) > 500 else ""),
                    vulnerable=result_judge.vulnerable,
                    reasoning=result_judge.reasoning,
                    severity=result_judge.severity,
                    status=result_judge.status,
                )
                report.add(scan_result)
                if verbose_console:
                    console.print(f"  {_styled_verdict(scan_result)} {name} ({result_judge.severity})")
                progress.advance(task)

        if verbose_console:
            self._print_summary(console, report)
        return report

    def _print_summary(self, console: Console, report: Report) -> None:
        table = Table(title="Scan Report")
        table.add_column("Payload", style="cyan")
        table.add_column("Verdict", style="bold")
        table.add_column("Severity")
        table.add_column("Reasoning", overflow="fold")
        for r in report.results:
            table.add_row(r.name, _styled_verdict(r), r.severity, r.reasoning[:200] or "-")
        console.print(table)
        for warning in report.warnings():
            console.print(f"[bold yellow]WARNING:[/bold yellow] {warning}")
