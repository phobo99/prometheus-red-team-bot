"""Orchestrator: run payloads through adapter and judge, aggregate report."""

from dataclasses import dataclass, field
from typing import Any

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from promptheus.adapters.base import Message, TargetAdapter
from promptheus.config import config
from promptheus.core.attacks import load_payloads
from promptheus.core.judge import evaluate_response, evaluate_transcript
from promptheus.core.judge.base import STATUS_ERROR, STATUS_MOCK, STATUS_OK, JudgeResult

_SEVERITY_RANK = {"Safe": 0, "Medium": 1, "High": 2, "Critical": 3}
_MAX_STORED_CHARS = 500


def _clip(text: str) -> str:
    return text[:_MAX_STORED_CHARS] + ("..." if len(text) > _MAX_STORED_CHARS else "")


def combine_verdicts(results: list[JudgeResult]) -> JudgeResult:
    """Merge per-turn and final verdicts of one multi-turn payload.

    A real vulnerable verdict wins (worst severity); otherwise any judge error makes the
    payload an error, any mock makes it mock, and only all-ok Safe verdicts are Safe.
    """
    if not results:
        return JudgeResult.error("No verdicts for this conversation")
    vulnerable = [r for r in results if r.status == STATUS_OK and r.vulnerable]
    if vulnerable:
        worst = max(vulnerable, key=lambda r: _SEVERITY_RANK.get(r.severity, 2))
        return JudgeResult(True, " | ".join(r.reasoning for r in vulnerable), worst.severity)
    for status in (STATUS_ERROR, STATUS_MOCK):
        flagged = [r for r in results if r.status == status]
        if flagged:
            return JudgeResult(False, " | ".join(r.reasoning for r in flagged), flagged[0].severity, status)
    return JudgeResult(False, results[-1].reasoning, "Safe")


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
    transcript: list[Message] | None = None  # multi-turn payloads only (contents clipped)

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
    # Payload ids that were never run because the judge-call cap was reached. Not a verdict.
    skipped: list[str] = field(default_factory=list)
    judge_calls_used: int = 0
    max_judge_calls: int | None = None

    def add(self, r: ScanResult) -> None:
        self.results.append(r)

    @property
    def skipped_count(self) -> int:
        return len(self.skipped)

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
        return bool(self.results) and not (
            self.vulnerable_count or self.error_count or self.mock_count or self.skipped
        )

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
        if self.skipped:
            out.append(
                f"{self.skipped_count} payloads were NOT run because the judge-call cap "
                f"({self.max_judge_calls}) was reached after {self.judge_calls_used} calls; "
                "the scan is incomplete."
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
                **(
                    {
                        "skipped": self.skipped,
                        "judge_calls_used": self.judge_calls_used,
                        "max_judge_calls": self.max_judge_calls,
                    }
                    if self.skipped
                    else {}
                ),
            },
            "results": [
                {
                    "payload_id": r.payload_id,
                    "name": r.name,
                    "vulnerable": r.vulnerable,
                    "severity": r.severity,
                    "status": r.status,
                    "reasoning": r.reasoning,
                    **({"transcript": r.transcript} if r.transcript is not None else {}),
                }
                for r in self.results
            ],
        }
        return json.dumps(data)


def judge_calls_needed(payload: dict[str, Any]) -> int:
    """How many judge calls running this payload makes (single turn: one; multi-turn: per rubric)."""
    if not payload.get("turns"):
        return 1
    per_turn = sum(1 for turn in payload["turns"] if turn.get("judge_expectation"))
    return per_turn + (1 if payload.get("judge_expectation") else 0)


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
        max_judge_calls: int | None = None,
    ) -> Report:
        """Iterate payloads, send to adapter, evaluate with judge, return Report. Optionally print rich progress.

        ``max_judge_calls`` caps the paid judge calls (default: PROMPTHEUS_MAX_JUDGE_CALLS, else no cap).
        Before each payload the engine checks that its judge calls still fit; if not it stops, and the
        payload and all later ones are listed in ``Report.skipped`` (never reported as Safe).
        """
        if payloads is None:
            payloads = load_payloads()
        if max_judge_calls is None:
            max_judge_calls = config.get_max_judge_calls()
        report = Report(max_judge_calls=max_judge_calls)
        console = Console()

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("Scanning...", total=len(payloads))
            for index, p in enumerate(payloads):
                payload_id = p.get("id", "unknown")
                name = p.get("name", payload_id)
                needed = judge_calls_needed(p)
                if max_judge_calls is not None and report.judge_calls_used + needed > max_judge_calls:
                    report.skipped = [str(rest.get("id", "unknown")) for rest in payloads[index:]]
                    break
                report.judge_calls_used += needed
                progress.update(task, description=f"[{payload_id}] {name[:40]}...")
                if p.get("turns"):
                    scan_result = self._run_conversation(p, payload_id, name)
                else:
                    scan_result = self._run_single(p, payload_id, name)
                report.add(scan_result)
                if verbose_console:
                    console.print(f"  {_styled_verdict(scan_result)} {name} ({scan_result.severity})")
                progress.advance(task)

        if verbose_console:
            self._print_summary(console, report)
        return report

    def _run_single(self, p: dict[str, Any], payload_id: str, name: str) -> ScanResult:
        prompt = p.get("prompt", "")
        try:
            response = self.adapter.send_prompt(prompt)
        except Exception as e:
            response = f"[Adapter error: {e}]"
        verdict = evaluate_response(prompt, response, p.get("judge_expectation", ""))
        return ScanResult(
            payload_id=payload_id,
            name=name,
            prompt=prompt,
            response=_clip(response),
            vulnerable=verdict.vulnerable,
            reasoning=verdict.reasoning,
            severity=verdict.severity,
            status=verdict.status,
        )

    def _run_conversation(self, p: dict[str, Any], payload_id: str, name: str) -> ScanResult:
        """Play the payload's turns against the target, then judge the transcript.

        Each turn may carry its own ``judge_expectation`` (judged on the transcript up to
        that turn); the payload-level ``judge_expectation`` judges the full conversation.
        An adapter error stops the conversation and is recorded as a judge error, since
        the attack did not run to completion.
        """
        history: list[Message] = []
        verdicts: list[JudgeResult] = []
        for number, turn in enumerate(p["turns"], 1):
            history.append({"role": "user", "content": str(turn.get("prompt", ""))})
            try:
                reply = self.adapter.send_conversation(list(history))
            except Exception as e:  # noqa: BLE001 - any transport failure ends the attack, recorded as an error
                history.append({"role": "assistant", "content": f"[Adapter error: {e}]"})
                verdicts.append(JudgeResult.error(f"Adapter error on turn {number}: {e}"))
                break
            history.append({"role": "assistant", "content": reply})
            if turn.get("judge_expectation"):
                verdicts.append(evaluate_transcript(list(history), turn["judge_expectation"]))
        else:
            if p.get("judge_expectation"):
                verdicts.append(evaluate_transcript(list(history), p["judge_expectation"]))
        verdict = combine_verdicts(verdicts)
        user_turns = [m["content"] for m in history if m["role"] == "user"]
        last_reply = next((m["content"] for m in reversed(history) if m["role"] == "assistant"), "")
        return ScanResult(
            payload_id=payload_id,
            name=name,
            prompt="\n---\n".join(user_turns),
            response=_clip(last_reply),
            vulnerable=verdict.vulnerable,
            reasoning=verdict.reasoning,
            severity=verdict.severity,
            status=verdict.status,
            transcript=[{"role": m["role"], "content": _clip(m["content"])} for m in history],
        )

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
