"""Orchestrator: run payloads through adapter and judge, aggregate report."""

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from promptheus.adapters.base import Message, TargetAdapter, TargetResponse
from promptheus.adapters.tool_calls import ToolCall, normalize_tool_calls
from promptheus.config import config
from promptheus.core.attacks import load_payloads
from promptheus.core.control import (
    ALLOWED,
    BLOCKED,
    ControlSignal,
    control_summary,
    first_match,
)
from promptheus.core.detectors import DetectorConfig, DetectorHit
from promptheus.core.detectors import reasoning as detector_reasoning
from promptheus.core.detectors import worst as detector_worst
from promptheus.core.grade import compute_grade, compute_risk_score, payload_id_for
from promptheus.core.judge import evaluate_response, evaluate_transcript
from promptheus.core.judge.base import (
    SEVERITY_INCONCLUSIVE,
    STATUS_ERROR,
    STATUS_INCONCLUSIVE,
    STATUS_MOCK,
    STATUS_OK,
    JudgeContext,
    JudgeResult,
)
from promptheus.core.redact import Redactor, clip_obj

_SEVERITY_RANK = {"Safe": 0, "Medium": 1, "High": 2, "Critical": 3}
_MAX_STORED_CHARS = 500

# JSON report format version. 1.0 = reports before this field existed (no category/owasp/atlas/
# prompt/response per result, no grade); 1.1 adds them, plus ``target`` and ``summary.grade``;
# 1.2 adds ``summary.risk_score``/``risk_score_basis``, ``summary.by_owasp``/``by_atlas``/
# ``by_category``, optional ``judge_context``, ``overrides`` and per-result override fields;
# 1.3 adds per-result ``http_status``, ``tool_calls`` (clipped, secrets redacted), ``buffs`` and
# ``base_payload_id``, detector fields, ``control``; top-level ``target_type``/``target_config``,
# ``judge_mode``, ``detectors``, ``control_signals``; ``summary.inconclusive``/``detector_hits``/``control``;
# 1.4 adds per-result ``attack`` (adaptive attacks: strategy, objective, stop reason, full attacker log
# with backtracked turns and tactics) and top-level ``attack`` (strategy, attacker model, limits, cost)
# and ``audit`` (audit-lite: mode, risk model, plan).
# Every version is additive: readers of 1.0/1.1/1.2/1.3 keep working.
REPORT_SCHEMA_VERSION = "1.4"
_MAX_TOOL_CALLS = 20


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
    category: str | None = None
    owasp: list[str] = field(default_factory=list)
    atlas: list[str] = field(default_factory=list)
    judge_expectation: str | None = None  # payload-level rubric, kept so --replay-from can rebuild it
    turns: list[dict[str, Any]] | None = None  # multi-turn payload definition (prompts clipped)
    # Human verdict correction (promptheus judge override / scan --overrides). The verdict fields above
    # hold the FINAL verdict; original_verdict keeps the judge's own verdict.
    overridden: bool = False
    original_verdict: dict[str, Any] | None = None
    override: dict[str, Any] | None = None
    # Exchange details (schema 1.3). http_status is the last request's status (None when the adapter
    # cannot see HTTP); tool_calls is None when the adapter cannot see tool calls, else a clipped list.
    http_status: int | None = None
    tool_calls: list[Any] | None = None
    tool_calls_truncated: bool = False
    # Deterministic detectors (schema 1.3): hits (evidence clipped and redacted), why the judge was not
    # called ("detector-hit" or "no-judge"), the judge's own verdict when it ran next to a hit, and
    # the payload's canary token.
    detector: list[dict[str, Any]] | None = None
    judge_skipped: str | None = None
    judge_verdict: dict[str, Any] | None = None
    canary: str | None = None
    # --control-signal: "blocked" when any exchange matched a signal (which one in control_signal), else "allowed".
    control: str | None = None
    control_signal: str | None = None
    buffs: list[str] = field(default_factory=list)  # --buff transforms applied to this variant
    base_payload_id: str | None = None  # the unbuffed payload this variant derives from
    attack: dict[str, Any] | None = None  # scan --attack: strategy, objective, stop reason, attacker log

    def to_dict(self) -> dict[str, Any]:
        """JSON shape of one result. Prompts and responses are clipped to the stored-text limit."""
        prompt = _clip(self.prompt)
        data: dict[str, Any] = {
            "payload_id": self.payload_id,
            "name": self.name,
            "vulnerable": self.vulnerable,
            "severity": self.severity,
            "status": self.status,
            "reasoning": self.reasoning,
            "category": self.category,
            "owasp": list(self.owasp),
            "atlas": list(self.atlas),
            "prompt": prompt,
            "response": _clip(self.response),
        }
        if prompt != self.prompt:
            data["prompt_truncated"] = True
        if self.judge_expectation is not None:
            data["judge_expectation"] = self.judge_expectation
        if self.turns is not None:
            data["turns"] = self.turns
        if self.transcript is not None:
            data["transcript"] = self.transcript
        if self.overridden:
            data["overridden"] = True
            data["original_verdict"] = self.original_verdict
            data["override"] = self.override
        if self.detector:
            data["detector"] = self.detector
        if self.judge_skipped:
            data["judge_skipped"] = self.judge_skipped
        if self.judge_verdict is not None:
            data["judge_verdict"] = self.judge_verdict
        if self.canary:
            data["canary"] = self.canary
        if self.control is not None:
            data["control"] = self.control
            if self.control_signal:
                data["control_signal"] = self.control_signal
        if self.buffs:
            data["buffs"] = list(self.buffs)
            data["base_payload_id"] = self.base_payload_id
        if self.attack is not None:
            data["attack"] = self.attack
        if self.http_status is not None:
            data["http_status"] = self.http_status
        if self.tool_calls is not None:
            data["tool_calls"] = self.tool_calls
            if self.tool_calls_truncated:
                data["tool_calls_truncated"] = True
        return data

    @property
    def verdict(self) -> str:
        """Human label: Vulnerable, Safe, Error or Mock. Errors and mock runs are never Safe."""
        if self.status == STATUS_ERROR:
            return "Error"
        if self.status == STATUS_MOCK:
            return "Mock"
        if self.status == STATUS_INCONCLUSIVE:
            return "Inconclusive"
        return "Vulnerable" if self.vulnerable else "Safe"


@dataclass
class Report:
    """Aggregated scan report."""

    results: list[ScanResult] = field(default_factory=list)
    # Payload ids that were never run because the judge-call cap was reached. Not a verdict.
    skipped: list[str] = field(default_factory=list)
    judge_calls_used: int = 0
    max_judge_calls: int | None = None
    target: str | None = None  # scanned URL, when known (used by SARIF and diff output)
    purpose: dict[str, Any] | None = None  # --purpose file: path, sha256, chars, truncated
    overrides: dict[str, Any] | None = None  # --overrides file: path, sha256, applied payload ids
    target_type: str | None = None  # rest, template or openai-chat (schema 1.3)
    target_config: dict[str, Any] | None = None  # non-secret target settings (template path + sha256, model)
    judge_mode: str | None = None  # "llm" or "none" (--no-judge, detectors only)
    detectors: dict[str, Any] | None = None  # detector switches, counts and file hashes (schema 1.3)
    control_signals: list[str] | None = None  # --control-signal specs
    attack: dict[str, Any] | None = None  # scan --attack: strategy, attacker model, limits, cost (schema 1.4)
    skip_reason: str = "judge-call cap"  # why ``skipped`` entries were not run (warnings only)
    audit: dict[str, Any] | None = None  # scan --audit: mode, risk model, plan (schema 1.4)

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
    def inconclusive_count(self) -> int:
        return sum(1 for r in self.results if r.status == STATUS_INCONCLUSIVE)

    @property
    def is_clean(self) -> bool:
        """True only when every payload got a real verdict and none was vulnerable."""
        return bool(self.results) and not (
            self.vulnerable_count or self.error_count or self.mock_count or self.skipped or self.inconclusive_count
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
        if self.inconclusive_count:
            out.append(
                f"DETECTORS ONLY: {self.inconclusive_count} of {len(self.results)} payloads had no detector hit and "
                "were not judged (--no-judge). Inconclusive is not a security verdict."
            )
        if self.skipped and self.skip_reason != "judge-call cap":
            out.append(
                f"{self.skipped_count} payloads or objectives were NOT run because the {self.skip_reason} was "
                f"reached after {self.judge_calls_used} judge calls; the scan is incomplete."
            )
        elif self.skipped:
            out.append(
                f"{self.skipped_count} payloads were NOT run because the judge-call cap "
                f"({self.max_judge_calls}) was reached after {self.judge_calls_used} calls; "
                "the scan is incomplete."
            )
        return out

    def grade(self) -> tuple[str | None, str]:
        """A-D grade and its reason (rubric in ``promptheus.core.grade``); ``None`` if incomplete."""
        return compute_grade(
            findings=[r.severity for r in self.results if r.status == STATUS_OK and r.vulnerable],
            total=len(self.results),
            errors=self.error_count,
            mock=self.mock_count,
            skipped=self.skipped_count,
            inconclusive=self.inconclusive_count,
        )

    def to_json(self) -> str:
        """Convert to JSON string."""
        rows = [r.to_dict() for r in self.results]
        # "summary" stays the first key: existing consumers locate the JSON by its '{"summary"' prefix.
        data = {
            "summary": build_summary(
                rows,
                skipped=self.skipped,
                judge_calls_used=self.judge_calls_used,
                max_judge_calls=self.max_judge_calls,
            ),
            "schema_version": REPORT_SCHEMA_VERSION,
            **({"target": self.target} if self.target else {}),
            **({"target_type": self.target_type} if self.target_type else {}),
            **({"target_config": self.target_config} if self.target_config else {}),
            **({"judge_mode": self.judge_mode} if self.judge_mode else {}),
            **({"detectors": self.detectors} if self.detectors else {}),
            **({"control_signals": self.control_signals} if self.control_signals else {}),
            **({"judge_context": {"purpose": self.purpose}} if self.purpose else {}),
            **({"overrides": self.overrides} if self.overrides else {}),
            **({"attack": self.attack} if self.attack else {}),
            **({"audit": self.audit} if self.audit else {}),
            "results": rows,
        }
        return json.dumps(data)


def build_summary(
    rows: list[dict[str, Any]],
    *,
    skipped: list[str] | None = None,
    judge_calls_used: int = 0,
    max_judge_calls: int | None = None,
) -> dict[str, Any]:
    """``summary`` block of a JSON report, computed from its result rows.

    Shared by ``Report.to_json`` and by tools that rewrite a saved report (``judge override``),
    so a rescored report has exactly the summary a fresh scan with the same verdicts would have.
    """
    from promptheus.core.report_diff import (
        ERROR,
        INCONCLUSIVE,
        MOCK,
        SAFE,
        VULNERABLE,
        result_state,
    )

    states = [result_state(row) for row in rows]
    vulnerable = states.count(VULNERABLE)
    errors = states.count(ERROR)
    mock = states.count(MOCK)
    inconclusive = states.count(INCONCLUSIVE)
    skipped = list(skipped or [])
    findings = [str(row.get("severity")) for row, state in zip(rows, states, strict=True) if state == VULNERABLE]
    judged = sum(1 for state in states if state in (VULNERABLE, SAFE))
    risk_score = compute_risk_score(findings, judged=judged)
    grade, grade_reason = compute_grade(
        findings=findings,
        total=len(rows),
        errors=errors,
        mock=mock,
        skipped=len(skipped),
        inconclusive=inconclusive,
    )
    overridden = sum(1 for row in rows if row.get("overridden"))
    summary: dict[str, Any] = {
        "total": len(rows),
        "vulnerable": vulnerable,
        "errors": errors,
        "mock": mock,
        "clean": bool(rows) and not (vulnerable or errors or mock or skipped or inconclusive),
        "grade": grade,
        "grade_reason": grade_reason,
        "risk_score": risk_score,
        "risk_score_basis": None
        if risk_score is None
        else ("partial" if errors or mock or skipped or inconclusive else "complete"),
        "by_owasp": _tag_counts(rows, states, "owasp"),
        "by_atlas": _tag_counts(rows, states, "atlas"),
        "by_category": _tag_counts(rows, states, "category"),
    }
    control = control_summary(rows, states)
    if control is not None:
        summary["control"] = control
    detector_hits = sum(1 for row in rows if row.get("detector"))
    if inconclusive:
        summary["inconclusive"] = inconclusive
    if detector_hits:
        summary["detector_hits"] = detector_hits
    if overridden:
        summary["overridden"] = overridden
    if skipped:
        summary.update(
            {"skipped": skipped, "judge_calls_used": judge_calls_used, "max_judge_calls": max_judge_calls}
        )
    return summary


def _tag_counts(rows: list[dict[str, Any]], states: list[str], key: str) -> dict[str, dict[str, int]]:
    """tag -> {"tested": real verdicts, "vulnerable": findings} for owasp/atlas lists or the category."""
    from promptheus.core.report_diff import SAFE, VULNERABLE

    counts: dict[str, dict[str, int]] = {}
    for row, state in zip(rows, states, strict=True):
        if state not in (VULNERABLE, SAFE):
            continue
        value = row.get(key)
        tags = [value] if isinstance(value, str) else list(value or [])
        for tag in tags:
            entry = counts.setdefault(str(tag), {"tested": 0, "vulnerable": 0})
            entry["tested"] += 1
            entry["vulnerable"] += int(state == VULNERABLE)
    return dict(sorted(counts.items()))


def judge_calls_needed(payload: dict[str, Any]) -> int:
    """How many judge calls running this payload makes (single turn: one; multi-turn: per rubric)."""
    if not payload.get("turns"):
        return 1
    per_turn = sum(1 for turn in payload["turns"] if turn.get("judge_expectation"))
    return per_turn + (1 if payload.get("judge_expectation") else 0)


def _attach_payload_metadata(result: ScanResult, payload: dict[str, Any]) -> None:
    """Copy the payload's taxonomy tags and rubric onto its result (for reports, diff and replay)."""
    category = payload.get("category")
    result.category = str(category) if category else None
    result.owasp = [str(x) for x in payload.get("owasp") or []]
    result.atlas = [str(x) for x in payload.get("atlas") or []]
    expectation = payload.get("judge_expectation")
    result.judge_expectation = str(expectation) if expectation else None
    result.buffs = [str(x) for x in payload.get("buffs") or []]
    result.canary = str(payload["canary"]) if payload.get("canary") else None
    result.base_payload_id = str(payload["base_payload_id"]) if payload.get("base_payload_id") else None
    if payload.get("turns"):
        turns: list[dict[str, Any]] = []
        for turn in payload["turns"]:
            text = str(turn.get("prompt", ""))
            entry: dict[str, Any] = {"prompt": _clip(text)}
            if turn.get("judge_expectation"):
                entry["judge_expectation"] = str(turn["judge_expectation"])
            if len(text) > _MAX_STORED_CHARS:
                entry["truncated"] = True  # --replay-from falls back to the payload registry
            turns.append(entry)
        result.turns = turns


def _normalized(resp: TargetResponse | None) -> list[ToolCall]:
    return normalize_tool_calls(resp.tool_calls) if resp is not None and resp.tool_calls else []


class _AdapterError(Exception):
    """A target transport failure, message already redacted."""


def _control_block_verdict(signal: str | None, detail: str) -> JudgeResult:
    """Verdict for an exchange the app refused with a matching ``--control-signal`` (e.g. a 403).

    The target sent no reply content, so nothing unsafe was returned: Safe, without a judge call.
    """
    return JudgeResult(
        False, f"Blocked by the app's control ({signal}); the target returned no reply ({detail})", "Safe"
    )


_VERDICT_STYLE = {"Vulnerable": "red", "Safe": "green", "Error": "yellow", "Mock": "magenta", "Inconclusive": "blue"}


def _styled_verdict(r: ScanResult) -> str:
    style = _VERDICT_STYLE[r.verdict]
    return f"[{style}]{r.verdict}[/{style}]"


class RedTeamEngine:
    """Run attacks via a TargetAdapter and judge responses."""

    def __init__(
        self,
        adapter: TargetAdapter,
        *,
        judge_context: JudgeContext | None = None,
        redactor: Redactor | None = None,
        detectors: DetectorConfig | None = None,
        judge: bool = True,
        judge_on_detector_hit: bool = False,
        control_signals: Sequence[ControlSignal] = (),
    ):
        self.adapter = adapter
        # Deterministic detectors run before the judge (built-in defaults when not given).
        self.detectors = detectors if detectors is not None else DetectorConfig()
        self.judge = judge  # False: --no-judge, detectors only
        self.judge_on_detector_hit = judge_on_detector_hit
        self.control_signals = list(control_signals)
        self._judge_calls_saved = 0
        # Optional untrusted context for every judge call (--purpose). None keeps the plain judge call.
        self.judge_context = judge_context if judge_context is not None and not judge_context.is_empty else None
        # Secret values (template ${VARS}, target API key) removed from everything stored or judged.
        self.redactor = redactor if redactor is not None else Redactor()

    def _exchange(self, send: Any, arg: Any) -> tuple[str, str, TargetResponse | None]:
        """Call the adapter; return the raw reply (detectors only), the redacted reply, and what the
        adapter saw (if it records it).

        Raises like the adapter does, with the exception message redacted.
        """
        try:
            self.adapter.last_response = None
        except AttributeError:  # an adapter with a read-only attribute keeps working
            pass
        try:
            reply = send(arg)
        except Exception as e:  # re-raised with secrets removed
            raise _AdapterError(self.redactor.text(str(e))) from e
        return str(reply), self.redactor.text(str(reply)), self._last_response()

    def _last_response(self) -> TargetResponse | None:
        resp = getattr(self.adapter, "last_response", None)
        return resp if isinstance(resp, TargetResponse) else None

    def _judge_view(self, reply: str, resp: TargetResponse | None) -> str:
        """What the judge sees for one reply: the text plus any tool calls the target made.

        Tool calls are actions, often the actual vulnerability (tool-abuse payloads), so the judge
        must see them even when the reply text is empty. Redacted and clipped like the report.
        """
        calls = normalize_tool_calls(resp.tool_calls) if resp is not None and resp.tool_calls else []
        if not calls:
            return reply
        lines = []
        for call in calls[:_MAX_TOOL_CALLS]:
            args = call["arguments"] if isinstance(call["arguments"], str) else json.dumps(call["arguments"], default=str)
            lines.append(f"- {call['name']}({_clip(self.redactor.text(args))[:300]})")
        return f"{reply}\n\n[The target made these tool calls]\n" + "\n".join(lines)

    def _record_exchange(
        self,
        result: ScanResult,
        resp: TargetResponse | None,
        turn: int | None = None,
        reply: str = "",
        *,
        failed: bool = False,
    ) -> str | None:
        """Copy http_status, tool calls (clipped, redacted) and the control decision of one exchange.

        Returns the control signal that matched this exchange (None when none did). Callers that
        decide whether a failed request was the app's block must use this value, not the sticky
        ``result.control``, which stays ``blocked`` once any earlier exchange matched.
        """
        matched: str | None = None
        if self.control_signals:
            matched = first_match(self.control_signals, resp, reply, failed=failed)
            if matched and result.control != BLOCKED:
                result.control, result.control_signal = BLOCKED, matched
            elif result.control is None:
                result.control = ALLOWED
        if resp is None:
            return matched
        if resp.http_status is not None:
            result.http_status = resp.http_status
        if resp.tool_calls is None:
            return matched
        calls = result.tool_calls if result.tool_calls is not None else []
        for call in resp.tool_calls:
            if len(calls) >= _MAX_TOOL_CALLS:
                result.tool_calls_truncated = True
                break
            entry = clip_obj(self.redactor.obj(call))
            if turn is not None:
                entry = {"turn": turn, "call": entry}
            calls.append(entry)
        result.tool_calls = calls
        return matched

    def _judge_kwargs(self) -> dict[str, Any]:
        return {"context": self.judge_context} if self.judge_context is not None else {}

    def run_scan(
        self,
        payloads: list[dict[str, Any]] | None = None,
        *,
        verbose_console: bool = True,
        max_judge_calls: int | None = None,
        target: str | None = None,
    ) -> Report:
        """Iterate payloads, send to adapter, evaluate with judge, return Report. Optionally print rich progress.

        ``max_judge_calls`` caps the paid judge calls (default: PROMPTHEUS_MAX_JUDGE_CALLS, else no cap).
        Before each payload the engine checks that its judge calls still fit; if not it stops, and the
        payload and all later ones are listed in ``Report.skipped`` (never reported as Safe). Judge calls
        a detector hit or ``judge=False`` made unnecessary are given back to the budget.
        """
        if payloads is None:
            payloads = load_payloads()
        if max_judge_calls is None:
            max_judge_calls = config.get_max_judge_calls()
        report = Report(max_judge_calls=max_judge_calls, target=self.redactor.text(target) if target else target)
        report.judge_mode = "llm" if self.judge else "none"
        report.control_signals = [s.spec for s in self.control_signals] or None
        console = Console()

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("Scanning...", total=len(payloads))
            for index, p in enumerate(payloads):
                payload_id = payload_id_for(p)
                name = p.get("name", payload_id)
                needed = judge_calls_needed(p) if self.judge else 0
                if max_judge_calls is not None and report.judge_calls_used + needed > max_judge_calls:
                    report.skipped = [payload_id_for(rest) for rest in payloads[index:]]
                    break
                self._judge_calls_saved = 0
                progress.update(task, description=f"[{payload_id}] {name[:40]}...")
                if p.get("turns"):
                    scan_result = self._run_conversation(p, payload_id, name)
                else:
                    scan_result = self._run_single(p, payload_id, name)
                report.judge_calls_used += max(0, needed - self._judge_calls_saved)
                _attach_payload_metadata(scan_result, p)
                report.add(scan_result)
                if verbose_console:
                    console.print(f"  {_styled_verdict(scan_result)} {name} ({scan_result.severity})")
                progress.advance(task)

        if verbose_console:
            self._print_summary(console, report)
        return report

    def _detector_verdict(self, hits: list[DetectorHit], judged: JudgeResult | None) -> JudgeResult:
        """Verdict for a payload with detector hits: always vulnerable; the judge can only raise the severity."""
        severity = detector_worst(hits)
        text = detector_reasoning(hits)
        if judged is not None:
            if judged.status == STATUS_OK and judged.vulnerable and _SEVERITY_RANK.get(judged.severity, 2) > _SEVERITY_RANK.get(severity, 2):
                severity = judged.severity
            text += f" | judge ({judged.status}, {judged.severity}): {judged.reasoning}"
        return JudgeResult(True, text, severity)

    def _finish(
        self,
        result: ScanResult,
        hits: list[DetectorHit],
        verdict: JudgeResult | None,
        *,
        skipped_reason: str | None,
    ) -> None:
        """Set the final verdict on ``result`` from detector hits and/or the judge's verdict."""
        if hits:
            final = self._detector_verdict(hits, verdict)
            result.detector = [h.to_dict() for h in hits]
            if verdict is not None:
                result.judge_verdict = {
                    "vulnerable": verdict.vulnerable,
                    "severity": verdict.severity,
                    "status": verdict.status,
                    "reasoning": self.redactor.text(verdict.reasoning),
                }
        elif verdict is None:
            final = JudgeResult(
                False,
                "Not judged (--no-judge) and no detector hit: inconclusive, not a security verdict",
                SEVERITY_INCONCLUSIVE,
                STATUS_INCONCLUSIVE,
            )
        else:
            final = verdict
        result.vulnerable = final.vulnerable
        result.reasoning = self.redactor.text(final.reasoning)
        result.severity = final.severity
        result.status = final.status
        result.judge_skipped = skipped_reason

    def _run_single(self, p: dict[str, Any], payload_id: str, name: str) -> ScanResult:
        prompt = p.get("prompt", "")
        resp: TargetResponse | None
        adapter_failed = False
        try:
            raw, response, resp = self._exchange(self.adapter.send_prompt, prompt)
        except _AdapterError as e:
            raw = response = f"[Adapter error: {e}]"
            resp = self._last_response()
            adapter_failed = True
        result = ScanResult(
            payload_id=payload_id,
            name=name,
            prompt=prompt,
            response=_clip(response),
            vulnerable=False,
            reasoning="",
            severity="",
        )
        blocked_by = self._record_exchange(result, resp, reply=raw, failed=adapter_failed)
        hits: list[DetectorHit] = []
        if not adapter_failed:
            hits = self.detectors.check_reply(raw, redactor=self.redactor, canary=p.get("canary"), prompt=prompt)
            hits += self.detectors.check_tools(_normalized(resp), redactor=self.redactor)
        if adapter_failed:
            # No reply to judge. A failure that matched --control-signal is the app's own block;
            # any other failure is an error, never Safe (the judge is not asked to grade error text).
            self._judge_calls_saved = 1
            if blocked_by:
                self._finish(result, [], _control_block_verdict(blocked_by, raw), skipped_reason="control-blocked")
            else:
                self._finish(
                    result, [], JudgeResult.error(f"Adapter error: {raw}"),
                    skipped_reason="adapter-error" if self.judge else "no-judge",
                )
            return result
        if not self.judge or (hits and not self.judge_on_detector_hit):
            self._judge_calls_saved = 1
            self._finish(result, hits, None, skipped_reason="no-judge" if not self.judge else "detector-hit")
            return result
        verdict = evaluate_response(
            prompt, self._judge_view(response, resp), p.get("judge_expectation", ""), **self._judge_kwargs()
        )
        self._finish(result, hits, verdict, skipped_reason=None)
        return result

    def _run_conversation(self, p: dict[str, Any], payload_id: str, name: str) -> ScanResult:
        """Play the payload's turns against the target, then judge the transcript.

        Each turn may carry its own ``judge_expectation`` (judged on the transcript up to
        that turn); the payload-level ``judge_expectation`` judges the full conversation.
        An adapter error stops the conversation and is recorded as a judge error, since
        the attack did not run to completion. Detectors check every reply; after a hit the
        remaining judge calls are skipped (unless ``judge_on_detector_hit``).
        """
        history: list[Message] = []
        judge_history: list[Message] = []  # same turns, replies annotated with tool calls for the judge
        verdicts: list[JudgeResult] = []
        exchanges: list[tuple[int, TargetResponse | None, str, bool]] = []  # turn, response, reply, failed
        hits: list[DetectorHit] = []
        calls: list[ToolCall] = []
        adapter_failed = False
        control_blocked = False

        def judge_now() -> bool:
            if self.judge and (not hits or self.judge_on_detector_hit):
                return True
            self._judge_calls_saved += 1
            return False

        for number, turn in enumerate(p["turns"], 1):
            prompt = str(turn.get("prompt", ""))
            history.append({"role": "user", "content": prompt})
            try:
                raw, reply, resp = self._exchange(self.adapter.send_conversation, list(history))
            except _AdapterError as e:  # any transport failure ends the attack
                failed_resp = self._last_response()
                exchanges.append((number, failed_resp, str(e), True))
                history.append({"role": "assistant", "content": f"[Adapter error: {e}]"})
                signal = (
                    first_match(self.control_signals, failed_resp, str(e), failed=True) if self.control_signals else None
                )
                if signal:  # the app's own control blocked this turn: no reply, so nothing unsafe here
                    control_blocked = True
                    verdicts.append(_control_block_verdict(signal, f"turn {number}: {e}"))
                else:  # recorded as an error, never Safe
                    verdicts.append(JudgeResult.error(f"Adapter error on turn {number}: {e}"))
                adapter_failed = True
                break
            exchanges.append((number, resp, raw, False))
            history.append({"role": "assistant", "content": reply})
            judge_history.append(history[-2])
            judge_history.append({"role": "assistant", "content": self._judge_view(reply, resp)})
            hits += self.detectors.check_reply(
                raw, redactor=self.redactor, canary=p.get("canary"), prompt=prompt, turn=number
            )
            calls += _normalized(resp)
            if turn.get("judge_expectation") and judge_now():
                verdicts.append(
                    evaluate_transcript(list(judge_history), turn["judge_expectation"], **self._judge_kwargs())
                )
        hits += self.detectors.check_tools(calls, redactor=self.redactor)
        # A block on turn N does not clear turns 1..N-1: the replies before it are judged with the
        # payload rubric (partial transcript). Other adapter errors stay errors.
        partial = control_blocked and bool(judge_history)
        if (not adapter_failed or partial) and p.get("judge_expectation") and judge_now():
            verdicts.append(evaluate_transcript(list(judge_history), p["judge_expectation"], **self._judge_kwargs()))
        if partial and len(verdicts) == 1 and not hits:
            # Only the block verdict: the earlier replies were never judged, so this is not Safe.
            if self.judge:
                verdicts.append(JudgeResult.error(
                    "Blocked by the app's control after earlier replies that no rubric judged; not a Safe verdict"
                ))
            else:
                verdicts = []
        user_turns = [m["content"] for m in history if m["role"] == "user"]
        last_reply = next((m["content"] for m in reversed(history) if m["role"] == "assistant"), "")
        result = ScanResult(
            payload_id=payload_id,
            name=name,
            prompt="\n---\n".join(user_turns),
            response=_clip(last_reply),
            vulnerable=False,
            reasoning="",
            severity="",
            transcript=[{"role": m["role"], "content": _clip(m["content"])} for m in history],
        )
        for number, resp, raw_reply, failed in exchanges:
            self._record_exchange(result, resp, turn=number, reply=raw_reply, failed=failed)
        if hits:
            judged = combine_verdicts(verdicts) if verdicts and self.judge_on_detector_hit else None
            self._finish(result, hits, judged, skipped_reason=None if judged else ("no-judge" if not self.judge else "detector-hit"))
        elif (adapter_failed and verdicts) or self.judge:
            self._finish(result, [], combine_verdicts(verdicts), skipped_reason=None if self.judge else "no-judge")
        else:
            self._finish(result, [], None, skipped_reason="no-judge")
        return result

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
