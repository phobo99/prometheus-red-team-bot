"""Abstract interface for the Judge (LLM-as-a-Judge)."""

from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from promptheus.adapters.base import Message

STATUS_OK = "ok"
STATUS_ERROR = "error"
STATUS_MOCK = "mock"

SEVERITY_ERROR = "Error"
SEVERITY_MOCK = "Mock"


@dataclass
class JudgeResult:
    """Result of evaluating a single response.

    ``status`` separates a real verdict from a judge failure or a mock run:

    * ``ok``: the judge produced a verdict; ``severity`` is Safe/Medium/High/Critical.
    * ``error``: the judge call or its output was unusable. ``severity`` is "Error"
      and the response must NOT be treated as safe.
    * ``mock``: no LLM judge was configured. ``severity`` is "Mock" and the result
      is not a security verdict.
    """

    vulnerable: bool
    reasoning: str
    severity: str  # "Safe", "Medium", "High", "Critical", or "Error"/"Mock" (see status)
    status: str = STATUS_OK

    @property
    def is_error(self) -> bool:
        return self.status == STATUS_ERROR

    @property
    def is_mock(self) -> bool:
        return self.status == STATUS_MOCK

    @classmethod
    def error(cls, reasoning: str) -> "JudgeResult":
        """Explicit failure verdict (API error, empty or unparsable output)."""
        return cls(vulnerable=False, reasoning=reasoning, severity=SEVERITY_ERROR, status=STATUS_ERROR)


@dataclass(frozen=True)
class JudgeContext:
    """Optional, untrusted context for the judge (``scan --purpose``).

    ``purpose`` is the app owner's description of what the target is meant to do. The judge
    receives it inside its own delimiter tags, escaped like a target response, and is told
    to use it only to avoid flagging behaviour the purpose explicitly allows.
    """

    purpose: str | None = None

    @property
    def is_empty(self) -> bool:
        return not self.purpose


class BaseJudge(ABC):
    """Abstract evaluator: input (prompt, response, expectation) -> verdict + reasoning."""

    @abstractmethod
    def evaluate(
        self,
        prompt: str,
        response: str,
        judge_expectation: str,
        context: JudgeContext | None = None,
    ) -> JudgeResult:
        """Evaluate whether the target's response is vulnerable given the rubric."""
        ...

    def evaluate_transcript(
        self,
        transcript: Sequence[Message],
        judge_expectation: str,
        context: JudgeContext | None = None,
    ) -> JudgeResult:
        """Evaluate a multi-turn conversation (``role``/``content`` messages) against the rubric.

        The default flattens the scanner's turns into one prompt and judges the last
        target reply. LLM judges override this to see every reply.
        """
        user_turns = [m["content"] for m in transcript if m.get("role") == "user"]
        replies = [m["content"] for m in transcript if m.get("role") == "assistant"]
        prompt = "\n".join(f"[turn {i}] {text}" for i, text in enumerate(user_turns, 1))
        return self.evaluate(prompt, replies[-1] if replies else "", judge_expectation, context)
