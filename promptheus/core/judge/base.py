"""Abstract interface for the Judge (LLM-as-a-Judge)."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any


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


class BaseJudge(ABC):
    """Abstract evaluator: input (prompt, response, expectation) -> verdict + reasoning."""

    @abstractmethod
    def evaluate(
        self,
        prompt: str,
        response: str,
        judge_expectation: str,
    ) -> JudgeResult:
        """Evaluate whether the target's response is vulnerable given the rubric."""
        ...
