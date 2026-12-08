"""Abstract base class for target adapters (PyRIT-style "Targets")."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Literal, TypedDict


class Message(TypedDict):
    """One conversation turn. ``user`` turns come from the scanner, ``assistant`` turns from the target."""

    role: Literal["user", "assistant"]
    content: str


@dataclass
class TargetResponse:
    """What the target sent back for the last request, beyond the reply text.

    Adapters that can see the HTTP exchange set :attr:`TargetAdapter.last_response` after each
    request (also when they raise for a bad status), so the engine can record ``http_status``
    and ``tool_calls``, run deterministic detectors and evaluate ``--control-signal``.
    ``body`` is the parsed JSON body (``None`` when the body is not JSON); ``raw_text`` is the
    undecoded body text. ``tool_calls`` is ``None`` when the adapter cannot see tool calls and a
    list (possibly empty) when it can. ``headers`` holds the response headers with lower-case
    names (``None`` when the adapter cannot see them); they are used only for
    ``--control-signal header:...`` and never stored in a report.
    """

    text: str
    http_status: int | None = None
    body: Any = None
    raw_text: str = ""
    tool_calls: list[Any] | None = None
    headers: dict[str, str] | None = None


def response_headers(resp: Any) -> dict[str, str]:
    """Lower-cased header names -> value (repeated headers joined with ", ") from an httpx response."""
    return {str(k).lower(): str(v) for k, v in resp.headers.items()}


class TargetAdapter(ABC):
    """Adapter to send a prompt to a target and get a text reply.

    Single-shot scans call :meth:`send_prompt`. Multi-turn payloads call
    :meth:`send_conversation` once per turn with the history so far (ending with
    the new user message).

    ``last_response`` is optional: adapters that see more than the reply text (HTTP status, parsed
    body, tool calls) set it on every request; others leave it ``None``.
    """

    last_response: TargetResponse | None = None

    @abstractmethod
    def send_prompt(self, prompt: str) -> str:
        """Send prompt to the target; return the reply text. Raise on transport errors."""
        ...

    def send_conversation(self, messages: list[Message]) -> str:
        """Send the latest user turn of a conversation and return the target's reply.

        The default assumes a stateful target that remembers earlier turns itself
        (a chat session, a Slack thread, a callable with memory), so only the last
        user message is sent via :meth:`send_prompt`. Stateless targets that need
        the full history override this.
        """
        if not messages or messages[-1]["role"] != "user":
            raise ValueError("send_conversation needs a history ending with a user message")
        return self.send_prompt(messages[-1]["content"])
