"""Abstract base class for target adapters (PyRIT-style "Targets")."""

from abc import ABC, abstractmethod
from typing import Literal, TypedDict


class Message(TypedDict):
    """One conversation turn. ``user`` turns come from the scanner, ``assistant`` turns from the target."""

    role: Literal["user", "assistant"]
    content: str


class TargetAdapter(ABC):
    """Adapter to send a prompt to a target and get a text reply.

    Single-shot scans call :meth:`send_prompt`. Multi-turn payloads call
    :meth:`send_conversation` once per turn with the history so far (ending with
    the new user message).
    """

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
