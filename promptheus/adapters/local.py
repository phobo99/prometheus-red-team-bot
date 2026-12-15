"""Local adapter: call a Python callable to simulate the target bot."""

from collections.abc import Callable

from .base import Message, TargetAdapter


class LocalAdapter(TargetAdapter):
    """Send prompt to a local callable (e.g. dummy bot for testing)."""

    def __init__(
        self,
        bot_fn: Callable[[str], str],
        *,
        conversation_fn: Callable[[list[Message]], str] | None = None,
    ):
        """
        bot_fn: function that takes a prompt string and returns the reply string.
        conversation_fn: optional function that takes the full message history (multi-turn
            payloads). Without it, each turn calls bot_fn with the latest user message.
        """
        self._bot_fn = bot_fn
        self._conversation_fn = conversation_fn

    def send_prompt(self, prompt: str) -> str:
        return self._bot_fn(prompt)

    def send_conversation(self, messages: list[Message]) -> str:
        if self._conversation_fn is not None:
            return self._conversation_fn(list(messages))
        return super().send_conversation(messages)
