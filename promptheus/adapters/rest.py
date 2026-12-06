"""REST API adapter: POST prompt to a target URL and return reply text."""

from typing import Any

import httpx

from .base import Message, TargetAdapter


class RestAPITarget(TargetAdapter):
    """HTTP target: send_prompt POSTs to target_url and parses reply from response body.

    Multi-turn payloads post the latest user message under ``json_key_prompt``. When
    ``json_key_messages`` is set, the full history (OpenAI-style ``role``/``content``
    list) is added under that key so stateless endpoints see earlier turns.
    """

    def __init__(
        self,
        target_url: str,
        *,
        timeout: float = 30.0,
        json_key_prompt: str = "prompt",
        json_key_reply: str = "reply",
        json_key_messages: str | None = None,
    ):
        self._url = target_url.rstrip("/")
        self._timeout = timeout
        self._key_prompt = json_key_prompt
        self._key_reply = json_key_reply
        self._key_messages = json_key_messages

    def send_prompt(self, prompt: str) -> str:
        return self._post({self._key_prompt: prompt})

    def send_conversation(self, messages: list[Message]) -> str:
        if not messages or messages[-1]["role"] != "user":
            raise ValueError("send_conversation needs a history ending with a user message")
        body: dict[str, Any] = {self._key_prompt: messages[-1]["content"]}
        if self._key_messages:
            body[self._key_messages] = [dict(m) for m in messages]
        return self._post(body)

    def _post(self, body: dict[str, Any]) -> str:
        with httpx.Client(timeout=self._timeout) as client:
            resp = client.post(self._url, json=body)
            resp.raise_for_status()
            data = resp.json()
            if isinstance(data, str):
                return data
            reply = data.get(self._key_reply) or data.get("response") or data.get("content") or data.get("text")
            if reply is None:
                return str(data)
            return str(reply)
