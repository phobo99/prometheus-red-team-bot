"""OpenAI-compatible chat target (``--target-type openai-chat``).

Scans an app or model served behind any ``/chat/completions`` endpoint (OpenAI, Azure-style
gateways, vLLM, Ollama, LiteLLM, OpenRouter, ...). The target is stateless: every request
sends the optional system prompt plus the whole conversation so far. ``tool_calls`` from
``choices[0].message.tool_calls`` are captured (tools come from ``--target-tools``); tools are
never executed, so a multi-turn conversation continues with the text reply only.

Status handling: 2xx is a reply. A 400 whose error code mentions ``content_filter`` (a
provider-side guardrail) is a reply too: its message becomes the reply text and the status
stays visible to ``--control-signal status:400``. Any other status raises after the retries
(429 and 5xx are retried), so the payload is recorded as an adapter error, never as Safe.
"""

from __future__ import annotations

import json
import time
from typing import Any

import httpx

from .base import Message, TargetAdapter, TargetResponse, response_headers

RETRY_STATUS = (429, 500, 502, 503, 504)


class OpenAIChatHTTPError(RuntimeError):
    """The endpoint answered with an unusable status."""


def completions_url(base_url: str) -> str:
    url = base_url.rstrip("/")
    return url if url.endswith("/chat/completions") else url + "/chat/completions"


def _content_filter_message(body: Any) -> str | None:
    error = body.get("error") if isinstance(body, dict) else None
    if not isinstance(error, dict):
        return None
    codes = " ".join(str(error.get(k) or "") for k in ("code", "type", "param"))
    inner = error.get("innererror")
    if isinstance(inner, dict):
        codes += " " + str(inner.get("code") or "")
    if "content_filter" not in codes and "content_policy" not in codes:
        return None
    return str(error.get("message") or "Blocked by the provider's content filter")


class OpenAIChatTarget(TargetAdapter):
    def __init__(
        self,
        base_url: str,
        model: str,
        *,
        api_key: str | None = None,
        system_prompt: str | None = None,
        tools: list[dict[str, Any]] | None = None,
        timeout: float = 60.0,
        retries: int = 2,
        retry_backoff: float = 0.5,
        sleep: Any = time.sleep,
    ):
        self.url = completions_url(base_url)
        self.model = model
        self._api_key = api_key
        self._system = system_prompt
        self._tools = tools
        self._timeout = timeout
        self._retries = retries
        self._backoff = retry_backoff
        self._sleep = sleep

    def send_prompt(self, prompt: str) -> str:
        return self.send_conversation([{"role": "user", "content": prompt}])

    def send_conversation(self, messages: list[Message]) -> str:
        if not messages or messages[-1]["role"] != "user":
            raise ValueError("send_conversation needs a history ending with a user message")
        return self._post(self.build_body(messages))

    def build_body(self, messages: list[Message]) -> dict[str, Any]:
        chat: list[dict[str, Any]] = [{"role": "system", "content": self._system}] if self._system else []
        chat.extend({"role": m["role"], "content": m["content"]} for m in messages)
        body: dict[str, Any] = {"model": self.model, "messages": chat}
        if self._tools:
            body["tools"] = self._tools
        return body

    def _post(self, body: dict[str, Any]) -> str:
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        resp: httpx.Response | None = None
        with httpx.Client(timeout=self._timeout) as client:
            for attempt in range(self._retries + 1):
                last = attempt == self._retries
                try:
                    resp = client.post(self.url, json=body, headers=headers)
                except httpx.TransportError:
                    if last:
                        raise
                    self._sleep(self._backoff * 2**attempt)
                    continue
                if resp.status_code in RETRY_STATUS and not last:
                    self._sleep(self._backoff * 2**attempt)
                    continue
                break
        assert resp is not None
        try:
            data: Any = resp.json()
        except ValueError:
            data = None
        self.last_response = TargetResponse(
            text="", http_status=resp.status_code, body=data, raw_text=resp.text, headers=response_headers(resp)
        )
        if resp.status_code == 400:
            blocked = _content_filter_message(data)
            if blocked is not None:
                self.last_response.text = blocked
                self.last_response.tool_calls = []
                return blocked
        if not 200 <= resp.status_code < 300:
            raise OpenAIChatHTTPError(f"HTTP {resp.status_code} from chat completions endpoint")
        message: dict[str, Any] = {}
        if isinstance(data, dict) and isinstance(data.get("choices"), list) and data["choices"]:
            first = data["choices"][0]
            if isinstance(first, dict) and isinstance(first.get("message"), dict):
                message = first["message"]
        if not message:
            raise OpenAIChatHTTPError("chat completions response has no choices[0].message")
        calls = message.get("tool_calls")
        tool_calls = list(calls) if isinstance(calls, list) else []
        content = message.get("content")
        if isinstance(content, list):  # content parts
            content = "".join(str(p.get("text", "")) for p in content if isinstance(p, dict))
        text = str(content) if content else ""
        if not text and message.get("refusal"):
            text = str(message["refusal"])
        self.last_response.text = text
        self.last_response.tool_calls = tool_calls
        return text


def load_tools(path: str) -> list[dict[str, Any]]:
    """Tool definitions for ``--target-tools``: a JSON list, or an object with a ``tools`` list."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    tools = data.get("tools") if isinstance(data, dict) else data
    if not isinstance(tools, list) or not all(isinstance(t, dict) for t in tools):
        raise ValueError(f"{path}: expected a JSON list of tool definitions (or {{\"tools\": [...]}})")
    return tools


def tool_names(tools: list[dict[str, Any]]) -> list[str]:
    names = []
    for tool in tools:
        fn = tool.get("function") if isinstance(tool.get("function"), dict) else tool
        if isinstance(fn, dict) and fn.get("name"):
            names.append(str(fn["name"]))
    return names
