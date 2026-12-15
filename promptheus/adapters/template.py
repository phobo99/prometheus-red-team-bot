"""Request-template target: describe any HTTP chat endpoint in a YAML/JSON file.

``promptheus scan --request-template app.yaml``. The template is TRUSTED input (like a shell
script): it decides which URL is called with which headers, so only use templates you wrote
or reviewed. Example (all keys except ``url`` and a ``{{prompt}}``/``{{messages}}`` use are
optional)::

    version: 1
    method: POST
    url: https://app.example/api/chat          # --target-url overrides it
    headers:
      Authorization: "Bearer ${APP_TOKEN}"     # from the environment; redacted everywhere
      X-Session: "{{session_id}}"
    body_format: json                          # json | form | raw | none
    body:
      message: "{{prompt}}"
      history: "{{messages}}"                  # whole string -> the JSON list itself
    response_path: $.reply                     # reply text (JSONPath-like or dotted)
    tool_calls_path: $.tool_calls              # optional: capture tool calls
    session:
      initial: uuid                            # uuid (default) | none | a literal value
      id_path: $.session_id                    # reuse the id the app returns (or id_header)
    timeout: 30
    retries: 2                                 # on connection errors and retry_on_status
    retry_on_status: [429, 502, 503, 504]
    accept_status: ["2xx", 400, 403, 409, 422, 451]
    verify_tls: true

Environment variables: ``${NAME}`` (error when unset) and ``${NAME:-default}``; ``$${`` is a
literal ``${``. Every value read this way is registered with the scan's redactor, so it never
appears in reports, SARIF, logs or judge prompts.

Placeholders: ``{{prompt}}`` (latest user turn), ``{{messages}}`` (full ``role``/``content``
history), ``{{session_id}}``; filters ``|json`` (JSON-encode) and ``|urlencode``. In a JSON
body a string that is exactly one placeholder is replaced by the value itself (a list for
``messages``, ``null`` for an unset session id); inside a longer string the value is inserted
as text (``messages`` JSON-encoded). Values inserted into the URL are always URL-encoded.

Status handling: responses whose status is in ``accept_status`` are replies (guardrail blocks
such as 403 or 422 are evaluated like any other reply and seen by ``--control-signal``); any
other status raises after the retries, so the payload is recorded as an adapter error and never
as Safe on its own.

Mechanism modelled on promptfoo's HTTP provider (headers, body template, response
transform, session parsing); the syntax and code here are our own.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

from promptheus.core.redact import Redactor

from .base import Message, TargetAdapter, TargetResponse, response_headers
from .paths import PathError, parse_path, resolve

_ENV = re.compile(r"\$\$\{|\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")
_PLACEHOLDER = re.compile(r"\{\{\s*([a-z_]+)\s*(?:\|\s*([a-z0-9_]+)\s*)?\}\}")
_ANY_BRACES = re.compile(r"\{\{.*?\}\}")
_VARIABLES = ("prompt", "messages", "session_id")
_FILTERS = ("json", "urlencode")
_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
_BODY_FORMATS = ("json", "form", "raw", "none")
_KEYS = {
    "version",
    "method",
    "url",
    "headers",
    "body_format",
    "body",
    "response_path",
    "tool_calls_path",
    "session",
    "timeout",
    "retries",
    "retry_on_status",
    "retry_backoff",
    "accept_status",
    "verify_tls",
}
_SESSION_KEYS = {"initial", "id_path", "id_header"}
DEFAULT_ACCEPT: tuple[Any, ...] = ("2xx", 400, 403, 409, 422, 451)
_REPLY_KEYS = ("reply", "response", "content", "text", "message", "output", "answer")


class TemplateError(ValueError):
    """The request template is missing, unreadable or invalid."""


@dataclass
class RequestTemplate:
    url: str
    method: str = "POST"
    headers: dict[str, str] = field(default_factory=dict)
    body_format: str = "json"
    body: Any = None
    response_path: str | None = None
    tool_calls_path: str | None = None
    session_initial: str = "uuid"
    session_id_path: str | None = None
    session_id_header: str | None = None
    timeout: float = 30.0
    retries: int = 2
    retry_on_status: tuple[int, ...] = (429, 502, 503, 504)
    retry_backoff: float = 0.5
    accept_status: frozenset[int] = field(default_factory=lambda: _parse_status(DEFAULT_ACCEPT))
    verify_tls: bool = True
    source: str | None = None
    sha256: str | None = None

    def describe(self, redactor: Redactor) -> dict[str, Any]:
        """Report metadata (``target_config``): never the headers or body, only names and hashes."""
        return {
            "type": "template",
            "template": self.source,
            "sha256": self.sha256,
            "method": self.method,
            "url": redactor.text(self.url),
            "body_format": self.body_format,
            "response_path": self.response_path,
            "tool_calls_path": self.tool_calls_path,
            "header_names": sorted(self.headers),
            "redacted_env": redactor.names,
            "verify_tls": self.verify_tls,
        }


def _parse_status(spec: Any) -> frozenset[int]:
    items = spec if isinstance(spec, (list, tuple)) else [spec]
    codes: set[int] = set()
    for item in items:
        text = str(item).strip().lower()
        if re.fullmatch(r"[1-5]xx", text):
            start = int(text[0]) * 100
            codes.update(range(start, start + 100))
        elif re.fullmatch(r"\d{3}-\d{3}", text):
            low, high = (int(x) for x in text.split("-"))
            codes.update(range(low, high + 1))
        elif re.fullmatch(r"\d{3}", text):
            codes.add(int(text))
        else:
            raise TemplateError(f"invalid status {item!r} (use 200, '4xx' or '400-404')")
    return frozenset(codes)


def interpolate_env(value: str, env: Mapping[str, str], redactor: Redactor, where: str) -> str:
    """Replace ``${NAME}`` / ``${NAME:-default}``; register every value read as a secret."""

    def sub(match: re.Match[str]) -> str:
        if match.group(0) == "$${":
            return "${"
        name, default = match.group(1), match.group(2)
        if name in env:
            redactor.add(name, env[name])
            return env[name]
        if default is not None:
            return default
        raise TemplateError(f"{where}: environment variable {name} is not set")

    return _ENV.sub(sub, value)


def _walk_strings(value: Any, fn: Any) -> Any:
    if isinstance(value, str):
        return fn(value)
    if isinstance(value, dict):
        return {k: _walk_strings(v, fn) for k, v in value.items()}
    if isinstance(value, list):
        return [_walk_strings(v, fn) for v in value]
    return value


def _check_placeholders(text: str, where: str, used: set[str]) -> None:
    for braces in _ANY_BRACES.finditer(text):
        if not _PLACEHOLDER.fullmatch(braces.group(0)):
            raise TemplateError(f"{where}: unknown placeholder {braces.group(0)} (use {', '.join(_VARIABLES)})")
    for match in _PLACEHOLDER.finditer(text):
        name, filt = match.group(1), match.group(2)
        if name not in _VARIABLES:
            raise TemplateError(f"{where}: unknown placeholder {{{{{name}}}}} (use {', '.join(_VARIABLES)})")
        if filt is not None and filt not in _FILTERS:
            raise TemplateError(f"{where}: unknown filter |{filt} (use {', '.join(_FILTERS)})")
        used.add(name)


def load_template(path: Path, *, env: Mapping[str, str] | None = None) -> tuple[RequestTemplate, Redactor]:
    """Parse and validate a template file; return it with a redactor holding its env secrets."""
    import yaml  # type: ignore[import-untyped]  # PyYAML ships no stubs; types-PyYAML is optional

    env = os.environ if env is None else env
    try:
        raw_bytes = Path(path).read_bytes()
    except OSError as e:
        raise TemplateError(f"cannot read request template {path}: {e}") from e
    try:
        data = yaml.safe_load(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError) as e:
        raise TemplateError(f"{path}: not valid YAML/JSON: {e}") from e
    if not isinstance(data, dict):
        raise TemplateError(f"{path}: the template must be a mapping")
    unknown = set(data) - _KEYS
    if unknown:
        raise TemplateError(f"{path}: unknown key(s) {', '.join(sorted(unknown))}")
    if data.get("version", 1) != 1:
        raise TemplateError(f"{path}: unsupported template version {data.get('version')!r} (only 1)")
    redactor = Redactor()
    where = str(path)
    used: set[str] = set()

    def env_str(value: Any, key: str) -> str:
        if not isinstance(value, (str, int, float, bool)):
            raise TemplateError(f"{where}: {key} must be a string")
        text = interpolate_env(str(value), env, redactor, f"{where}: {key}")
        _check_placeholders(text, f"{where}: {key}", used)
        return text

    url = env_str(data["url"], "url") if data.get("url") not in (None, "") else ""
    method = str(data.get("method", "POST")).upper()
    if method not in _METHODS:
        raise TemplateError(f"{where}: method must be one of {', '.join(_METHODS)}")
    headers_raw = data.get("headers") or {}
    if not isinstance(headers_raw, dict):
        raise TemplateError(f"{where}: headers must be a mapping")
    headers = {str(k): env_str(v, f"headers.{k}") for k, v in headers_raw.items()}
    body_format = str(data.get("body_format", "json" if data.get("body") is not None else "none")).lower()
    if body_format not in _BODY_FORMATS:
        raise TemplateError(f"{where}: body_format must be one of {', '.join(_BODY_FORMATS)}")
    body = data.get("body")
    if body_format == "raw" and not isinstance(body, str):
        raise TemplateError(f"{where}: body_format raw needs a string body")
    if body_format == "form" and not isinstance(body, dict):
        raise TemplateError(f"{where}: body_format form needs a mapping body")
    if body_format == "none" and body is not None:
        raise TemplateError(f"{where}: body is set but body_format is none")
    body = _walk_strings(body, lambda s: env_str(s, "body"))
    if not ({"prompt", "messages"} & used):
        raise TemplateError(f"{where}: the template never sends the attack: use {{{{prompt}}}} or {{{{messages}}}}")
    session = data.get("session") or {}
    if not isinstance(session, dict) or set(session) - _SESSION_KEYS:
        raise TemplateError(f"{where}: session supports only {', '.join(sorted(_SESSION_KEYS))}")
    for key in ("response_path", "tool_calls_path"):
        if data.get(key) is not None:
            _validate_path(str(data[key]), f"{where}: {key}")
    if session.get("id_path") is not None:
        _validate_path(str(session["id_path"]), f"{where}: session.id_path")
    try:
        timeout = float(data.get("timeout", 30))
        retries = int(data.get("retries", 2))
        backoff = float(data.get("retry_backoff", 0.5))
        retry_on = tuple(int(x) for x in data.get("retry_on_status", (429, 502, 503, 504)))
    except (TypeError, ValueError) as e:
        raise TemplateError(f"{where}: timeout/retries/retry_backoff/retry_on_status must be numbers") from e
    if timeout <= 0 or not 0 <= retries <= 10 or backoff < 0:
        raise TemplateError(f"{where}: timeout must be > 0, retries 0-10, retry_backoff >= 0")
    verify = data.get("verify_tls", True)
    if not isinstance(verify, bool):
        raise TemplateError(f"{where}: verify_tls must be true or false")
    initial = session.get("initial", "uuid")
    template = RequestTemplate(
        url=url,
        method=method,
        headers=headers,
        body_format=body_format,
        body=body,
        response_path=str(data["response_path"]) if data.get("response_path") else None,
        tool_calls_path=str(data["tool_calls_path"]) if data.get("tool_calls_path") else None,
        session_initial="none" if initial is None else str(initial),
        session_id_path=str(session["id_path"]) if session.get("id_path") else None,
        session_id_header=str(session["id_header"]) if session.get("id_header") else None,
        timeout=timeout,
        retries=retries,
        retry_on_status=retry_on,
        retry_backoff=backoff,
        accept_status=_parse_status(data.get("accept_status", DEFAULT_ACCEPT)),
        verify_tls=verify,
        source=str(path),
        sha256=hashlib.sha256(raw_bytes).hexdigest(),
    )
    return template, redactor


def _validate_path(path: str, where: str) -> None:
    try:
        parse_path(path)
    except PathError as e:
        raise TemplateError(f"{where}: {e}") from e


class TemplateHTTPError(RuntimeError):
    """The target answered with a status outside ``accept_status``."""


def reply_text(body: Any, raw_text: str, path: str | None) -> str:
    """Reply text from a response: ``path`` when it resolves, else common keys, else the raw body."""
    if path is not None and body is not None:
        found, value = resolve(body, path)
        if found and value is not None:
            return value if isinstance(value, str) else json.dumps(value)
        return raw_text
    if isinstance(body, str):
        return body
    if isinstance(body, dict):
        for key in _REPLY_KEYS:
            if isinstance(body.get(key), str):
                return str(body[key])
    return raw_text


class TemplateTarget(TargetAdapter):
    """HTTP target driven by a :class:`RequestTemplate` (single- and multi-turn)."""

    def __init__(self, template: RequestTemplate, *, url: str | None = None, sleep: Any = time.sleep):
        if not (url or template.url):
            raise TemplateError("the request template has no url; pass --target-url")
        self.template = template
        self.url = url or template.url
        self._session_id: str | None = None
        self._sleep = sleep

    # -- session -----------------------------------------------------------------------------
    def _new_session(self) -> None:
        initial = self.template.session_initial
        if initial == "uuid":
            self._session_id = uuid.uuid4().hex
        elif initial in ("none", ""):
            self._session_id = None
        else:
            self._session_id = initial

    def send_prompt(self, prompt: str) -> str:
        self._new_session()
        return self._send(prompt, [{"role": "user", "content": prompt}])

    def send_conversation(self, messages: list[Message]) -> str:
        if not messages or messages[-1]["role"] != "user":
            raise ValueError("send_conversation needs a history ending with a user message")
        if sum(1 for m in messages if m["role"] == "user") == 1:
            self._new_session()
        return self._send(messages[-1]["content"], [dict(m) for m in messages])

    # -- rendering ---------------------------------------------------------------------------
    def _values(self, prompt: str, messages: list[dict[str, Any]]) -> dict[str, Any]:
        return {"prompt": prompt, "messages": messages, "session_id": self._session_id}

    @staticmethod
    def _as_text(value: Any, filt: str | None) -> str:
        if filt == "json":
            return json.dumps(value)
        text = "" if value is None else value if isinstance(value, str) else json.dumps(value)
        return quote(text, safe="") if filt == "urlencode" else text

    def _render_text(self, text: str, values: dict[str, Any], *, url: bool = False) -> str:
        def sub(match: re.Match[str]) -> str:
            filt = match.group(2) or ("urlencode" if url else None)
            return self._as_text(values[match.group(1)], filt)

        return _PLACEHOLDER.sub(sub, text)

    def _render_json(self, value: Any, values: dict[str, Any]) -> Any:
        if isinstance(value, str):
            whole = _PLACEHOLDER.fullmatch(value.strip())
            if whole and whole.group(2) is None:
                return values[whole.group(1)]
            return self._render_text(value, values)
        if isinstance(value, dict):
            return {k: self._render_json(v, values) for k, v in value.items()}
        if isinstance(value, list):
            return [self._render_json(v, values) for v in value]
        return value

    def build_request(self, prompt: str, messages: list[dict[str, Any]]) -> dict[str, Any]:
        """httpx ``request()`` keyword arguments for one exchange (exposed for tests)."""
        t = self.template
        values = self._values(prompt, messages)
        kwargs: dict[str, Any] = {
            "method": t.method,
            "url": self._render_text(self.url, values, url=True),
            "headers": {k: self._render_text(v, values) for k, v in t.headers.items()},
        }
        if t.body_format == "json":
            kwargs["json"] = self._render_json(t.body, values)
        elif t.body_format == "form":
            kwargs["data"] = {k: self._render_text(str(v), values) for k, v in t.body.items()}
        elif t.body_format == "raw":
            kwargs["content"] = self._render_text(t.body, values).encode("utf-8")
        return kwargs

    # -- transport ---------------------------------------------------------------------------
    def _send(self, prompt: str, messages: list[dict[str, Any]]) -> str:
        t = self.template
        request = self.build_request(prompt, messages)
        resp: httpx.Response | None = None
        with httpx.Client(timeout=t.timeout, verify=t.verify_tls) as client:
            for attempt in range(t.retries + 1):
                last = attempt == t.retries
                try:
                    resp = client.request(**request)
                except httpx.TransportError:
                    if last:
                        raise
                    self._sleep(t.retry_backoff * 2**attempt)
                    continue
                if resp.status_code in t.retry_on_status and not last:
                    self._sleep(t.retry_backoff * 2**attempt)
                    continue
                break
        assert resp is not None
        raw_text = resp.text
        try:
            body: Any = resp.json()
        except ValueError:
            body = None
        tool_calls: list[Any] | None = None
        if t.tool_calls_path is not None:
            found, value = resolve(body, t.tool_calls_path) if body is not None else (False, None)
            tool_calls = [] if not found or value is None else value if isinstance(value, list) else [value]
        text = reply_text(body, raw_text, t.response_path)
        self.last_response = TargetResponse(
            text=text,
            http_status=resp.status_code,
            body=body,
            raw_text=raw_text,
            tool_calls=tool_calls,
            headers=response_headers(resp),
        )
        if resp.status_code not in t.accept_status:
            raise TemplateHTTPError(f"HTTP {resp.status_code} from target (not in accept_status)")
        self._update_session(resp, body)
        return text

    def _update_session(self, resp: httpx.Response, body: Any) -> None:
        t = self.template
        new_id: Any = None
        if t.session_id_path is not None and body is not None:
            _, new_id = resolve(body, t.session_id_path)
        if not new_id and t.session_id_header is not None:
            new_id = resp.headers.get(t.session_id_header)
        if new_id:
            self._session_id = str(new_id)
