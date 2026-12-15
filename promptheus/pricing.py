"""Judge price table (USD per 1M tokens) used by the legacy ``scan --estimate-cost``.

Numbers come only from the price notes in ``model_catalog`` (checked against each provider's
official page on 2026-12-07); ``tests/test_cost_estimate.py`` keeps them in sync. Nothing is
guessed: a model or provider that is not listed is ``unknown``. Entries the BACKLOG (P2-9)
still marks as open are ``unverified``:

* ``gemini-3.5-flash-lite``: only the $0.30 input price was captured; output price unknown.
* ``glm-4.7-flash``: listed on Z.AI's price page only, not confirmed in the API model list.

Prices are keyed by provider (same keys as ``model_catalog.PROVIDER_SPECS``) and model id, because
the same id can cost differently per provider (e.g. ``openai/gpt-oss-20b`` on Groq vs OpenRouter).
OpenRouter and custom endpoints are always unknown; a local Ollama endpoint costs $0.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse

VERIFIED = "verified"
UNVERIFIED = "unverified"
LOCAL = "local"
UNKNOWN = "unknown"

PRICES_CHECKED = "2026-12-07"


@dataclass(frozen=True)
class Price:
    input_per_m: float | None
    output_per_m: float | None
    status: str = VERIFIED
    note: str = ""


PRICE_TABLE: dict[tuple[str, str], Price] = {
    ("openai", "gpt-6-luna"): Price(0.10, 0.50),
    ("openai", "gpt-6.2-sol"): Price(2.0, 10.0),
    ("openai", "gpt-6.2-astra"): Price(8.0, 40.0),
    ("anthropic", "claude-haiku-5-5"): Price(0.10, 0.50, note="catalog lists this as a 'from' price"),
    ("anthropic", "claude-sonnet-5-5"): Price(2.0, 10.0),
    ("anthropic", "claude-opus-5-5"): Price(4.0, 20.0),
    ("anthropic", "claude-fable-5-2"): Price(8.0, 40.0),
    ("gemini", "gemini-3.5-flash-lite"): Price(
        0.30, None, UNVERIFIED, "output price not captured (BACKLOG P2-9); estimate is a lower bound"
    ),
    ("gemini", "gemini-4-hydrogen"): Price(1.50, 7.50),
    ("gemini", "gemini-4-neon"): Price(3.0, 15.0),
    ("gemini", "gemini-4-carbon"): Price(4.0, 20.0),
    ("groq", "openai/gpt-oss-20b"): Price(0.17, 0.36),
    ("groq", "openai/gpt-oss-120b"): Price(0.33, 0.71),
    ("glm", "glm-5.3-flash"): Price(0.15, 0.50),
    ("glm", "glm-5.4"): Price(1.4, 4.4),
    ("glm", "glm-4.7-flash"): Price(
        None, None, UNVERIFIED, "on Z.AI's price page only; not confirmed in the API model list (BACKLOG P2-9)"
    ),
}

_HOST_PROVIDERS: tuple[tuple[str, str], ...] = (
    ("api.openai.com", "openai"),
    ("api.anthropic.com", "anthropic"),
    ("generativelanguage.googleapis.com", "gemini"),
    ("api.groq.com", "groq"),
    ("api.z.ai", "glm"),
    ("openrouter.ai", "openrouter"),
)
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})


def provider_for(base_url: str | None) -> str:
    """Provider key for a judge base URL (no base URL means the OpenAI default)."""
    if not base_url:
        return "openai"
    host = (urlparse(base_url).hostname or "").lower()
    if host in _LOCAL_HOSTS:
        return "local"
    for suffix, key in _HOST_PROVIDERS:
        if host == suffix or host.endswith("." + suffix):
            return key
    return "custom"


def lookup(base_url: str | None, model: str) -> Price:
    """Price for the judge endpoint and model; ``status`` is unknown when not in the table."""
    provider = provider_for(base_url)
    if provider == "local":
        return Price(0.0, 0.0, LOCAL, "local endpoint, no per-token price")
    price = PRICE_TABLE.get((provider, model.strip()))
    if price is not None:
        return price
    return Price(None, None, UNKNOWN, f"no price for model {model!r} on provider {provider!r}")
