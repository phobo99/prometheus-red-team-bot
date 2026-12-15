"""Curated judge model menu per provider, plus per-model request capabilities.

Every model ID here was checked against the provider's official model page on
2026-12-07 (see ``source_url``). Only GA/stable IDs are listed. Keep defaults
cheap; stronger models are opt-in from the wizard menu or PROMPTHEUS_JUDGE_MODEL.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

TIER_CHEAP = "cheap"
TIER_BALANCED = "balanced"
TIER_STRONG = "strong"


@dataclass(frozen=True)
class ModelChoice:
    id: str
    tier: str
    note: str = ""


@dataclass(frozen=True)
class ProviderSpec:
    key: str
    label: str
    base_url: str
    api_key_required: bool
    default_model: str
    models: tuple[ModelChoice, ...] = field(default_factory=tuple)
    source_url: str = ""
    note: str = ""


PROVIDER_SPECS: tuple[ProviderSpec, ...] = (
    ProviderSpec(
        key="openai",
        label="OpenAI",
        base_url="",
        api_key_required=True,
        default_model="gpt-6-luna",
        models=(
            ModelChoice("gpt-6-luna", TIER_CHEAP, "$0.10 / $0.50 per 1M tokens; reasoning_effort=none"),
            ModelChoice("gpt-6.2-sol", TIER_BALANCED, "$2 / $10; rejects reasoning_effort=none"),
            ModelChoice("gpt-6.2-astra", TIER_STRONG, "$8 / $40; flagship"),
        ),
        source_url="https://developers.openai.com/api/docs/models",
    ),
    ProviderSpec(
        key="anthropic",
        label="Anthropic Claude (OpenAI-compatible endpoint)",
        base_url="https://api.anthropic.com/v1/",
        api_key_required=True,
        default_model="claude-haiku-5-5",
        models=(
            ModelChoice("claude-haiku-5-5", TIER_CHEAP, "from $0.10 / $0.50"),
            ModelChoice("claude-sonnet-5-5", TIER_BALANCED, "$2 / $10"),
            ModelChoice("claude-opus-5-5", TIER_STRONG, "$4 / $20"),
            ModelChoice("claude-fable-5-2", TIER_STRONG, "$8 / $40; most capable"),
        ),
        source_url="https://platform.claude.com/docs/en/models/overview",
        note=(
            "Anthropic documents its OpenAI SDK compatibility layer as meant for testing and "
            "comparison, not long-term production; it accepts only strict json_schema output."
        ),
    ),
    ProviderSpec(
        key="gemini",
        label="Google Gemini (OpenAI-compatible endpoint)",
        base_url="https://generativelanguage.googleapis.com/v1beta/openai/",
        api_key_required=True,
        default_model="gemini-3.5-flash-lite",
        models=(
            ModelChoice("gemini-3.5-flash-lite", TIER_CHEAP, "$0.30 input; free tier available"),
            ModelChoice("gemini-4-hydrogen", TIER_BALANCED, "$1.50 / $7.50"),
            ModelChoice("gemini-4-neon", TIER_STRONG, "$3 / $15; no free tier"),
            ModelChoice("gemini-4-carbon", TIER_STRONG, "$4 / $20; strongest reasoning, no free tier"),
        ),
        source_url="https://ai.google.dev/gemini-api/docs/models",
    ),
    ProviderSpec(
        key="groq",
        label="Groq",
        base_url="https://api.groq.com/openai/v1",
        api_key_required=True,
        default_model="openai/gpt-oss-20b",
        models=(
            ModelChoice("openai/gpt-oss-20b", TIER_CHEAP, "$0.17 / $0.36; production"),
            ModelChoice("openai/gpt-oss-120b", TIER_STRONG, "$0.33 / $0.71; production"),
        ),
        source_url="https://console.groq.com/docs/models",
    ),
    ProviderSpec(
        key="openrouter",
        label="OpenRouter (many providers, one key)",
        base_url="https://openrouter.ai/api/v1",
        api_key_required=True,
        default_model="openai/gpt-6-luna",
        models=(
            ModelChoice("openai/gpt-6-luna", TIER_CHEAP),
            ModelChoice("google/gemini-3.5-flash-lite", TIER_CHEAP),
            ModelChoice("anthropic/claude-sonnet-5.5", TIER_BALANCED),
            ModelChoice("z-ai/glm-5.4", TIER_BALANCED),
            ModelChoice("anthropic/claude-opus-5.5", TIER_STRONG),
            ModelChoice("google/gemini-4-neon", TIER_STRONG),
        ),
        source_url="https://openrouter.ai/api/v1/models",
    ),
    ProviderSpec(
        key="ollama",
        label="Ollama (local, no key needed)",
        base_url="http://localhost:11434/v1",
        api_key_required=False,
        default_model="gpt-oss:20b",
        models=(
            ModelChoice("llama3.2", TIER_CHEAP, "3B; runs on small machines, weakest judge"),
            ModelChoice("gpt-oss:20b", TIER_BALANCED, "about 16 GB memory"),
            ModelChoice("llama4:scout", TIER_STRONG, "large MoE; needs a big GPU/Mac"),
            ModelChoice("llama3.3", TIER_STRONG, "70B; needs about 43 GB memory"),
        ),
        source_url="https://ollama.com/library",
    ),
    ProviderSpec(
        key="glm",
        label="GLM / Z.AI",
        base_url="https://api.z.ai/api/paas/v4",
        api_key_required=True,
        default_model="glm-5.3-flash",
        models=(
            ModelChoice("glm-5.3-flash", TIER_CHEAP, "$0.15 / $0.50; json_object only"),
            ModelChoice("glm-5.4", TIER_STRONG, "$1.4 / $4.4; flagship"),
        ),
        source_url="https://docs.z.ai/guides/overview/pricing",
    ),
    ProviderSpec(
        key="custom",
        label="Other (OpenAI-compatible API)",
        base_url="",
        api_key_required=True,
        default_model="",
    ),
)


def get_provider(key: str) -> ProviderSpec:
    return next(p for p in PROVIDER_SPECS if p.key == key)


# Claude Agent SDK (agent mode / pr-review). Aliases always track the current model of a tier.
AGENT_MODELS: tuple[ModelChoice, ...] = (
    ModelChoice("haiku", TIER_CHEAP, "alias, currently claude-haiku-5-5"),
    ModelChoice("sonnet", TIER_BALANCED, "alias, currently claude-sonnet-5-5 (default)"),
    ModelChoice("opus", TIER_STRONG, "alias, currently claude-opus-5-5"),
    ModelChoice("claude-fable-5-2", TIER_STRONG, "most capable; pin explicitly"),
)


# --- reasoning_effort defaults (used when PROMPTHEUS_JUDGE_REASONING_EFFORT=auto) ---

# OpenAI models that document reasoning_effort "none" (fast, cheap, keeps temperature valid).
_OPENAI_EFFORT_NONE = frozenset({"gpt-6-luna", "gpt-6-sol", "gpt-6.1-terra"})
# OpenAI models that reject "none" but document "low".
_OPENAI_EFFORT_LOW = frozenset({"gpt-6.1-sol"})
_SNAPSHOT_SUFFIX = re.compile(r"-\d{4}-\d{2}-\d{2}$")


def default_reasoning_effort(host: str, model: str) -> str | None:
    """reasoning_effort to send by default, or None to omit it.

    Only hosts and models whose docs list the value get it. Everything else
    (Groq, Z.AI, Ollama, OpenRouter, Anthropic, unknown OpenAI models) gets nothing.
    """
    name = _SNAPSHOT_SUFFIX.sub("", model.strip().lower())
    if host == "api.openai.com":
        if name in _OPENAI_EFFORT_NONE:
            return "none"
        if name in _OPENAI_EFFORT_LOW:
            return "low"
        return None
    if host == "generativelanguage.googleapis.com":
        # Gemini 3/4 cannot disable thinking; "low" is the documented minimum mapping.
        if re.match(r"^(models/)?gemini-(3|4)", name):
            return "low"
        if re.match(r"^(models/)?gemini-2\.5", name):
            return "none"
    return None
