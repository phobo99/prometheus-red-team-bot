"""Curated judge model menu: structure, defaults, docs coverage and reasoning defaults."""

from __future__ import annotations

from pathlib import Path

import pytest

from promptheus.model_catalog import (
    AGENT_MODELS,
    PROVIDER_SPECS,
    TIER_BALANCED,
    TIER_CHEAP,
    TIER_STRONG,
    default_reasoning_effort,
    get_provider,
)

ROOT = Path(__file__).resolve().parents[1]
DOCS = (ROOT / "docs/ai-providers.md").read_text(encoding="utf-8")
REAL = [p for p in PROVIDER_SPECS if p.key != "custom"]


def test_expected_providers_present() -> None:
    assert [p.key for p in PROVIDER_SPECS] == [
        "openai",
        "anthropic",
        "gemini",
        "groq",
        "openrouter",
        "ollama",
        "glm",
        "custom",
    ]


@pytest.mark.parametrize("spec", REAL, ids=lambda s: s.key)
def test_each_provider_has_cheap_and_strong_choices(spec) -> None:
    tiers = {m.tier for m in spec.models}
    assert TIER_STRONG in tiers
    assert TIER_CHEAP in tiers
    assert tiers <= {TIER_CHEAP, TIER_BALANCED, TIER_STRONG}
    assert spec.source_url.startswith("https://")


@pytest.mark.parametrize("spec", REAL, ids=lambda s: s.key)
def test_default_is_in_menu_and_not_strong(spec) -> None:
    ids = [m.id for m in spec.models]
    assert spec.default_model in ids
    assert len(ids) == len(set(ids))
    default = next(m for m in spec.models if m.id == spec.default_model)
    assert default.tier != TIER_STRONG


def test_no_preview_or_deprecated_ids_in_menu() -> None:
    banned = ("preview", "gemini-4-argon", "gpt-4o", "llama-3.1-8b-instant", "glm-4-flash", "claude-3")
    for spec in PROVIDER_SPECS:
        for m in spec.models:
            assert not any(b in m.id for b in banned), m.id


@pytest.mark.parametrize("spec", REAL, ids=lambda s: s.key)
def test_docs_table_lists_every_menu_model(spec) -> None:
    for m in spec.models:
        assert f"`{m.id}`" in DOCS, m.id
    assert spec.source_url in DOCS


def test_agent_models_use_aliases_and_current_ids() -> None:
    assert [m.id for m in AGENT_MODELS][:3] == ["haiku", "sonnet", "opus"]


def test_gemini_and_anthropic_use_official_openai_compatible_endpoints() -> None:
    assert get_provider("gemini").base_url == "https://generativelanguage.googleapis.com/v1beta/openai/"
    assert get_provider("anthropic").base_url == "https://api.anthropic.com/v1/"


@pytest.mark.parametrize(
    ("host", "model", "expected"),
    [
        ("api.openai.com", "gpt-6-luna", "none"),
        ("api.openai.com", "gpt-6-luna-2026-09-30", "none"),
        ("api.openai.com", "gpt-6-sol", "none"),
        ("api.openai.com", "gpt-6.1-terra", "none"),
        ("api.openai.com", "gpt-6.1-sol", "low"),
        ("api.openai.com", "gpt-6.2-sol", None),
        ("api.openai.com", "gpt-6.2-astra", None),
        ("api.openai.com", "gpt-6-luna-pro", None),
        ("api.openai.com", "gpt-4o-mini", None),
        ("generativelanguage.googleapis.com", "gemini-3.5-flash-lite", "low"),
        ("generativelanguage.googleapis.com", "gemini-4-carbon", "low"),
        ("generativelanguage.googleapis.com", "gemini-2.5-flash", "none"),
        ("api.anthropic.com", "claude-haiku-5-5", None),
        ("api.groq.com", "openai/gpt-oss-20b", None),
        ("openrouter.ai", "openai/gpt-6-luna", None),
        ("api.z.ai", "glm-5.4", None),
        ("localhost", "gpt-oss:20b", None),
    ],
)
def test_default_reasoning_effort(host: str, model: str, expected: str | None) -> None:
    assert default_reasoning_effort(host, model) == expected
