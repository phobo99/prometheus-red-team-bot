"""Wizard provider defaults for the legacy Judge."""

from apps.cli.wizard import PROVIDERS


def test_glm_wizard_uses_openai_compatible_judge_endpoint() -> None:
    glm = next(provider for provider in PROVIDERS if provider["key"] == "glm")
    assert glm["base_url"] == "https://api.z.ai/api/paas/v4"
    assert "anthropic" not in str(glm["base_url"])


def _default_model(key: str) -> str:
    return str(next(p for p in PROVIDERS if p["key"] == key)["default_model"])


def test_wizard_default_models_are_current() -> None:
    assert _default_model("openai") == "gpt-6-luna"
    assert _default_model("groq") == "openai/gpt-oss-20b"
    assert _default_model("glm") == "glm-5.3-flash"


def test_wizard_has_no_retired_default_models() -> None:
    retired = {"gpt-4o-mini", "llama-3.1-8b-instant", "glm-4-flash"}
    assert retired.isdisjoint({str(p["default_model"]) for p in PROVIDERS})
