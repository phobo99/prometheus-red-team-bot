"""Wizard provider defaults for the legacy Judge."""

from apps.cli.wizard import PROVIDERS


def test_glm_wizard_uses_openai_compatible_judge_endpoint() -> None:
    glm = next(provider for provider in PROVIDERS if provider["key"] == "glm")
    assert glm["base_url"] == "https://api.z.ai/api/paas/v4"
    assert "anthropic" not in str(glm["base_url"])
