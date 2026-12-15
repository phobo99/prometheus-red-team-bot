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
    assert _default_model("gemini") == "gemini-3.5-flash-lite"
    assert _default_model("anthropic") == "claude-haiku-5-5"
    assert _default_model("ollama") == "gpt-oss:20b"


def _provider(key: str) -> dict:
    return next(p for p in PROVIDERS if p["key"] == key)


def _ask(monkeypatch, answers: list[str]) -> None:
    it = iter(answers)
    monkeypatch.setattr("apps.cli.wizard.Prompt.ask", lambda *a, **k: next(it))


def test_choose_model_default_pick(monkeypatch) -> None:
    from rich.console import Console

    from apps.cli.wizard import _choose_model

    seen: dict = {}

    def fake_ask(*args, **kwargs):
        seen.update(kwargs)
        return kwargs["default"]

    monkeypatch.setattr("apps.cli.wizard.Prompt.ask", fake_ask)
    assert _choose_model(Console(quiet=True), _provider("gemini")) == "gemini-3.5-flash-lite"
    assert seen["default"] == "1"


def test_choose_model_by_number_custom_and_typed(monkeypatch) -> None:
    from rich.console import Console

    from apps.cli.wizard import _choose_model

    console = Console(quiet=True)
    _ask(monkeypatch, ["3"])
    assert _choose_model(console, _provider("openai")) == "gpt-6.2-astra"
    _ask(monkeypatch, ["c", "my-finetune"])
    assert _choose_model(console, _provider("openai")) == "my-finetune"
    _ask(monkeypatch, ["99", "glm-5.4"])
    assert _choose_model(console, _provider("glm")) == "glm-5.4"


def test_choose_model_custom_provider_asks_free_text(monkeypatch) -> None:
    from rich.console import Console

    from apps.cli.wizard import _choose_model

    _ask(monkeypatch, ["some/model"])
    assert _choose_model(Console(quiet=True), _provider("custom")) == "some/model"


def test_wizard_has_no_retired_default_models() -> None:
    retired = {"gpt-4o-mini", "llama-3.1-8b-instant", "glm-4-flash"}
    assert retired.isdisjoint({str(p["default_model"]) for p in PROVIDERS})
