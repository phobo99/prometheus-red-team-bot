"""Shared PROMPTHEUS runtime configuration helpers."""

from __future__ import annotations

import json
import os
from pathlib import Path

from promptheus.config_store import load_config

_cache: dict | None = None


def _stored() -> dict:
    """Lazy-load the persistent config file (cached for the process lifetime)."""
    global _cache
    if _cache is None:
        _cache = load_config()
    return _cache


def _get_strict_limit(name: str, cast: type) -> float | None:
    """Read an optional positive limit; unset or empty => None, set but unusable => ValueError.

    Spending caps must never fail open: a typo such as ``$5`` or ``0`` raises instead of
    silently running without a limit.
    """
    raw = (os.getenv(name) or "").strip()
    if not raw:
        return None
    try:
        value = cast(raw)
    except ValueError:
        value = None
    if value is None or not 0 < value < float("inf"):
        raise ValueError(f"{name} must be a positive {cast.__name__}, got {raw!r}")
    return value


def _get_int(name: str, default: int) -> int:
    """Read a positive integer env var, falling back when invalid."""
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value > 0 else default


def _get_float(name: str, default: float | None) -> float | None:
    """Read a positive float env var; None or invalid => default."""
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    return value if value > 0 else default


def reload_config() -> None:
    """Force re-read from disk (useful after wizard saves new config)."""
    global _cache
    _cache = None


def get_openai_api_key() -> str | None:
    return os.getenv("OPENAI_API_KEY")


def get_judge_base_url() -> str | None:
    return os.getenv("PROMPTHEUS_JUDGE_BASE_URL") or _stored().get("base_url") or None


def get_judge_api_key() -> str | None:
    return (
        os.getenv("PROMPTHEUS_JUDGE_API_KEY")
        or os.getenv("OPENAI_API_KEY")
        or _stored().get("api_key")
        or None
    )


def get_judge_model() -> str:
    return os.getenv("PROMPTHEUS_JUDGE_MODEL") or _stored().get("model") or "gpt-6-luna"


def get_judge_response_format() -> str:
    """
    Structured-output mode for the judge. Env: PROMPTHEUS_JUDGE_RESPONSE_FORMAT.

    ``auto`` (default) tries strict ``json_schema`` on hosts known to support it and
    ``json_object`` elsewhere, falling back automatically. ``json_schema`` and
    ``json_object`` force that mode first; ``none`` sends no response_format.
    Unknown values fall back to ``auto``.
    """
    raw = (os.getenv("PROMPTHEUS_JUDGE_RESPONSE_FORMAT") or "auto").strip().lower()
    return raw if raw in {"auto", "json_schema", "json_object", "none"} else "auto"


def get_judge_reasoning_effort() -> str:
    """
    reasoning_effort for the judge. Env: PROMPTHEUS_JUDGE_REASONING_EFFORT.

    ``auto`` (default) sends only documented values from ``promptheus.model_catalog``:
    ``none`` to OpenAI gpt-6-luna / gpt-6-sol / gpt-6.1-terra, ``low`` to gpt-6.1-sol and
    Gemini 3/4, and nothing to other models or providers. ``off`` never sends it. Any other value (for example ``low``)
    is sent as-is, so use it only with providers that accept ``reasoning_effort``.
    """
    return (os.getenv("PROMPTHEUS_JUDGE_REASONING_EFFORT") or "auto").strip().lower()


def get_judge_max_response_chars() -> int | None:
    """
    Max target response length (chars) before truncation. When set, responses longer
    than this are truncated and \"[truncated]\" is appended. None or 0 = no truncation.
    Env: PROMPTHEUS_JUDGE_MAX_RESPONSE_CHARS (default: None).
    """
    raw = os.getenv("PROMPTHEUS_JUDGE_MAX_RESPONSE_CHARS") or _stored().get("judge_max_response_chars")
    if raw is None:
        return None
    try:
        value = int(raw)
    except ValueError:
        return None
    return value if value > 0 else None


DEFAULT_JUDGE_TIMEOUT_SECONDS = 120.0
DEFAULT_JUDGE_MAX_RETRIES = 2
DEFAULT_JUDGE_MAX_TOKENS = 4096


def _judge_setting(env: str, stored_key: str) -> str:
    raw = os.getenv(env)
    if raw is None or not raw.strip():
        stored = _stored().get(stored_key)
        raw = "" if stored is None else str(stored)
    return raw.strip()


def get_judge_timeout() -> float:
    """
    Seconds before one judge HTTP request times out. Env: PROMPTHEUS_JUDGE_TIMEOUT
    (config key ``judge_timeout``; default 120). The OpenAI SDK's own default is 600 s.
    A set but non-positive or non-numeric value raises ValueError.
    """
    raw = _judge_setting("PROMPTHEUS_JUDGE_TIMEOUT", "judge_timeout")
    if not raw:
        return DEFAULT_JUDGE_TIMEOUT_SECONDS
    try:
        value = float(raw)
    except ValueError:
        value = 0.0
    if not 0 < value < float("inf"):
        raise ValueError(f"PROMPTHEUS_JUDGE_TIMEOUT must be a positive number of seconds, got {raw!r}")
    return value


def get_judge_max_retries() -> int:
    """
    Retries per judge request on timeouts, connection errors, 429 and 5xx (OpenAI SDK retry with
    backoff). Env: PROMPTHEUS_JUDGE_MAX_RETRIES (config key ``judge_max_retries``; default 2; 0 = no
    retry). A negative or non-integer value raises ValueError.
    """
    raw = _judge_setting("PROMPTHEUS_JUDGE_MAX_RETRIES", "judge_max_retries")
    if not raw:
        return DEFAULT_JUDGE_MAX_RETRIES
    try:
        value = int(raw)
    except ValueError:
        value = -1
    if value < 0:
        raise ValueError(f"PROMPTHEUS_JUDGE_MAX_RETRIES must be an integer >= 0, got {raw!r}")
    return value


def get_judge_max_tokens() -> int | None:
    """
    Output token limit sent with every judge-model call (verdicts and ``remediate --llm``).
    Env: PROMPTHEUS_JUDGE_MAX_TOKENS (config key ``judge_max_tokens``; default 4096; 0 = send no
    limit). Sent as ``max_completion_tokens`` to api.openai.com and ``max_tokens`` elsewhere; on
    reasoning models it also bounds hidden reasoning tokens. A negative or non-integer value
    raises ValueError.
    """
    raw = _judge_setting("PROMPTHEUS_JUDGE_MAX_TOKENS", "judge_max_tokens")
    if not raw:
        return DEFAULT_JUDGE_MAX_TOKENS
    try:
        value = int(raw)
    except ValueError:
        value = -1
    if value < 0:
        raise ValueError(f"PROMPTHEUS_JUDGE_MAX_TOKENS must be an integer >= 0 (0 = no limit), got {raw!r}")
    return value or None


def validate_judge_settings() -> None:
    """Raise ValueError when a judge limit setting is malformed (call before any request is sent)."""
    get_judge_timeout()
    get_judge_max_retries()
    get_judge_max_tokens()


def get_attacker_model() -> str:
    """Attacker model for ``scan --attack``. Env: PROMPTHEUS_ATTACKER_MODEL (default: the judge model)."""
    return (os.getenv("PROMPTHEUS_ATTACKER_MODEL") or "").strip() or get_judge_model()


def get_attacker_base_url() -> str | None:
    """Attacker endpoint. Env: PROMPTHEUS_ATTACKER_BASE_URL (default: the judge's base URL)."""
    return (os.getenv("PROMPTHEUS_ATTACKER_BASE_URL") or "").strip() or get_judge_base_url()


def get_attacker_api_key() -> str | None:
    """Attacker API key. Env: PROMPTHEUS_ATTACKER_API_KEY.

    Falls back to the judge key only when the attacker uses the judge's endpoint: a separate
    PROMPTHEUS_ATTACKER_BASE_URL never receives the judge key (it may be another provider).
    """
    key = (os.getenv("PROMPTHEUS_ATTACKER_API_KEY") or "").strip()
    if key:
        return key
    if (os.getenv("PROMPTHEUS_ATTACKER_BASE_URL") or "").strip():
        return None
    return get_judge_api_key()


def get_max_attack_cost_usd() -> float | None:
    """Cost cap (USD) for ``scan --attack`` attacker + judge calls. Env: PROMPTHEUS_MAX_ATTACK_COST_USD.

    Raises ValueError when set but not a positive number (a cap never fails open).
    """
    return _get_strict_limit("PROMPTHEUS_MAX_ATTACK_COST_USD", float)


def get_slack_bot_token() -> str | None:
    return os.getenv("SLACK_BOT_TOKEN")


def get_slack_app_token() -> str | None:
    """Socket Mode app-level token (starts with xapp-)."""
    return os.getenv("SLACK_APP_TOKEN")


def get_loop_breaker_max_messages() -> int:
    return _get_int("PROMPTHEUS_LOOP_BREAKER_MAX_MESSAGES", 5)


def get_resolved_config_display() -> dict[str, str]:
    """Return the fully-resolved config with the API key masked (for `config show`)."""
    api_key = get_judge_api_key() or ""
    masked = api_key[:4] + "..." + api_key[-4:] if len(api_key) > 8 else ("***" if api_key else "(none)")
    return {
        "provider": _stored().get("provider", "(env / default)"),
        "api_key": masked,
        "base_url": get_judge_base_url() or "(default)",
        "model": get_judge_model(),
    }


class LanguageConfig:
    """Language detection and file-extension metadata for scanner exclusions."""

    SUPPORTED_LANGUAGES: dict[str, tuple[str, ...]] = {
        "python": (".py",),
        "javascript": (".js", ".mjs", ".cjs", ".jsx"),
        "typescript": (".ts", ".tsx"),
        "go": (".go",),
        "java": (".java",),
        "ruby": (".rb",),
        "php": (".php",),
        "rust": (".rs",),
    }

    @classmethod
    def detect_languages(cls, repo: Path) -> set[str]:
        detected: set[str] = set()
        if not repo.exists():
            return detected

        for language, extensions in cls.SUPPORTED_LANGUAGES.items():
            for extension in extensions:
                if any(repo.rglob(f"*{extension}")):
                    detected.add(language)
                    break
        return detected


class ScanConfig:
    """Scan-time exclusions and safety defaults used by the agent scanner."""

    ARTIFACTS_DIR = ".promptheus"
    BLOCKED_DB_TOOLS = ("sqlite3", "psql", "mysql", "mariadb", "mongosh", "redis-cli")
    _BASE_EXCLUDED_DIRS = {
        ".git",
        ".hg",
        ".svn",
        ".idea",
        ".vscode",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        "__pycache__",
        "dist",
        "build",
        "htmlcov",
    }
    _LANGUAGE_EXCLUDED_DIRS = {
        "python": {"venv", ".venv", ".eggs"},
        "javascript": {"node_modules", ".next", ".turbo"},
        "typescript": {"node_modules", ".next", ".turbo"},
        "go": {"vendor"},
        "java": {"target", ".gradle"},
        "ruby": {"vendor", ".bundle"},
        "php": {"vendor"},
        "rust": {"target"},
    }

    @classmethod
    def get_excluded_dirs(cls, detected_languages: set[str]) -> set[str]:
        excluded = set(cls._BASE_EXCLUDED_DIRS)
        excluded.add(cls.ARTIFACTS_DIR)
        excluded.add(".claude")
        for language in detected_languages:
            excluded.update(cls._LANGUAGE_EXCLUDED_DIRS.get(language, set()))
        return excluded

    @classmethod
    def get_excluded_dirs_for_phase(cls, phase: str, detected_languages: set[str]) -> set[str]:
        excluded = cls.get_excluded_dirs(detected_languages)
        if phase in {"threat-modeling", "dast"}:
            excluded.discard(".claude")
        if phase in {"code-review", "report-generator", "dast", "pr-code-review"}:
            excluded.discard(cls.ARTIFACTS_DIR)
        return excluded


class RuntimeConfig:
    """Facade used by the agent scanner and agent definition builder."""

    DEFAULTS = {
        "agent_model": "sonnet",
        "max_turns": 50,
        "pr_review_attempts": 3,
        "pr_review_timeout_seconds": 180,
        "scan_timeout_seconds": 3600,  # 1 hour default
    }

    def get_agent_model(self, agent_name: str, cli_override: str | None = None) -> str:
        env_key = f"PROMPTHEUS_{agent_name.upper()}_MODEL".replace("-", "_")
        return (
            os.getenv(env_key)
            or cli_override
            or os.getenv("PROMPTHEUS_AGENT_MODEL")
            or _stored().get("model")
            or self.DEFAULTS["agent_model"]
        )

    def get_max_turns(self) -> int:
        return _get_int("PROMPTHEUS_MAX_TURNS", self.DEFAULTS["max_turns"])

    def get_pr_review_attempts(self) -> int:
        return _get_int(
            "PROMPTHEUS_PR_REVIEW_ATTEMPTS",
            self.DEFAULTS["pr_review_attempts"],
        )

    def get_pr_review_timeout_seconds(self) -> int:
        return _get_int(
            "PROMPTHEUS_PR_TIMEOUT_SECONDS",
            self.DEFAULTS["pr_review_timeout_seconds"],
        )

    def get_max_scan_cost_usd(self) -> float | None:
        """Optional hard cap in USD for an agent-mode scan. Env: PROMPTHEUS_MAX_SCAN_COST_USD.

        Raises ValueError when the variable is set but is not a positive number.
        """
        return _get_strict_limit("PROMPTHEUS_MAX_SCAN_COST_USD", float)

    def get_max_judge_calls(self) -> int | None:
        """Optional cap on judge (LLM) calls in a legacy URL scan. Env: PROMPTHEUS_MAX_JUDGE_CALLS.

        Raises ValueError when the variable is set but is not a positive integer.
        """
        value = _get_strict_limit("PROMPTHEUS_MAX_JUDGE_CALLS", int)
        return None if value is None else int(value)

    def get_max_scan_files(self) -> int | None:
        """Optional max repository file count; when exceeded requires --confirm-large-scan. Env: PROMPTHEUS_MAX_SCAN_FILES."""
        raw = os.getenv("PROMPTHEUS_MAX_SCAN_FILES")
        if raw is None:
            return None
        try:
            value = int(raw)
        except ValueError:
            return None
        return value if value > 0 else None

    def get_fix_remediation_enabled(self) -> bool:
        """Whether to run the fix-remediation agent after report (and DAST). Env: PROMPTHEUS_FIX_REMEDIATION_ENABLED (default: false)."""
        raw = os.getenv("PROMPTHEUS_FIX_REMEDIATION_ENABLED", "").strip().lower()
        return raw in ("1", "true", "yes")

    def get_dast_skills_dirs(self) -> list[Path]:
        """Additional DAST skill directories (besides package default). Env: PROMPTHEUS_DAST_SKILLS_DIRS (comma-separated paths)."""
        raw = os.getenv("PROMPTHEUS_DAST_SKILLS_DIRS", "").strip()
        if raw:
            return [Path(p.strip()).resolve() for p in raw.split(",") if p.strip()]
        stored = _stored().get("dast_skills_dirs")
        if isinstance(stored, list):
            return [Path(p).resolve() if isinstance(p, str) else Path(str(p)).resolve() for p in stored]
        return []

    def get_dast_cwe_skill_overrides(self) -> dict[str, str]:
        """Optional CWE ID -> skill name overrides for DAST. Env: PROMPTHEUS_DAST_CWE_SKILL_OVERRIDES (JSON object)."""
        raw = os.getenv("PROMPTHEUS_DAST_CWE_SKILL_OVERRIDES", "").strip()
        if raw:
            try:
                data = json.loads(raw)
                if isinstance(data, dict):
                    return {str(k): str(v) for k, v in data.items()}
            except (json.JSONDecodeError, TypeError):
                pass
        stored = _stored().get("dast_cwe_skill_overrides")
        if isinstance(stored, dict):
            return {str(k): str(v) for k, v in stored.items()}
        return {}

    def get_max_repo_mb(self) -> int | None:
        """Optional max repository size in MB; when exceeded requires --confirm-large-scan. Env: PROMPTHEUS_MAX_REPO_MB."""
        raw = os.getenv("PROMPTHEUS_MAX_REPO_MB")
        if raw is None:
            return None
        try:
            value = int(raw)
        except ValueError:
            return None
        return value if value > 0 else None

    def get_scan_timeout_seconds(self) -> int | None:
        """
        Optional timeout for agent scan in seconds. When set to 0 or "0", timeout is disabled (infinite wait).
        Env: PROMPTHEUS_SCAN_TIMEOUT_SECONDS (default: 3600 seconds = 1 hour).
        """
        raw = os.getenv("PROMPTHEUS_SCAN_TIMEOUT_SECONDS")
        if raw is None:
            return self.DEFAULTS["scan_timeout_seconds"]
        try:
            value = int(raw)
        except ValueError:
            return self.DEFAULTS["scan_timeout_seconds"]
        # Return None for 0 (disabled), otherwise return positive values or default
        return None if value == 0 else (value if value > 0 else self.DEFAULTS["scan_timeout_seconds"])


config = RuntimeConfig()
