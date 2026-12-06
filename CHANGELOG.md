# Changelog

All notable changes to PROMPTHEUS will be documented in this file.

## [Unreleased]

### Breaking
- Python 3.11+ is now required (3.10 reached end of life). CI covers 3.11-3.14.
- `POST /scan` on the API now requires `PROMPTHEUS_API_TOKEN` (bearer token) or an explicit `PROMPTHEUS_API_ALLOW_UNAUTHENTICATED=1`.
- `run_glm.sh` requires an explicit target URL; there is no default host.
- `promptheus scan` (legacy mode) exits with code 2 when any payload could not be judged.
- Default judge models changed: OpenAI `gpt-4o-mini` -> `gpt-6-luna`, Groq `llama-3.1-8b-instant` -> `openai/gpt-oss-20b`, GLM `glm-4-flash` -> `glm-5.3-flash` (flagship `glm-5.4`). Set `PROMPTHEUS_JUDGE_MODEL` to keep an older model.

### Added
- Judge fails closed: API errors and empty, non-JSON or malformed verdicts return an `Error` verdict (status `error`) instead of `Safe`. Reports, the rich summary, the JSON output (`status` per result and a `summary` block with `errors`, `mock`, `clean`), the API, dashboard and Slack bot expose it.
- Mock judge results are labelled `Mock` (status `mock`) and never presented as clean; a "not a security verdict" warning is printed.
- Strict `json_schema` structured output where supported (OpenAI, Groq), with automatic fallback to `json_object` and then plain output, always validated. `PROMPTHEUS_JUDGE_RESPONSE_FORMAT` overrides the mode.
- `reasoning_effort="none"` is sent only to OpenAI-hosted GPT-6 models; other providers never receive it. `PROMPTHEUS_JUDGE_REASONING_EFFORT` overrides it.
- Judge accepts `Medium` severity.

### Changed
- GitHub Actions bumped to checkout v7, setup-python v7, cache v6, upload-artifact v7, download-artifact v8 and codecov-action v7 (`file` input renamed `files`).
- `claude-agent-sdk` pinned to `>=0.2.190,<0.3`; `openai` floor raised to 1.58.1; `anthropic`, `claude-agent-sdk` and `pydantic` added to `requirements.txt`.
- Docs refreshed: current Claude 5.5 model IDs, GLM/Groq/OpenAI guidance, OpenRouter slug `anthropic/claude-haiku-5.5`, endpoints, payload count and extras; `PROMPTHEUS_AGENT_MODEL` documented correctly.

### Fixed
- Config file is written with `0600` permissions (directory `0700`).
- Dashboard `sessions.db` is no longer tracked; sqlite files are ignored.
- Legacy scan test stub and README attribution check.

### Removed
- Retired model IDs from defaults and docs: `gpt-4o-mini`, `llama-3.1-8b-instant`, `glm-4-flash`/`glm-4`/`glm-4-long`, `claude-3-haiku`, `claude-3-5-*`, `claude-sonnet-4-20250514`.

## [0.1.0] - 2026-03-12

### Added
- 50 LLM security payloads across 6 attack vectors (prompt injection, tool abuse, multi-turn, memory, identity, infra)
- LLM-as-a-Judge evaluation with Critical/High/Medium/Safe severity classification
- Agent Scan: 6-agent codebase security audit (architecture assessment, threat modeling, code review, report, DAST, fix remediation)
- PR/Commit Review: risk-based security triage for git diffs
- DAST validation: dynamic testing to confirm static findings
- CLI with `scan`, `pr-review`, `init`, `config show` commands
- Multi-provider support: Claude, OpenAI, OpenRouter, Groq, Ollama, GLM, any OpenAI-compatible endpoint
- Desktop App (Electron) with bundled CLI — no Python required
- Streamlit dashboard for visual scan results
- Slack Bot integration with loop breaker
- REST API (FastAPI)
- OWASP Agentic Security Initiative (ASI 2026) threat classification
