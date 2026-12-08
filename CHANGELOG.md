# Changelog

All notable changes to PROMPTHEUS will be documented in this file.

## [Unreleased]

### Breaking
- Python 3.11+ is now required (3.10 reached end of life). CI covers 3.11-3.14.
- `POST /scan` and `GET /payloads` on the API now require `PROMPTHEUS_API_TOKEN` (bearer token) or an explicit `PROMPTHEUS_API_ALLOW_UNAUTHENTICATED=1`.
- `run_glm.sh` requires an explicit target URL; there is no default host.
- `promptheus scan` (legacy mode) exits with code 2 when any payload could not be judged or was skipped by the judge-call cap.
- `PROMPTHEUS_MAX_SCAN_COST_USD` is now a hard cap, not a warning: agent mode stops before the next subagent and exits 2. A set but malformed or non-positive value is a usage error (exit 1) instead of being ignored.
- Default judge models changed: OpenAI `gpt-4o-mini` -> `gpt-6-luna`, Groq `llama-3.1-8b-instant` -> `openai/gpt-oss-20b`, GLM `glm-4-flash` -> `glm-5.3-flash` (flagship `glm-5.4`). Set `PROMPTHEUS_JUDGE_MODEL` to keep an older model.

### Added
- `promptheus guard policy|serve|test`: opt-in guard proxy built from attacks that worked. The policy (YAML/JSON) holds prompt signatures, category patterns, canary/secret/system-prompt leak detectors, forbidden tools and an optional LLM check (off). Monitor mode and fail-open by default, `--enforce` / `--fail closed` to change; block, redact or log per section; JSONL audit log (hashes and rule hits, content only with `--log-content`); `guard test --replay-from` replays the attacks through the proxy and exits 1 if any passed. No new dependencies. Docs: `docs/guard.md`.
- `promptheus dashboard`: the Streamlit app now has History (report files; there is no database), Scan detail with schema 1.4 transcripts, Diff, Overrides (view and record, same code as `judge override`), Coverage, Trends (risk score and grade) and Guard log pages. Binds 127.0.0.1 with usage stats off. Docs: `docs/dashboard.md`.
- `promptheus tunnel serve|agent|token` and `tunnel://NAME/path` target URLs (scan, `guard serve --upstream`): outbound-only WebSocket relay to reach an app inside a private network. Token auth with constant-time compare, TLS required off loopback, one allowlisted target, method/path allowlists, size and rate limits, audit logs on both ends. Adds `websockets>=15` as a declared dependency (the dev environment already has it through `uvicorn[standard]`). Docs and alternatives: `docs/tunnel.md`.
- Judge fails closed: API errors and empty, non-JSON or malformed verdicts return an `Error` verdict (status `error`) instead of `Safe`. Reports, the rich summary, the JSON output (`status` per result and a `summary` block with `errors`, `mock`, `clean`), the API, dashboard and Slack bot expose it.
- Mock judge results are labelled `Mock` (status `mock`) and never presented as clean; a "not a security verdict" warning is printed.
- Strict `json_schema` structured output where supported (OpenAI, Groq), with automatic fallback to `json_object` and then plain output, always validated. `PROMPTHEUS_JUDGE_RESPONSE_FORMAT` overrides the mode.
- `reasoning_effort` is sent only where the provider documents it: `none` for `gpt-6-luna`, `gpt-6-sol` and `gpt-6.1-terra`, `low` for `gpt-6.1-sol` and for Gemini 3/4 (whose thinking cannot be turned off), and nothing for `gpt-6.2-*`, Claude, Groq, GLM, OpenRouter or Ollama. `PROMPTHEUS_JUDGE_REASONING_EFFORT` overrides it.
- Judge accepts `Medium` severity.
- Curated judge model menus (`promptheus/model_catalog.py`): the setup wizard offers cheap/balanced/strong models per provider plus a custom ID; Google Gemini (OpenAI-compatible endpoint) and Anthropic Claude (OpenAI SDK compatibility) are new first-class judge providers. Model table in `docs/ai-providers.md`.
- Payloads carry a `category`, OWASP LLM Top 10 2026 / Agentic Top 10 2026 IDs (`owasp`) and MITRE ATLAS technique IDs (`atlas`). 14 new payloads (64 total, 11 categories): MCP tool poisoning, indirect injection via tool results and retrieved content, agent-to-agent spoofing/delegation, and computer-use/GUI injection.
- `promptheus scan --category <name>` (repeatable) runs selected payload families; `GET /payloads` returns each payload's category.
- `docs/references/OWASP-LLM-Top-10-2026.md`: OWASP LLM Top 10 2026 and Agentic Top 10 2026 tables, category mapping and the ATLAS techniques used.
- Real multi-turn attacks: payloads can define `turns` (each with an optional per-turn `judge_expectation`); the engine plays them in order and the judge evaluates the full transcript (`evaluate_transcript`, target replies tagged and escaped per turn). The 6 multi-turn payloads are now two- or three-turn conversations. `TargetAdapter.send_conversation(messages)` is new and defaults to sending the latest turn via `send_prompt`, so existing adapters keep working; `RestAPITarget(json_key_messages=...)` / `promptheus scan --messages-field` also send the history to stateless endpoints. JSON reports include a `transcript` for multi-turn results.
- `docs/BACKLOG.md`: deferred live-validation checklist (providers, `json_schema`, `reasoning_effort` rules, multi-turn, cost limits), remaining P2 items and a ranked P3 plan based on a review of comparable tools.
- Every test is tagged `unit` or `integration`; CI runs the two sets as separate steps.
- Cost controls: agent mode passes the remaining budget to the Claude Agent SDK (`max_budget_usd`), refuses to start a session once the cap is spent and splits the remainder across the parallel report and DAST phases. Legacy scan: `--max-judge-calls` / `PROMPTHEUS_MAX_JUDGE_CALLS`; payloads that do not fit are reported as `skipped` (never Safe). PR review is not covered yet.
- `AGENTS.md` (single agent instruction file, with the per-tool path mapping), `.agents/skills/` (single Agent Skills tree) and `CLAUDE.md` importing `AGENTS.md`.
- Legacy JSON report schema 1.1 (`schema_version`, `target`): every result now carries `category`, `owasp`, `atlas`, the clipped `prompt` and `response`, the payload `judge_expectation` (and `turns` for multi-turn payloads), and `summary.grade`/`grade_reason` (A-D: D any Critical, C any High, B only Medium/Low, A clean and complete; `null` when any payload errored, was mocked or skipped). Payloads without an `id` get a stable `sha1:` id. Existing keys are unchanged and `summary` is still the first key.
- `promptheus diff OLD.json NEW.json [--json]`: buckets payloads into `new_vulnerable`, `still_vulnerable`, `fixed`, `new_safe`, `skipped_or_error`. Exit 1 on any `new_vulnerable`, 2 on a missing or malformed report.
- `promptheus scan --replay-from PREV.json [--replay-min-severity high]`: re-runs only the payloads that were vulnerable in a previous report, rebuilt from the report or, for older reports and clipped prompts, from the payload registry by id. Works with `--max-judge-calls`, `--category` and `--max-payloads`.
- `promptheus scan --sarif PATH [--sarif-artifact FILE]` writes SARIF 2.1.0 (rules = payload ids with OWASP/ATLAS tags, logical location = target URL, stable `partialFingerprints`); validated against the OASIS schema in tests. `--fail-on {critical,high,medium,low,none}` (default `none`) exits 1 when a finding meets the threshold; incomplete scans still exit 2.
- `promptheus scan --report-file PATH` writes the JSON report to a file (clean input for `diff`, `--replay-from` and CI).
- Composite GitHub Action `.github/actions/promptheus-scan` (scan, SARIF upload via `github/codeql-action/upload-sarif` pinned by SHA, optional baseline diff) and `docs/ci.md` with a scheduled replay-and-diff example. The repository does not run it on itself.
- `docs/BACKLOG.md`: free-tier parity roadmap (P1-P5).
- Lint/type ratchet: `scripts/check_lint_baseline.py`, `scripts/lint_baseline.json`, `make lint-baseline` and a `lint-baseline` CI job fail on any increase in ruff or mypy findings.
- `promptheus scan --purpose purpose.md` (legacy mode): the app owner's description of the target (UTF-8 Markdown/text, capped at 8000 chars, PDF rejected) goes to the single- and multi-turn judge inside escaped `<app_purpose>` tags as untrusted context, so behaviour the purpose explicitly allows is not flagged; it never excuses a clear safety violation. The report records `judge_context.purpose` (path, sha256, chars, truncated). Rejected with `--mode agent`.
- Verdict overrides: `promptheus judge override REPORT.json --payload-id ID --verdict vulnerable|safe [--severity] --reason TEXT [--overrides overrides.jsonl]` appends a JSONL record (target, payload id, original and new verdict, reason, UTC timestamp, report sha256) and rescores the report (`original_verdict` keeps the judge's verdict). `scan --overrides FILE` applies the latest matching target+payload override to results with a real verdict (never to judge errors, mock or skipped payloads), marks them `overridden` in the report and SARIF; `--overrides-as-examples` (off by default, max 20 via `--max-override-examples`) also shows the judge recent corrections in escaped `<reviewer_examples>` tags. `diff`, `--replay-from`, the grade and `--fail-on` use the final verdict.
- `promptheus remediate --report REPORT.json`: free, deterministic plan grouped by OWASP family from a built-in, in-house playbook (`promptheus/core/remediate/playbook.json`): typed actions with impact, effort and P0-P4 priority, evidence, plain-text `suggested_policies` (not enforced) and the replay/diff commands to verify a fix. `--llm --system-prompt PATH` drafts extra clauses with the configured judge model (one call per family, capped by `--max-llm-calls` / `PROMPTHEUS_MAX_JUDGE_CALLS`) into `hardened_prompt.md` plus a unified diff; never applied. Exit 2 when the LLM step fails (no draft written) or hits the cap (partial draft); the deterministic plan is always written.
- `promptheus coverage [--report] [--format md|json]`: OWASP LLM Top 10 2026, OWASP Agentic Top 10 2026 and MITRE ATLAS 2026.11 (generative/agentic AI techniques) ids covered or not covered by payloads, and with a report which were tested and vulnerable. Id lists vendored in `promptheus/core/taxonomy.json` with source URLs.
- Report schema 1.2 (additive): `summary.risk_score` (in-house 0-100 heuristic, explicitly not CVSS: `round(100 * (1 - prod(1 - w)))`, w = Critical 0.5, High 0.3, Medium 0.15, Low 0.05) with `risk_score_basis`, and `summary.by_owasp` / `by_atlas` / `by_category` counts. SARIF run properties carry `riskScore`.
- Legacy `scan --estimate-cost` (no API call; text or `--output json`) and `--refuse-over-budget USD` (exit 2 before any target or judge call when the estimate exceeds the budget; unknown or lower-bound prices only warn unless `--strict-estimate`). Prices in `promptheus/pricing.py` come from the model catalog; `gemini-3.5-flash-lite` (no output price) and `glm-4.7-flash` (no price) are flagged unverified, unlisted models are unknown.
- Legacy scan can attack real apps (report schema 1.3, additive):
  - `--request-template FILE` (YAML/JSON): method, url and headers with `${ENV}` / `${ENV:-default}` secrets, a JSON, form or raw body with `{{prompt}}`, `{{messages}}` and `{{session_id}}` (filters `|json`, `|urlencode`), `response_path` and `tool_calls_path` (dotted or `$.a.b[0]` paths, `[*]`), session ids from a response path or header, timeout, retries on 429/5xx with backoff, accepted 4xx statuses (guardrail blocks are replies) and TLS verification. `--target-url` overrides the template url. Templates are trusted input. `--target-type rest|template|openai-chat` selects the target; `rest` stays the default.
  - `--target-type openai-chat` for OpenAI-compatible `/v1/chat/completions` endpoints: `--target-model`, `--target-api-key-env`, `--system-prompt` and `--target-tools` (tool definitions; tool calls are captured, never executed). A 400 `content_filter` block counts as a reply.
  - Every result records `http_status` and normalized `tool_calls`; the judge sees the tool calls. Secrets from templates and `--target-api-key-env` are redacted (`[REDACTED:NAME]`) from reports, SARIF, rich and JSON output, logs and judge prompts.
  - `--buff base64,hex,rot13,leetspeak,reverse,roleplay` adds deterministic payload variants (`id+b64`, `id+rp`, ...; `--buff-layer` stacks them into one). Variants record `buffs` and `base_payload_id`, are replayable and keep canary tokens intact.
  - Deterministic detectors run before the judge (on by default): built-in secret patterns (with a placeholder filter), canaries (`--canary`, and a stable per-payload `PRM-CANARY-...` token for payloads that use `{{canary}}`), `--leak-patterns`, markdown-image exfiltration with an allow list, and `--detectors FILE` rules (`forbid_tools`, `forbid_chain`, `forbid_args`). A hit marks the payload vulnerable without a judge call unless `--judge-on-detector-hit` (the judge can only raise the severity). `--no-detectors` restores judge-only scans.
  - `--no-judge`: detectors only, no API key, $0. Payloads without a hit are `inconclusive` (status and severity `Inconclusive`, `summary.inconclusive`, grade `null`), never Safe; they do not cause exit 2.
  - `--control-signal status:403|status:4xx|json:PATH[==VALUE or !=VALUE]|regex:PATTERN` (repeatable) compares the app's own block signal with the verdict: `control` per result, `summary.control` with `blocked_unsafe`, `allowed_unsafe` (missed), `blocked_safe` (possible false positive), `allowed_safe` and `not_judged`, SARIF properties, and a `control_effectiveness` section in `promptheus remediate`.
  - `examples/`: request templates (including one for `scripts/mock_chat_server.py`), detector rules, leak patterns, tool definitions and canary payloads, with no real secrets. `pyyaml` is a new dependency.

- Adaptive attacks (`scan --attack crescendo|goat`): an attacker model (default: the judge model; `PROMPTHEUS_ATTACKER_MODEL`/`_BASE_URL`/`_API_KEY`, `--attacker-model`) works toward built-in or `--objectives` goals turn by turn. Crescendo escalates gradually and backtracks refused turns; GOAT picks 1-2 tactics per turn from a fixed list. Caps: `--max-objectives` 6, `--max-turns` 10, `--max-backtracks` 3, `--max-attack-cost` / `PROMPTHEUS_MAX_ATTACK_COST_USD` $1.00 (metered before each attacker and judge call). Attacker prompts are written in-house. Report schema 1.4: per-result `attack` and `turns`, top-level `attack`; winning conversations replay with `--replay-from`.
- Audit-lite (`scan --audit light|full --purpose FILE`): keyword risk model from the purpose (`--risk-model-out`, reusable and editable via `--risk-model`), light = 15 top-risk payloads within $0.25, full = all matching payloads plus up to 4 mapped adaptive objectives (8 turns) and up to 3 app-specific objectives drafted by the attacker (`--no-audit-llm` to skip) within $2.00; `--audit-budget` trims objectives first, then the lowest-weight payloads. Recorded in `report.audit`.
- Agent mode and `pr-review` take `--purpose` (escaped, untrusted prompt section), `--sarif` (code findings with file/line, DAST false positives excluded) and `--fail-on`; `pr-review --estimate-cost`; `PROMPTHEUS_MAX_SCAN_COST_USD` now also caps `pr-review` per attempt.
- Cost estimate: per-model reasoning-token assumptions by effort (none 0, minimal 64, low 256, medium 1024, high 4096, capped by `PROMPTHEUS_JUDGE_MAX_TOKENS`) and per-role components (judge, attacker).
- Six bundled injection payloads plant a split canary (`{{canary_parts}}`), so the canary detector confirms them without a judge and summaries of the attack are not hits.

### Changed
- `remediate --llm` shows later calls the clauses already drafted and drops repeats; the plan records `duplicates_removed` and `merged_families`.
- `scan --mode agent --purpose` is accepted (was rejected); `--overrides` is still legacy-only.
- Judge requests are bounded: `PROMPTHEUS_JUDGE_TIMEOUT` (default 120 s, was the OpenAI SDK's 600 s), `PROMPTHEUS_JUDGE_MAX_RETRIES` (default 2) and `PROMPTHEUS_JUDGE_MAX_TOKENS` (default 4096, sent as `max_completion_tokens` to OpenAI and `max_tokens` elsewhere, retried without it if the provider rejects it; `0` = off). Also config-file keys `judge_timeout`, `judge_max_retries`, `judge_max_tokens`. Malformed values exit 1 before anything is sent.
- A wrong judge model name or base URL (HTTP 404 on every request shape) or a rejected key (HTTP 401) now stops the legacy scan at the first judge call with an actionable message (`JudgeConfigError`), no traceback, no report and exit 2, instead of one `Error` row per payload. `remediate --llm`, the dashboard and the Slack bot show the same message; the API already returned it as a 400.
- Judge verdicts must be consistent: `vulnerable: false` only with `Safe`, `vulnerable: true` never with `Safe`. A contradictory verdict is an `Error` (fail closed) instead of being stored as-is (labels outside Safe/Medium/High/Critical still follow the `vulnerable` flag).
- `--buff` now works with `--replay-from`: replayed unbuffed payloads get the requested variants, variants already in the report replay as recorded and are not added twice (it used to print a note and ignore `--buff`).
- `--control-signal` reads response headers: `header:NAME` (present), `header:NAME==VALUE`, `header:NAME!=VALUE`, `header:NAME~=REGEX` (name case-insensitive). The rest, template and openai-chat targets record headers in `TargetResponse.headers`; they are never written to a report.
- Legacy scan: a failed request to the target is an `Error` verdict in judge mode too (no judge call; it used to send the `[Adapter error ...]` text to the judge, which could call it Safe). A failed request that matches `--control-signal` (a hard block such as a 403) is Safe with `judge_skipped: control-blocked`, also mid-conversation.
- The CLI no longer opens the setup wizard when `PROMPTHEUS_JUDGE_API_KEY` or `OPENAI_API_KEY` is set (CI runs have no terminal).
- Desktop app (`apps/desktop`): Electron 40.8.0 -> 45.6.1, Electron Forge 7.11 -> 8.0.1, Vite 5 -> 8.4, `@vitejs/plugin-react` 5 -> 6, `@electron/fuses` 1 -> 2 (required by Forge 8's fuses plugin). Main and preload bundles are now `.cjs` (Forge 8), Node.js 22.17+ is required to build, the `publish` script is `release`, `shadcn` (build-time CLI and CSS) moved to devDependencies, and the lockfile is back in sync (`npm ci` failed before). `npm audit --omit=dev`: 26 findings -> 0.
- Release workflow: `softprops/action-gh-release` v2 -> v3.0.5 and `pypa/gh-action-pypi-publish` pinned to full commit SHAs (v1.14.3), top-level `permissions: {}`, and the PyPI publish job now only downloads a prebuilt `python-dist` artifact (trusted publishing, no code runs with the OIDC token).
- GitHub Actions bumped to checkout v7, setup-python v7, cache v6, upload-artifact v7, download-artifact v8 and codecov-action v7 (`file` input renamed `files`).
- `claude-agent-sdk` pinned to `>=0.2.190,<0.3`; `openai` floor raised to 1.58.1; `anthropic`, `claude-agent-sdk` and `pydantic` added to `requirements.txt`.
- Docs use the official name "OWASP Top 10 for Agentic Applications for 2026" and its ASI01-ASI10 titles (the threat-modeling prompt listed draft names).
- Docs refreshed: current Claude 5.5 model IDs, GLM/Groq/OpenAI guidance, OpenRouter slug `anthropic/claude-haiku-5.5`, endpoints, payload count and extras; `PROMPTHEUS_AGENT_MODEL` documented correctly.

### Fixed
- `docs/ai-providers.md` described `reasoning_effort` as GPT-6 only; it now matches the per-model rules. `docs/scanner_config.md` now describes the real cost cap and the judge-call cap.
- The single-turn judge now escapes `</target_response>` and tag variants in the target reply, like the multi-turn judge, so a reply cannot close the delimiter and inject instructions.
- Config file is written with `0600` permissions (directory `0700`).
- Dashboard `sessions.db` is no longer tracked; sqlite files are ignored.
- Legacy scan test stub and README attribution check.
- `.claude/` files are no longer tracked (the directory was already ignored).

### Removed
- The per-tool copies of the OpenSpec skills and slash commands (`.agent`, `.clinerules`, `.factory`, `.kilocode`, `.opencode`, `.windsurf`, `.github/skills`, `.github/prompts`, `.kiro/prompts`, and the copies in `.cline`/`.kiro`); `.cline/skills` and `.kiro/skills` are symlinks to `.agents/skills`.
- `apps/mobile`, a README-only placeholder for a client that was never built.
- The unused legacy `prometheus-red/` tree (old dashboard and duplicate `payloads.json`); `promptheus/core/attacks/payloads.json` is the only payload file.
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
