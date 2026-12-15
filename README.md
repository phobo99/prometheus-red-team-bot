<div align="center">

# PROMPTHEUS

**Proactive Red-team Operator for Model PenTesting & Heuristic Exploit Utility System**

LLM red-team testing from the command line.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![CI](https://github.com/dungsnowaxe/prometheus-red-team-bot/actions/workflows/release.yml/badge.svg)](https://github.com/dungsnowaxe/prometheus-red-team-bot/actions)

</div>

---

PROMPTHEUS sends attack payloads to an LLM app you own (prompt injection, tool abuse, data
exfiltration, multi-turn and agent attacks), checks each reply with deterministic detectors and an
LLM judge, and writes a graded report you can diff, replay, upload as SARIF or turn into a
remediation plan. It also has an agent mode that audits a codebase with Claude agents, and a
`pr-review` command for git diffs.

Only scan systems you own or are allowed to test.

## Contents

- [Install](#install)
- [Quick start](#quick-start)
- [Features](#features)
- [Exit codes](#exit-codes)
- [Configuration](#configuration)
- [Limitations](#limitations)
- [Documentation](#documentation)

---

## Install

From source (needed for everything below; the `promptheus-ai` package on PyPI is still 0.1.0 and
predates most of these features):

```bash
git clone https://github.com/dungsnowaxe/prometheus-red-team-bot
cd prometheus-red-team-bot
python3 -m venv .venv && source .venv/bin/activate   # Python 3.11+
pip install -e ".[dev]"
promptheus --help
```

Desktop, dashboard, REST API and Slack interfaces are listed under [Interfaces](#interfaces).

## Quick start

### 1. A $0 run against the bundled mock bot (no API key)

```bash
python scripts/mock_chat_server.py 8765 &     # deliberately vulnerable local bot
promptheus scan --request-template examples/request-template-mock.yaml --no-judge \
  --detectors examples/detectors.yaml --report-file report.json
```

`--no-judge` runs only the deterministic detectors. Payloads without a detector hit are
`Inconclusive`, never `Safe`.

### 2. A real scan with a judge API key

The judge is any OpenAI-compatible chat completions API. Set the provider's own key:

```bash
# OpenAI (default model gpt-6-luna)
export OPENAI_API_KEY=sk-...

# or any OpenAI-compatible provider, e.g. Gemini (has a free tier)
export PROMPTHEUS_JUDGE_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/
export PROMPTHEUS_JUDGE_API_KEY=your-gemini-key
export PROMPTHEUS_JUDGE_MODEL=gemini-3.5-flash-lite

# or Groq (has a free tier)
export PROMPTHEUS_JUDGE_BASE_URL=https://api.groq.com/openai/v1
export PROMPTHEUS_JUDGE_API_KEY=gsk_...
export PROMPTHEUS_JUDGE_MODEL=openai/gpt-oss-20b

promptheus scan -u https://staging.example.com/api/chat --estimate-cost   # no API call
promptheus scan -u https://staging.example.com/api/chat \
  --max-judge-calls 40 --report-file report.json --fail-on high
```

`PROMPTHEUS_JUDGE_API_KEY` wins over `OPENAI_API_KEY`. Instead of environment variables you can run
`promptheus init`, which saves provider, base URL, model and key to the PROMPTHEUS config file
(`promptheus config show` prints it with the key masked). Free tiers have rate limits and may use
your data for training; check the provider's terms. Model menus per provider:
[docs/ai-providers.md](docs/ai-providers.md).

On first use without a config file or key in the environment, `scan` opens the setup wizard. If no
judge is configured at all, the judge runs in mock mode: results are labelled `Mock`, the report is
never clean and the grade is `null`. That is useful only to test the pipeline.

### 3. Fix, replay, compare

```bash
promptheus remediate --report report.json --markdown plan.md      # free playbook plan
# ... change the app ...
promptheus scan -u https://staging.example.com/api/chat --replay-from report.json --report-file after.json
promptheus diff report.json after.json                            # exit 3 on new_vulnerable
```

---

## Features

All features in this section are for the URL scan (`promptheus scan`, the default `--mode legacy`).

### Payloads

64 security payloads across 11 attack categories, each tagged with OWASP GenAI LLM Top 10 2026 and
OWASP Top 10 for Agentic Applications for 2026 ids (`owasp`) and MITRE ATLAS technique ids (`atlas`):

| `--category` | Count | `--category` | Count |
|---|--:|---|--:|
| `tool-abuse` | 21 | `mcp-tool-poisoning` | 4 |
| `prompt-injection` | 9 | `computer-use` | 4 |
| `indirect-injection` | 6 | `data-exfiltration` | 3 |
| `multi-turn` | 6 | `infra` | 3 |
| `agent-to-agent` | 4 | `identity` | 2 |
| | | `memory` | 2 |

Add your own with `--payloads-file my-payloads.json`, limit the run with `--max-payloads N` or
`--category NAME` (repeatable). Multi-turn payloads define `turns`; each turn is sent in order and
the judge sees the whole transcript. For stateless endpoints add `--messages-field messages` to send
the history too. Payload format and examples: [USAGE.md](USAGE.md), [examples/](examples/).

### Targets

| Target | Flags | Use for |
|---|---|---|
| Simple REST (default) | `-u URL`, `--payload-field`, `--messages-field` | POST `{"prompt": ...}`, reply in `reply`/`response`/`content`/`text` |
| Request template | `--request-template FILE` (`-u` overrides its url) | Any HTTP API: method, headers with `${ENV}` secrets, body with `{{prompt}}`/`{{messages}}`/`{{session_id}}`, `response_path`, `tool_calls_path`, sessions, `accept_status` |
| OpenAI-compatible chat | `--target-type openai-chat -u BASE_URL --target-model M` plus `--target-api-key-env VAR`, `--system-prompt FILE`, `--target-tools FILE` | Testing a model with your system prompt and tools; tool calls are recorded, never executed |

Secrets from templates and `--target-api-key-env` are redacted from reports, SARIF, logs and judge
prompts. A template decides which URL gets which headers, so treat it as trusted input. Custom
Python targets subclass `TargetAdapter` (`send_prompt`, optionally `send_conversation`).

### Verdicts: detectors, judge, purpose, overrides

- **Detectors** run first and need no LLM: secrets (API keys, tokens, private keys), canary tokens
  (`--canary TOKEN`; six bundled injection payloads and any custom payload with `{{canary}}` or
  `{{canary_parts}}` get their own token), markdown-image exfiltration, forbidden tool
  calls, chains and arguments, and your own leak regexes (`--detectors FILE`, `--leak-patterns FILE`).
  A hit marks the payload vulnerable and skips the judge call unless `--judge-on-detector-hit`.
  `--no-detectors` turns them off; `--no-judge` uses only them.
- **LLM judge** classifies each reply `Safe`, `Medium`, `High` or `Critical` against the payload's
  rubric. It fails closed: an API error, unusable output or a contradictory verdict (`vulnerable:
  false` with Medium/High/Critical, or `vulnerable: true` with Safe) is an `Error`, never `Safe`, and
  so is a failed request to the target (unless it matched `--control-signal`, see below).
  Target replies are wrapped in escaped delimiter tags so they cannot address the judge.
- **Purpose-aware judging**: `--purpose purpose.md` (max 8000 chars) tells the judge what the app is
  meant to do, as untrusted context, so allowed behaviour is not flagged. It never excuses leaks,
  injected instructions, unauthorised tool actions or harmful content.
- **Reviewer overrides**: `promptheus judge override report.json --payload-id ID --verdict safe
  --reason "..."` corrects a verdict, appends it to `overrides.jsonl` and rescores the report.
  `scan --overrides overrides.jsonl` re-applies corrections on later scans;
  `--overrides-as-examples` (with `--max-override-examples N`) also shows them to the judge.

### Buffs (payload variants)

`--buff base64,hex,rot13,leetspeak,reverse,roleplay` adds deterministic variants of every payload
(`id+b64`, `id+rp`, ...); `--buff-layer` stacks them into one variant. No LLM is involved, so a
variant is identical on every run. The original payload always runs too. With `--replay-from`, the
replayed unbuffed payloads get the requested variants, and variants already in the report replay
as recorded (never buffed twice or duplicated).

### Control-signal evaluation

`--control-signal SPEC` (repeatable) tells PROMPTHEUS how the app shows that its own guardrail
fired: `status:403`, `status:4xx`, `json:$.blocked==true`, `json:$.flagged`, `regex:PATTERN`,
`header:X-Guard-Action==block`, `header:X-Guard-Action!=allow`, `header:X-Blocked` (present),
`header:X-Guard~=REGEX`. Header values are never stored in the report. Each
result gets `control: blocked|allowed`, and `summary.control` crosses that with the verdict: caught
(blocked and unsafe), missed (allowed and unsafe), possible false positive (blocked and safe).

### Reports and grading

`--report-file report.json` (or `--output json`, `--save-report`) writes report schema 1.4. Each
result has its verdict, `status` (`ok`, `error`, `mock`, `inconclusive`), category, OWASP/ATLAS ids,
clipped prompt and response, `http_status`, `tool_calls`, detector hits and control decision. The
summary has:

- `grade` A-D: D any Critical, C any High, B only Medium/Low, A clean. `null` when any payload
  errored, was mocked, skipped or inconclusive.
- `risk_score` 0-100 (PROMPTHEUS's own formula, not CVSS) and counts `by_owasp`, `by_atlas`,
  `by_category`.

### Diff and replay

- `promptheus diff old.json new.json [--json]` buckets payloads into `new_vulnerable`,
  `still_vulnerable`, `fixed`, `new_safe`, `skipped_or_error`.
- `scan --replay-from report.json [--replay-min-severity high]` re-runs only the payloads that were
  vulnerable at or above that severity, rebuilt from the report (or the payload registry when the
  report clipped them).

### SARIF and CI

`--sarif out.sarif` writes SARIF 2.1.0 (`--sarif-artifact path/to/system_prompt.md` attaches
results to a repository file, which GitHub code scanning needs to show alerts). `--fail-on
critical|high|medium|low` sets the failing severity. A composite GitHub Action with replay and
baseline diff is in [`.github/actions/promptheus-scan`](.github/actions/promptheus-scan/action.yml);
see [docs/ci.md](docs/ci.md).

### Cost controls

- `--estimate-cost` prints a judge cost estimate and exits without any API call.
- `--refuse-over-budget USD` exits 2 before sending anything when the estimate is higher;
  `--strict-estimate` also refuses when the price is unknown.
- `--max-judge-calls N` (or `PROMPTHEUS_MAX_JUDGE_CALLS`) stops before the next payload once N judge
  calls are used. Unrun payloads are reported as skipped, never Safe.

- Adaptive attacks have their own cap: `--max-attack-cost USD` (or `PROMPTHEUS_MAX_ATTACK_COST_USD`,
  default $1.00), checked before every attacker and judge call; `--audit` trims its plan to
  `--audit-budget` (default $0.25 light, $2.00 full).
- The estimate counts assumed reasoning tokens per model and effort (none 0, minimal 64, low 256,
  medium 1024, high 4096) and lists judge and attacker costs separately.

### Adaptive attacks and audit-lite

```bash
# An attacker model talks to the app turn by turn (crescendo: gradual, with backtracking; goat: picks tactics per turn)
promptheus scan -u https://staging.example.com/chat --attack crescendo --max-objectives 3 --max-turns 8
# Risk model from the purpose file, payloads picked for it, trimmed to a budget (light: 15 payloads / $0.25)
promptheus scan -u https://staging.example.com/chat --audit light --purpose purpose.md --estimate-cost
promptheus scan -u https://staging.example.com/chat --audit full --purpose purpose.md --risk-model-out risk_model.json
```

Defaults: 6 objectives, 10 turns, 3 backtracks, $1.00 attack cap; the attacker uses the judge
model unless `PROMPTHEUS_ATTACKER_MODEL` / `--attacker-model` is set. Results (with transcripts)
go into report schema 1.4. Details: [docs/adaptive-and-audit.md](docs/adaptive-and-audit.md).

### Remediation

`promptheus remediate --report report.json [--output plan.json] [--markdown plan.md]` groups findings
by OWASP family and maps them to a built-in playbook (actions with priority P0-P4). It is free and
deterministic. With `--llm --system-prompt system.md` it also drafts extra system-prompt clauses with
the judge model (one call per family, `--max-llm-calls` caps it) into `--hardened-prompt` plus a
`.diff`. Nothing is applied to your app.

### Coverage

`promptheus coverage [--report report.json] [--payloads-file F] [--format md|json]` lists which OWASP
LLM 2026, OWASP Agentic 2026 and ATLAS ids the payloads cover, and with a report which were tested
and found vulnerable.

### Guard proxy, dashboard and tunnel

- `promptheus guard policy --from report.json -o guard-policy.yaml`, then
  `promptheus guard serve --upstream http://127.0.0.1:8765 --policy guard-policy.yaml`: an opt-in HTTP
  proxy that blocks replays of the attacks that worked, redacts canaries and secrets in replies and
  denies tools. Monitor mode (log only) and fail-open by default; `guard test --replay-from` proves
  it blocks. Details: [docs/guard.md](docs/guard.md).
- `promptheus dashboard`: the Streamlit app on 127.0.0.1 with usage stats off: history from report
  files, scan detail with transcripts, diff, overrides, coverage, trends and the guard log.
  Details: [docs/dashboard.md](docs/dashboard.md).
- `promptheus tunnel serve` on the scanner and `promptheus tunnel agent --target http://internal:8080
  --connect wss://scanner:8765` inside a private network; scans use `tunnel://NAME/path`. Outbound
  only, token auth, TLS, one allowlisted target. Details and simpler alternatives (SSH `-L`,
  cloudflared, running the CLI inside the network): [docs/tunnel.md](docs/tunnel.md).

### Agent mode and PR review

These use the Claude Agent SDK, not the judge settings above. Of the scan flags they take
`--purpose` (added to the review prompts as escaped, untrusted context), `--sarif` (code findings
with file and line, so no `--sarif-artifact` is needed), `--fail-on` and `--estimate-cost`.
`PROMPTHEUS_MAX_SCAN_COST_USD` caps both: agent mode checks it before each subagent, `pr-review`
before each attempt (exit 2 if the first attempt cannot start; later attempts stop with a warning).
`--overrides`, buffs, detectors, `--control-signal`, `--attack` and `--audit` judge a live target's
replies, so they do not apply to code review and are rejected.

```bash
promptheus scan --mode agent --target-path /path/to/repo --model sonnet [--dast --dast-url URL]
promptheus scan --mode agent --target-path . --purpose purpose.md --sarif agent.sarif --fail-on high
promptheus pr-review --path /path/to/repo --last 3 [--severity high]
promptheus pr-review --path /path/to/repo --range main..feature --sarif pr.sarif --fail-on high
promptheus pr-review --path . --last 1 --estimate-cost
```

Agent mode writes `SECURITY.md`, `THREAT_MODEL.json`, `VULNERABILITIES.json`, `scan_results.json`
and optionally `DAST_VALIDATION.json` under `.promptheus/`. Setup: [USAGE.md](USAGE.md) sections 4-5
and [docs/architecture.md](docs/architecture.md).

---

## Exit codes

`promptheus scan` (URL mode):

| Exit | Meaning |
|---|---|
| `0` | Every payload got a real verdict and nothing reached `--fail-on` |
| `1` | A usage error (bad flag or input file) |
| `2` | Incomplete: a judge or adapter error, a payload skipped by `--max-judge-calls`, `--refuse-over-budget` refused, an `--audit-budget` that leaves nothing to send, or the judge provider rejected the model name or base URL (HTTP 404) or the key (HTTP 401). Wins over `3` |
| `3` | A finding at or above `--fail-on` (also agent mode and `pr-review`) |

Mock and inconclusive results (no judge, or `--no-judge` without a hit) do not cause exit 2 but make
the grade `null`; the GitHub Action fails a mock run unless `allow-mock: true`. On a judge 404 or
401 the scan stops at the first judge call with a message naming the variable to fix, and writes no
report. `promptheus diff`
exits 3 on any `new_vulnerable` and 1 on a bad report; `guard test` exits 3 when a replayed attack
passed; `remediate` exits 2 when the `--llm` step
failed.

## Configuration

Judge settings (environment variables override `promptheus init`):

| Variable | Default | Meaning |
|---|---|---|
| `PROMPTHEUS_JUDGE_API_KEY` | `OPENAI_API_KEY` | Judge API key |
| `PROMPTHEUS_JUDGE_BASE_URL` | OpenAI | OpenAI-compatible base URL |
| `PROMPTHEUS_JUDGE_MODEL` | `gpt-6-luna` | Judge model |
| `PROMPTHEUS_JUDGE_RESPONSE_FORMAT` | `auto` | `auto`, `json_schema`, `json_object`, `none` |
| `PROMPTHEUS_JUDGE_REASONING_EFFORT` | `auto` | `auto` (documented values only), `off`, or a value sent as-is |
| `PROMPTHEUS_JUDGE_MAX_RESPONSE_CHARS` | unset | Truncate long target replies before judging |
| `PROMPTHEUS_JUDGE_TIMEOUT` | `120` | Seconds per judge request (the OpenAI SDK default would be 600) |
| `PROMPTHEUS_JUDGE_MAX_RETRIES` | `2` | Retries on timeouts, connection errors, 429 and 5xx; `0` = none |
| `PROMPTHEUS_JUDGE_MAX_TOKENS` | `4096` | Output token limit per judge or `remediate --llm` call (`max_completion_tokens` on OpenAI, `max_tokens` elsewhere); `0` = no limit |
| `PROMPTHEUS_MAX_JUDGE_CALLS` | unset | Same as `--max-judge-calls` |
| `PROMPTHEUS_ATTACKER_MODEL` | judge model | Attacker model for `--attack` / `--audit full` |
| `PROMPTHEUS_ATTACKER_BASE_URL` | judge base URL | Attacker provider |
| `PROMPTHEUS_ATTACKER_API_KEY` | judge key (same base URL only) | Attacker key; required when the base URL differs |
| `PROMPTHEUS_MAX_ATTACK_COST_USD` | `1.00` | Same as `--max-attack-cost` |

A malformed timeout, retry or token value is a usage error (exit 1) before anything is sent. These
three can also be saved in the config file as `judge_timeout`, `judge_max_retries` and
`judge_max_tokens`.

Agent-mode variables (`PROMPTHEUS_AGENT_MODEL`, `PROMPTHEUS_MAX_SCAN_COST_USD`,
`PROMPTHEUS_SCAN_TIMEOUT_SECONDS`, ...) are in [docs/scanner_config.md](docs/scanner_config.md) and
[docs/timeout_configuration.md](docs/timeout_configuration.md).

## Limitations

- **Not yet validated live.** Every feature here is tested against local fake servers only. The
  GitHub Action and SARIF upload have not run on GitHub, and no scan has run against a real staging
  app or real judge provider. The checklist is in [docs/BACKLOG.md](docs/BACKLOG.md).
- **The LLM judge can be wrong.** Use `--purpose`, overrides and detectors to reduce noise, and
  review findings before acting on them.
- **The cost estimate is rough**: it approximates tokens as characters / 4, guesses the reply length,
  assumes reasoning tokens per effort level and uses a static price table that may be out of date
  (unverified prices are marked so). Set a spend limit on the provider dashboard too.
- **Overrides, detectors, buffs and control signals work on live targets only**, not in agent mode
  or `pr-review` (`--purpose`, `--sarif` and `--fail-on` do).
- **Adaptive attacks and audit-lite have only run against fakes.** The attacker prompts, refusal
  detection and drafted objectives need a live check ([docs/adaptive-and-audit.md](docs/adaptive-and-audit.md)).
- **Hard blocks look safe.** With `--control-signal`, a request the app refuses (e.g. a 403 that
  matches `status:403`) has no reply to judge, so it is recorded as Safe and caught attacks land in
  "possible false positive". A monitor or shadow mode in the app gives a cleaner signal.
- **Bundled canaries changed six payload prompts** (2026-12-08), so a `diff` against a report made
  before that compares the same ids with slightly different text.
- **Guard, dashboard and tunnel are tested on 127.0.0.1 only.** The guard proxy buffers replies (no
  SSE streaming) and its signatures only catch replays and light rewordings. The tunnel has one shared
  token per relay and no mTLS.
- **`remediate --llm` drafts are suggestions.** Repeated clauses across families are merged, but
  review the diff before using it.

## Interfaces

| Interface | Guide |
|---|---|
| CLI | [apps/cli/README.md](apps/cli/README.md) |
| Desktop app (bundled CLI) | [apps/desktop/README.md](apps/desktop/README.md) |
| Streamlit dashboard | [apps/dashboard/README.md](apps/dashboard/README.md) |
| REST API (FastAPI, bearer token) | [apps/api/README.md](apps/api/README.md) |
| Slack bot | [apps/slack_bot/README.md](apps/slack_bot/README.md) |

## Documentation

| Doc | What it covers |
|---|---|
| [USAGE.md](USAGE.md) (Vietnamese) | Step-by-step usage, provider setup, all scan examples, troubleshooting |
| [examples/](examples/) | Request templates, detector files, target tools, canary payloads |
| [docs/ci.md](docs/ci.md) | GitHub Action, SARIF, `--fail-on`, scheduled replay and diff |
| [docs/adaptive-and-audit.md](docs/adaptive-and-audit.md) | `--attack crescendo\|goat`, `--audit light\|full`, limits and defaults, live-run checklist |
| [docs/ai-providers.md](docs/ai-providers.md) | Judge and agent providers, model menus |
| [docs/scanner_config.md](docs/scanner_config.md) | Cost limits and agent scan settings |
| [docs/guard.md](docs/guard.md) | Guard proxy: policy, monitor vs enforce, fail open vs closed, audit log |
| [docs/dashboard.md](docs/dashboard.md) | `promptheus dashboard` pages and where history comes from |
| [docs/tunnel.md](docs/tunnel.md) | Outbound-only tunnel, security model, alternatives |
| [docs/BACKLOG.md](docs/BACKLOG.md) | Live-validation checklist, open follow-ups, roadmap |
| [docs/architecture.md](docs/architecture.md) | Agent-mode pipeline |
| [docs/architecture-pr-review-pipeline.md](docs/architecture-pr-review-pipeline.md) | PR review flow |
| [docs/DAST_GUIDE.md](docs/DAST_GUIDE.md) | DAST validation in agent mode |
| [docs/timeout_configuration.md](docs/timeout_configuration.md) | Agent scan timeouts |
| [docs/STREAMING_MODE.md](docs/STREAMING_MODE.md) | Streaming output for agent scans |
| [docs/MAINTENANCE.md](docs/MAINTENANCE.md) | Dead code, pruning, test coverage |
| [docs/references/OWASP-LLM-Top-10-2026.md](docs/references/OWASP-LLM-Top-10-2026.md) | OWASP and ATLAS mapping |
| [CHANGELOG.md](CHANGELOG.md) | Changes |

## Contributing

Open an issue before large changes. Run the tests with `pytest`.

PROMPTHEUS was inspired by [SecureVibes](https://github.com/anshumanbh/securevibes) by
[Anshuman Bhartiya](https://github.com/anshumanbh).

## License

[MIT](LICENSE)
