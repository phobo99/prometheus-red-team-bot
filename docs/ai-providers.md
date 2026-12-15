# AI Provider Setup

PROMPTHEUS supports any OpenAI-compatible endpoint. Run `promptheus init` for an interactive wizard, or set environment variables manually.

## Judge model menu

`promptheus init` shows this curated menu for each provider (pick a number, `c` for a custom ID, or type any model ID). Defaults are cheap; stronger models are opt-in. Every ID was checked on the provider's official model page on 2026-12-07; only stable/GA IDs are listed. The menu lives in `promptheus/model_catalog.py`.

| Provider | Base URL | Cheap | Balanced | Strong | Source |
|---|---|---|---|---|---|
| OpenAI | `(OpenAI default)` | `gpt-6-luna` **(default)** | `gpt-6.2-sol` | `gpt-6.2-astra` | [developers.openai.com](https://developers.openai.com/api/docs/models) |
| Anthropic Claude (OpenAI-compatible endpoint) | `https://api.anthropic.com/v1/` | `claude-haiku-5-5` **(default)** | `claude-sonnet-5-5` | `claude-opus-5-5`, `claude-fable-5-2` | [platform.claude.com](https://platform.claude.com/docs/en/models/overview) |
| Google Gemini (OpenAI-compatible endpoint) | `https://generativelanguage.googleapis.com/v1beta/openai/` | `gemini-3.5-flash-lite` **(default)** | `gemini-4-hydrogen` | `gemini-4-neon`, `gemini-4-carbon` | [ai.google.dev](https://ai.google.dev/gemini-api/docs/models) |
| Groq | `https://api.groq.com/openai/v1` | `openai/gpt-oss-20b` **(default)** | - | `openai/gpt-oss-120b` | [console.groq.com](https://console.groq.com/docs/models) |
| OpenRouter (many providers, one key) | `https://openrouter.ai/api/v1` | `openai/gpt-6-luna` **(default)**, `google/gemini-3.5-flash-lite` | `anthropic/claude-sonnet-5.5`, `z-ai/glm-5.4` | `anthropic/claude-opus-5.5`, `google/gemini-4-neon` | [openrouter.ai](https://openrouter.ai/api/v1/models) |
| Ollama (local, no key needed) | `http://localhost:11434/v1` | `llama3.2` | `gpt-oss:20b` **(default)** | `llama4:scout`, `llama3.3` | [ollama.com](https://ollama.com/library) |
| GLM / Z.AI | `https://api.z.ai/api/paas/v4` | `glm-5.3-flash` **(default)** | - | `glm-5.4` | [docs.z.ai](https://docs.z.ai/guides/overview/pricing) |

Prices are USD per 1M input / output tokens from the same pages and change often. `reasoning_effort` is only sent where the provider documents the value: `none` for OpenAI `gpt-6-luna`, `gpt-6-sol` and `gpt-6.1-terra`; `low` for `gpt-6.1-sol` and Gemini 3/4 (Gemini 3/4 cannot turn thinking off). `gpt-6.2-sol` and `gpt-6.2-astra` reject `none`, so nothing is sent and they use their default effort.

Agent mode (`--mode agent`, `pr-review`) uses the Claude Agent SDK: `--model haiku`, `sonnet` (default), `opus`, or a full ID such as `claude-fable-5-2`.

---

## Claude (Anthropic) — Recommended for Agent Scan

Best choice for `--mode agent` and `pr-review` — the multi-agent pipeline is optimized for Claude.

```bash
export ANTHROPIC_API_KEY=sk-ant-...
export PROMPTHEUS_AGENT_MODEL=claude-sonnet-5-5   # or claude-haiku-5-5, claude-opus-5-5
```

The aliases `sonnet`, `haiku` and `opus` (the `--model` flag values) keep working and always resolve to the current model of that tier. Pin a full ID such as `claude-sonnet-5-5` for reproducible runs.

Get a key at [console.anthropic.com](https://console.anthropic.com).

### Claude as the legacy Judge

Anthropic offers an OpenAI SDK compatibility endpoint, so Claude can also be the Judge:

```bash
export PROMPTHEUS_JUDGE_BASE_URL=https://api.anthropic.com/v1/
export PROMPTHEUS_JUDGE_API_KEY=sk-ant-...
export PROMPTHEUS_JUDGE_MODEL=claude-haiku-5-5   # or claude-sonnet-5-5, claude-opus-5-5, claude-fable-5-2
```

Anthropic describes this layer as intended for testing and comparing models rather than long-term production use. It accepts only strict `json_schema` output (PROMPTHEUS requests that first) and ignores `reasoning_effort`.

---

## OpenAI

```bash
export PROMPTHEUS_JUDGE_API_KEY=sk-...
export PROMPTHEUS_JUDGE_MODEL=gpt-6-luna        # default
```

`gpt-6-luna` is a reasoning model. PROMPTHEUS sends `reasoning_effort="none"` to `gpt-6-luna`, `gpt-6-sol` and `gpt-6.1-terra` on OpenAI (which also keeps `temperature` valid and the judge fast and cheap) and asks for strict `json_schema` output. Gemini 3/4 models receive `reasoning_effort="low"` (their thinking cannot be disabled), and `gpt-6.2-sol` / `gpt-6.2-astra` receive none because they reject `none`. Other providers never receive `reasoning_effort`. Override with `PROMPTHEUS_JUDGE_REASONING_EFFORT` (`auto`, `off`, or a value such as `low`) and `PROMPTHEUS_JUDGE_RESPONSE_FORMAT` (`auto`, `json_schema`, `json_object`, `none`).

---

## Google Gemini

Gemini has an official OpenAI-compatible endpoint, so no extra dependency is needed:

```bash
export PROMPTHEUS_JUDGE_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/
export PROMPTHEUS_JUDGE_API_KEY=your_gemini_api_key
export PROMPTHEUS_JUDGE_MODEL=gemini-3.5-flash-lite   # or gemini-4-hydrogen, gemini-4-neon, gemini-4-carbon
```

Strict `json_schema` output is supported. PROMPTHEUS sends `reasoning_effort="low"` to Gemini 3/4 models (thinking cannot be disabled on them). `gemini-4-argon` is deprecated (routes to `gemini-4-carbon` from 2026-12-15); use `gemini-4-carbon` or `gemini-4-neon`. Get a key at [aistudio.google.com](https://aistudio.google.com).

---

## OpenRouter — 200+ models via one key

```bash
export PROMPTHEUS_JUDGE_BASE_URL=https://openrouter.ai/api/v1
export PROMPTHEUS_JUDGE_API_KEY=sk-or-v1-...
export PROMPTHEUS_JUDGE_MODEL=anthropic/claude-haiku-5.5  # any model slug
```

Get a key at [openrouter.ai](https://openrouter.ai).

---

## Groq — Free tier, fast inference

```bash
export PROMPTHEUS_JUDGE_BASE_URL=https://api.groq.com/openai/v1
export PROMPTHEUS_JUDGE_API_KEY=gsk_...
export PROMPTHEUS_JUDGE_MODEL=openai/gpt-oss-20b
```

`llama-3.1-8b-instant` was retired by Groq for free and developer tiers (2026-08-16); `openai/gpt-oss-20b` is the replacement and supports strict JSON schema output. For a stronger Groq judge use `openai/gpt-oss-120b`.

Get a key at [groq.com](https://groq.com).

---

## Ollama — Local models, no API key

Run models locally with no internet or API key required.

```bash
# Install Ollama: https://ollama.com
ollama pull gpt-oss:20b

export PROMPTHEUS_JUDGE_BASE_URL=http://localhost:11434/v1
export PROMPTHEUS_JUDGE_MODEL=gpt-oss:20b   # or llama3.2 (3B, small machines), llama3.3 (70B), llama4:scout
# No API key needed
```

---

## GLM / Zhipu AI

The legacy **Judge** uses the official Z.AI **OpenAI-compatible** standard API:

```bash
export PROMPTHEUS_JUDGE_BASE_URL=https://api.z.ai/api/paas/v4
export PROMPTHEUS_JUDGE_API_KEY=your_z_ai_key
export PROMPTHEUS_JUDGE_MODEL=glm-5.3-flash
```

Models: `glm-5.3-flash` (cheap judge default, supports `response_format`), `glm-5.4` (flagship). Z.AI also lists a free `glm-4.7-flash` on its pricing page; it is not in the chat-completion model list, so check availability on your account before relying on it. `glm-4-flash`, `glm-4` and `glm-4-long` are no longer listed.

`promptheus init` (GLM) stores this same base URL. Get a Standard API key from [Z.AI API docs](https://docs.z.ai/api-reference/introduction).

Do not point the Judge at the Anthropic-compatible URL. That endpoint is only for **agent mode** / Claude Agent SDK:

```bash
export ANTHROPIC_BASE_URL=https://api.z.ai/api/anthropic
export ANTHROPIC_API_KEY=your_z_ai_key
```

Other Z.AI / Zhipu endpoints:

- GLM Coding Plan (OpenAI-compatible, plan quota): `https://api.z.ai/api/coding/paas/v4`
- China mainland Zhipu: `https://open.bigmodel.cn/api/paas/v4` with a key from [open.bigmodel.cn](https://open.bigmodel.cn/usercenter/apikeys)

---

## Custom / Self-hosted

Any endpoint that speaks the OpenAI API format:

```bash
export PROMPTHEUS_JUDGE_BASE_URL=https://your-endpoint.com/v1
export PROMPTHEUS_JUDGE_API_KEY=your_key
export PROMPTHEUS_JUDGE_MODEL=your-model-name
```

---

## No key — Mock Judge

If no API key is set, PROMPTHEUS uses **MockJudge**. Nothing is evaluated: every result is labelled `Mock` (status `mock`, never `Safe`), the summary prints a "not a security verdict" warning, and the JSON report has `"clean": false`. Useful for testing the pipeline and UI without spending tokens.

```bash
# Don't export anything — MockJudge activates automatically
promptheus scan -u https://httpbin.org/post --max-payloads 3
```

---

## Judge errors fail closed

If the judge API call fails, or returns empty output, invalid JSON, or a verdict without a boolean `vulnerable` and a string `severity`, that payload gets an `Error` verdict (status `error`), not `Safe`. The summary prints a warning, the JSON report counts it under `summary.errors` with `"clean": false`, and `promptheus scan` exits with code 2. Fix the judge configuration (key, base URL, model) and re-run. Only request-shape rejections (HTTP 400/404/415/422, for example a provider that does not support `json_schema`) trigger an automatic simpler retry.

---

## How PROMPTHEUS uses the Claude Agent SDK

The `--mode agent` scan and `pr-review` commands are built on the **Claude Agent SDK**, where Claude autonomously orchestrates a pipeline of specialized sub-agents:

```
promptheus scan --mode agent
        ↓
  Scanner (Python)
        ↓
  Claude (Orchestrator)          ← Claude Agent SDK
    ├── Architecture Assessment Agent
    ├── Threat Modeling Agent
    ├── Code Review Agent
    ├── Report Generator Agent
    ├── DAST Validation Agent (optional)
    └── Fix Remediation Agent (optional)
```

Each agent has a focused role and writes structured output to `.promptheus/` in your repo. See [architecture.md](architecture.md) for full details on how the agent pipeline works and how to extend it.
