# AI Provider Setup

PROMPTHEUS supports any OpenAI-compatible endpoint. Run `promptheus init` for an interactive wizard, or set environment variables manually.

---

## Claude (Anthropic) — Recommended for Agent Scan

Best choice for `--mode agent` and `pr-review` — the multi-agent pipeline is optimized for Claude.

```bash
export ANTHROPIC_API_KEY=sk-ant-...
export PROMPTHEUS_AGENT_MODEL=claude-sonnet-5-5   # or claude-haiku-5-5, claude-opus-5-5
```

The aliases `sonnet`, `haiku` and `opus` (the `--model` flag values) keep working and always resolve to the current model of that tier. Pin a full ID such as `claude-sonnet-5-5` for reproducible runs.

Get a key at [console.anthropic.com](https://console.anthropic.com).

---

## OpenAI

```bash
export PROMPTHEUS_JUDGE_API_KEY=sk-...
export PROMPTHEUS_JUDGE_MODEL=gpt-6-luna        # default
```

`gpt-6-luna` is a reasoning model. PROMPTHEUS sends `reasoning_effort="none"` to OpenAI-hosted GPT-6 models (which also keeps `temperature` valid and the judge fast and cheap) and asks for strict `json_schema` output. Other providers never receive `reasoning_effort`. Override with `PROMPTHEUS_JUDGE_REASONING_EFFORT` (`auto`, `off`, or a value such as `low`) and `PROMPTHEUS_JUDGE_RESPONSE_FORMAT` (`auto`, `json_schema`, `json_object`, `none`).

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

`llama-3.1-8b-instant` was retired by Groq for free and developer tiers (2026-08-16); `openai/gpt-oss-20b` is the replacement and supports strict JSON schema output.

Get a key at [groq.com](https://groq.com).

---

## Ollama — Local models, no API key

Run models locally with no internet or API key required.

```bash
# Install Ollama: https://ollama.com
ollama pull llama3.2

export PROMPTHEUS_JUDGE_BASE_URL=http://localhost:11434/v1
export PROMPTHEUS_JUDGE_MODEL=llama3.2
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
