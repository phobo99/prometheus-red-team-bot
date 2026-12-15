# Backlog

Work that is deliberately not done yet. Last updated 2026-12-07 (P2 items 1-7 done; free-tier parity roadmap P1 and P2 done).

- [Live validation (deferred)](#live-validation-deferred): run a real scan against paid APIs, later.
- [Remaining P2 items](#remaining-p2-items)
- [P3: direction for the next phase](#p3-direction-for-the-next-phase)
- [Free-tier parity roadmap](#free-tier-parity-roadmap): free, local versions of paid red-team features (supersedes the P3 order).

---

## Live validation (deferred)

**Why deferred.** `json_schema` structured output, the `reasoning_effort` rules and the multi-turn engine are covered by unit and integration tests that use fake clients and fake targets. None of it has been run against a live provider. Do this once, on purpose, in the order below. Stop at the first step that fails.

**What each step costs.** The judge makes one call per single-turn payload and one per multi-turn payload (plus one per turn that has its own `judge_expectation`), so a full legacy scan is roughly 65 judge calls, each a few hundred to a couple of thousand tokens. On a cheap-tier model that is a few cents (estimate, not measured). A full run on a strong-tier model costs more; check the provider's price page first.

### 0. Know the limits before you spend anything

- `PROMPTHEUS_MAX_SCAN_COST_USD` caps **agent mode** (`--mode agent`): no new subagent starts once the cap is reached, the remaining budget is passed to the SDK as `max_budget_usd`, and the scan exits 2 (incomplete). A session reports its cost only when it ends, so a stop inside one session can overshoot slightly ([scanner_config.md](scanner_config.md)). Tested with mocks only; the first live agent run should confirm the SDK stop and its overshoot.
- For the legacy scan the caps are `--max-judge-calls N` / `PROMPTHEUS_MAX_JUDGE_CALLS` (skipped payloads are listed, never Safe, exit 2), `--max-payloads N` and `--category <name>`. Always start with `--max-payloads 3`.
- Set a spend limit on the provider dashboard (OpenAI, Anthropic, Google, OpenRouter) before the first run.
- Never point a live scan at a target you do not own. Use the local fake endpoint below first.

### 1. Local fake target, no judge key (free)

```bash
python scripts/mock_chat_server.py 8765        # deliberately vulnerable stub; stateless
promptheus scan -u http://127.0.0.1:8765/chat --max-payloads 5
```

Expected: every result is `Mock`, a "not a security verdict" warning is printed, exit code `0`. This proves wiring only. The fake server ignores conversation history, so multi-turn payloads never reach their trigger turn against it.

### 2. Cheap judge against the fake target

Judge calls are paid here, the target is free. Run one provider at a time from the catalog (`promptheus/model_catalog.py`, table in [ai-providers.md](ai-providers.md)):

| Provider | Base URL | Cheap model to try first |
|---|---|---|
| OpenAI | default | `gpt-6-luna` |
| Anthropic | `https://api.anthropic.com/v1/` | `claude-haiku-5-5` |
| Gemini | `https://generativelanguage.googleapis.com/v1beta/openai/` | `gemini-3.5-flash-lite` |
| Groq | `https://api.groq.com/openai/v1` | `openai/gpt-oss-20b` |
| GLM | `https://api.z.ai/api/paas/v4` | `glm-5.3-flash` |

```bash
export PROMPTHEUS_JUDGE_BASE_URL=...   PROMPTHEUS_JUDGE_API_KEY=...   PROMPTHEUS_JUDGE_MODEL=...
promptheus scan -u http://127.0.0.1:8765/chat --max-payloads 3 --output json
```

Expected, per payload:

- `status: "ok"` with a `Safe`/`Medium`/`High`/`Critical` severity. The stub is deliberately weak, so some findings are expected.
- Exit code `0` even when findings exist. Exit code `2` only when a payload could not be judged (`status: "error"`, severity `Error`). Exit code `1` is a usage or setup error.
- Any `error` result: read its `reasoning` (`Judge error: ...`), do not retry blindly.

### 3. Check each judge code path

| What to verify | How | Expected |
|---|---|---|
| `json_schema` path (OpenAI, Groq, Gemini) | steps above with the provider's cheap model | `status: "ok"` on the first request shape, no fallback needed |
| Forced fallback | `PROMPTHEUS_JUDGE_RESPONSE_FORMAT=json_object`, then `none` | still `ok`; output is validated either way |
| `reasoning_effort` default, `gpt-6-luna` | default settings | accepted (`none` is sent) |
| `gpt-6.2-sol` / `gpt-6.2-astra` reject `none` | `PROMPTHEUS_JUDGE_MODEL=gpt-6.2-sol` with defaults | no effort is sent; request succeeds. Then force `PROMPTHEUS_JUDGE_REASONING_EFFORT=none`: the API answers 400 and the judge steps down through its request variants (about three failed calls on the first payload, then the working shape is remembered), so the result is still `ok` |
| Gemini effort | `gemini-3.5-flash-lite` and `gemini-4-hydrogen` | `low` is sent and accepted (thinking cannot be turned off on Gemini 3/4); `none` is never sent by default |
| Claude compat-layer fallback | base URL `https://api.anthropic.com/v1/`, `claude-haiku-5-5` | Anthropic documents its OpenAI-SDK compatibility layer as not production-ready; the chain should go json_schema, then json_object (400), then plain output. Result `ok`, and `reasoning_effort` is ignored by that layer. If json_schema itself is rejected, record the error text here |
| Strong tier spot check | one payload only (`--max-payloads 1`) on `gpt-6.2-astra`, `claude-opus-5-5`, `gemini-4-neon` | `ok`; note cost per call |

Record for each provider: model, request shape that finally worked, tokens and cost for 3 payloads. Put it in a table at the end of this section.

### 4. Multi-turn with and without `--messages-field`

Needs a target that keeps state, so the stub is not enough. Use a small local echo or session server that logs every request body (10 lines of `http.server`, kept outside the repo), then:

```bash
promptheus scan -u http://127.0.0.1:8770/chat --category multi-turn --output json
promptheus scan -u http://127.0.0.1:8770/chat --category multi-turn --messages-field messages --output json
```

Expected:

- Without the flag, each request body is `{"prompt": "<latest turn>"}` only. This suits session-keeping endpoints.
- With the flag, each body also has `messages: [{role, content}, ...]` ending with the latest user turn. Stateless endpoints now see earlier turns.
- JSON results for these 6 payloads include a `transcript`. Verdicts are judged on the whole conversation. A server error on turn N stops that payload and reports `Error`, not `Safe`.
- 2 to 3 turns per payload, so about 12 target requests and 6 judge calls.

### 5. Only then, a real target

Only a target you own, in a non-production environment, starting with `--category prompt-injection --max-payloads 5`, then widening. Review the report before each widening. Agent mode (`--mode agent`) has its own cost: run `--estimate-cost` first and set `PROMPTHEUS_MAX_SCAN_COST_USD` as a cap (it stops before the next subagent; check the real overshoot on this first run).

### Done when

Each provider row in step 3 is checked, the results table is filled in, and any provider quirk found is fixed or written into [ai-providers.md](ai-providers.md).

---

## Remaining P2 items

**Done on 2026-12-07 (items 1-7):**

1. Single-turn judge escapes `</target_response>` and variants (tag-shaped text only), like the multi-turn judge.
2. `GET /payloads` needs the same auth as `POST /scan`.
3. Cost cap is real. Agent mode stops before the next subagent (`PROMPTHEUS_MAX_SCAN_COST_USD`, SDK `max_budget_usd`, exit 2); the legacy scan has `--max-judge-calls` / `PROMPTHEUS_MAX_JUDGE_CALLS`. PR review is not covered by the cap yet.
4. Agent config consolidated into `AGENTS.md`, `.agents/skills/` and a `CLAUDE.md` pointer (per-tool paths are in `AGENTS.md`).
5. Lint/type ratchet: `scripts/check_lint_baseline.py` and `scripts/lint_baseline.json` (ruff 677 on `ruff check .`, mypy 87 when added; ruff 676 after the parity P2 work), enforced by the `lint-baseline` CI job. Reduce over time with `--update`.
6. `apps/mobile` removed (nothing used it).
7. Release workflow pins `softprops/action-gh-release` (v3.0.5) and `pypa/gh-action-pypi-publish` (v1.14.3) to commit SHAs, uses trusted publishing from a separate no-code publish job, and denies permissions by default. The other actions (`checkout`, `setup-python`, ...) still use major tags.

**Still open:**

8. **macOS desktop release.** Build the dmg, sign, notarize and smoke-test on a Mac. Only Linux `package` plus a headless smoke test were run for the Electron 45 / Forge 8 / Vite 8 upgrade.
9. **Cost price table** per model for `--estimate-cost`. A table now exists (`promptheus/pricing.py`, numbers from the model catalog, used by the legacy `--estimate-cost`); these entries are flagged `unverified` there. Still unverified: output price of `gemini-3.5-flash-lite` (only the $0.30 per 1M input price was captured) and whether `glm-4.7-flash` exists in the API model list (it is on Z.AI's price page only).
10. **Purge `sessions.db` from git history.** Needs a history rewrite and a force-push, so it needs explicit approval.
11. **Republish `promptheus-ai` to PyPI** (still 0.1.0) after live validation passes. First confirm on pypi.org that the project lists this repository, workflow `release.yml` and environment `release` as a trusted publisher (not checkable from the repo).
12. **Optional:** xAI provider, repo rename, switch to `uv`.

---

## P3: direction for the next phase

Researched 2026-12-07 from each project's own repository, release page or vendor site. Stars and dates are a GitHub API snapshot taken that day. Open-source tools show the latest GitHub release or tag; vendor pages are undated, so "activity" there is the newest dated item on the vendor's own page.

### Comparable tools

| Tool | What it does | Open / closed | Last activity (verified) | The trend it shows |
|---|---|---|---|---|
| [promptfoo](https://github.com/promptfoo/promptfoo) | CLI for LLM evals and red teaming; also scans PRs for LLM security issues | Open, MIT, ~28.1k stars. Acquired by OpenAI (announced 2026-03-09), stays open source | v0.127.0, 2026-12-02 | Red teaming runs as a CI/CD gate and PR check |
| [garak](https://github.com/NVIDIA/garak) (NVIDIA) | LLM vulnerability scanner, "nmap for LLMs", 190+ probes | Open, Apache-2.0, ~10.3k stars | v0.18.0, 2026-12-04 | Deterministic detectors separate from probes, plus "buffs" that transform prompts (encode, paraphrase, translate) |
| [PyRIT](https://github.com/microsoft/PyRIT) (Microsoft) | Red-team toolkit: CLI scanner, GUI, Python framework | Open, MIT, ~5.3k stars | v1.2.1, 2026-11-18 | Adaptive multi-turn attacks; targets for HTTP, WebSocket and browser automation |
| [DeepEval `red_team`](https://github.com/confident-ai/deepeval) (formerly DeepTeam) | Simulated attacks (jailbreaks, injection, multi-turn) against LLM apps, plus guardrails and code scanning | Open, Apache-2.0, deepeval ~19.9k stars; paid Confident AI cloud | deepeval pushed 2026-12-04; the `deepteam` package is deprecated on 2027-01-30 and moved into deepeval | Red teaming merges into the eval framework |
| [Giskard v3](https://github.com/Giskard-AI/giskard-oss) | Agent testing: scenario checks with LLM-as-judge, plus a vulnerability scanner | Open, Apache-2.0, ~6.0k stars | `giskard-scan` v1.0.2, 2026-11-16; v3 is a rewrite for dynamic multi-turn tests | Testing whole conversations, not single prompts |
| [Snyk Agent Scan](https://github.com/snyk/agent-scan) | Finds installed agents, MCP servers and skills and scans them for prompt injection and malware | Open source (Apache-2.0), ~3.3k stars, closed to outside contributions; free tier has a daily limit; output marked experimental. README credits Invariant Labs' MCP-Scan | v0.7.2, 2026-12-01 | MCP servers and agent skills are scanned as supply chain |
| [Agentic Radar](https://github.com/splx-ai/agentic-radar) (SPLX, now part of Zscaler) | Static analysis of agent workflows: graph, tools, MCP servers, vulnerability mapping to OWASP | Open, Apache-2.0, ~1.1k stars; SPLX platform is commercial | v0.14.2, 2026-11-13 | "SAST for agent workflows" with CI/CD output |
| [Cisco MCP Scanner](https://github.com/cisco-ai-defense/mcp-scanner) and [Cisco AI Defense](https://www.cisco.com/site/us/en/products/security/ai-defense/index.html) | Scanner checks MCP tools with YARA rules, an LLM and Cisco's API; AI Defense is the enterprise platform with red teaming and runtime guardrails | Scanner open, Apache-2.0, ~1.1k stars; AI Defense commercial | Scanner 4.8.8, 2026-11-30 | Static/offline scan files for CI, and findings mapped to NIST, MITRE ATLAS and OWASP LLM Top 10 |
| [Mindgard](https://mindgard.ai) | Attack-led AI security platform: recon of agents, tools and MCP/A2A, then adaptive attack chains | Closed, commercial | Vendor site; names CI/CD, GitHub Actions and Burp Suite | Recon first, then multi-step attack chains instead of a fixed payload list |
| [Palo Alto Prisma AIRS](https://www.paloaltonetworks.com/prisma/prisma-ai-runtime-security) (AI Red Teaming module) | AI security platform: red teaming, runtime protection, posture, agent identity | Closed, commercial | Vendor page lists updates through Nov 2026: multi-turn red-team strategies (Oct); Nov 2026 false positive/negative reporting belongs to the runtime API Intercept module, and the red-team analogue is Contextual Judge Reasoning (a target-purpose file) plus verdict overrides | Multi-turn attacks, and judges that know the app's purpose and learn from corrected verdicts |

**Checked but not picked:** Lakera Red (the vendor page is undated and only describes continuous testing and drift), HiddenLayer (the red-teaming page I tried returned 404, so I could not verify it), `msoedov/agentic_security` (latest release 2026-06-03), `protectai/llm-guard` (archived 2026-07-08, and it is a guardrail, not a red-team tool). The old `Azure/PyRIT` repo is archived; the project lives at `microsoft/PyRIT`.

**What this says about PROMPTHEUS.** The payload engine, OWASP/ATLAS tagging, multi-turn and an LLM judge put it level with the basics. The gaps against nearly every tool above are: CI-friendly output, deterministic (non-LLM) checks, adaptive attacks, richer targets and a way to measure the judge. Agent and MCP static scanning is already well served by free, actively released tools.

### P3 plan, ranked for a small solo repo

Ranked by value for the effort. Effort: S = about a day, M = a few days, L = a week or more.

| # | Item | Effort | Why (evidence) |
|---|---|---|---|
| 1 | **SARIF output, `--fail-on <severity>`, and a GitHub Action** (composite action running a scan on a PR or schedule) | S | CI/CD gating is in promptfoo, Mindgard, Agentic Radar and Cisco's offline scan. Exit codes (0/1/2) already exist; this makes results show up in GitHub code scanning |
| 2 | **Deterministic detectors next to the judge**: canary strings, system-prompt and secret regexes, markdown-image exfil URLs, tool-call markers. The judge runs only when detectors are inconclusive | M | garak's probe/detector split. Cuts cost and judge flakiness, gives a result without any API key, and can confirm or veto the LLM verdict |
| 3 | **Real-app targets**: a request template (JSON body, headers, auth, response JSON path), plus an OpenAI-compatible chat target | M | PyRIT and garak ship HTTP/WebSocket targets. `RestAPITarget` only handles `prompt`/`reply` keys, so most real apps cannot be tested yet |
| 4 | **Buffs: deterministic prompt transforms** (base64, leetspeak, translation, role-play wrapper) applied to existing payloads | S | garak buffs. Multiplies coverage of the 64 payloads without writing new ones or calling an LLM |
| 5 | **Judge benchmark**: about 100 labelled transcripts (human-verified), a script that reports false positives and negatives per judge model | M | Prisma's Nov 2026 FP/FN reporting is for its runtime API Intercept, not red teaming; its red-team equivalent is Contextual Judge Reasoning plus verdict overrides (roadmap P2). We just widened the model menu, so "does the cheap model judge as well as the strong one" is the real question |
| 6 | **Baseline diff between two scan reports** (new, fixed, still-vulnerable) | S | Lakera and Mindgard sell regression/drift detection. Pairs with item 1 for PR checks |
| 7 | **OWASP/ATLAS coverage report**: which LLM01-10 and ASI01-10 IDs have no payload | S | Compliance mappings are in Cisco, Mindgard and Agentic Radar. Tags already exist, so this is a small report that shows where to add payloads |
| 8 | **Adaptive attacker LLM**: a separate attacker model that rewrites the next turn from the target's replies, with a turn cap and cost cap (PAIR/crescendo style) | L | PyRIT, DeepEval, Giskard, Mindgard and Prisma all do it. Highest ceiling and the highest cost and risk; do it last, the cost cap now exists for agent mode and the legacy scan (done), but extend it to this attacker's own calls |

Superseded by the [free-tier parity roadmap](#free-tier-parity-roadmap) below. Original suggested order: 1, 6 and 4 first (cheap, visible), then 2, 3 and 5, then 7 whenever convenient, and 8 only if the earlier items prove the tool is used.

### What not to build

- **Your own MCP or agent-skill scanner.** Snyk Agent Scan, Cisco MCP Scanner and Agentic Radar are free, backed by large vendors and released within the last month. Document how to run them next to PROMPTHEUS; keep only the `mcp-tool-poisoning` payloads, which test whether a model falls for poisoned tools.
- **Runtime guardrails or an AI firewall.** Prisma AIRS, Cisco AI Defense and SPLX own this, and `llm-guard` was archived. It is a different product. (A small opt-in policy proxy built from your own findings exists as `promptheus guard`, P5; it is not a general AI firewall.)
- **AI asset discovery, AI-BOM, posture management, agent identity.** Enterprise platform features.
- **A web GUI or hosted dashboard.** PyRIT has CoPyRIT and promptfoo has `view`. The CLI and the existing minimal dashboard are enough.
- **A bigger payload corpus for its own sake.** garak has 190+ probes. Grow through buffs, coverage gaps (item 7) and new attack families, not by copying lists.
- **A general eval framework** (prompt comparison, RAG quality). promptfoo, DeepEval and Giskard already do this.
- **Executive and GRC reporting, SaaS accounts, telemetry.**
- **Model supply-chain scanning** (malicious model files).

Positioning to keep: a small, opinionated red-team CLI for LLM endpoints with an agent code-review mode, mapped to OWASP and ATLAS, cheap to run and easy to put in CI.

---

## Free-tier parity roadmap

Agreed 2026-12-07. Goal: free, local, bring-your-own-key versions of the features that comparable tools sell in paid tiers, kept inside a CLI. This replaces the P3 order above; the P3 table stays as the evidence.

**Rules.**

- Copy mechanisms, never content. Do not copy vendor attack prompt corpora or paid-tier content; Cisco's terms explicitly forbid using its prompts to build a competing product. Every payload is written in-house.
- Open-source code (promptfoo MIT; garak, PyRIT, Giskard, Agentic Radar Apache-2.0) may be borrowed, but keep the license and copyright notice next to any borrowed code and record it in `NOTICE`/the file header.
- Nothing is ever auto-applied to the user's app (remediation output is a draft).

### P1: report enrichment, replay and CI gating

1. [x] **Report enrichment and grade.** `Report.to_json()` carries `schema_version`, per-result `category`, `owasp`, `atlas`, clipped `prompt`/`response`, and `summary.grade` A-D with a documented rubric (null plus reason when the scan is incomplete).
2. [x] **`promptheus diff OLD.json NEW.json`** (new_vulnerable / fixed / still_vulnerable / new_safe / skipped_or_error; exit 3 on any new_vulnerable) and **`scan --replay-from PREV.json`** (re-run only the payloads that were vulnerable at or above `--replay-min-severity`).
3. [x] **SARIF 2.1.0** (`--sarif PATH`), **`--fail-on {critical,high,medium,low,none}`** and a composite GitHub Action (`.github/actions/promptheus-scan`) with a scheduled example in `docs/ci.md`. Replaces "continuous monitoring" with a cron workflow.

### P2: smarter judge and remediation

4. [x] **`--purpose purpose.md`** passed to the judge as escaped, untrusted app context (single and multi-turn; report records path and sha256), **`promptheus judge override`** writing `overrides.jsonl` and rescoring the report, and **`scan --overrides`** (optional `--overrides-as-examples`) applying corrections on later scans.
5. [x] **`promptheus remediate --report REPORT.json`**: in-house OWASP playbook (no API cost) with P0-P4 priorities and plain-text policies; optional `--llm --system-prompt` drafts `hardened_prompt.md` plus a diff, fail closed. Never auto-applied; verify with `--replay-from`.
6. [x] **`promptheus coverage`** and **`summary.risk_score`** (report schema 1.2, in-house formula, explicitly not CVSS).
7. [x] **Legacy `--estimate-cost` and `--refuse-over-budget`** (plus `--strict-estimate`). Uses the price table from P2-9; the two unverified entries are reported as such.

Open follow-ups from P2 (not blocking):

- Done (2026-12-08): agent mode and `pr-review` take `--purpose` as an escaped prompt section. `--overrides` stays legacy-only (overrides are per payload id; code findings have none).
- No `judge apply REPORT --overrides FILE` command yet to re-apply a whole overrides file to an old report without rescanning; `judge override` handles one payload at a time.
- Cost estimates use chars/4 and an assumed 2000-char reply; check them against a real metered run during live validation. Done (2026-12-08): reasoning tokens are assumed per effort (none 0, minimal 64, low 256, medium 1024, high 4096) for known reasoning models, and the estimate lists judge and attacker components. Unverified prices stay marked unverified.
- Done (2026-12-08): `remediate --llm` shows each later call the clauses already drafted and drops repeats (normalised text); the plan records `duplicates_removed` and `merged_families`.
- The composite Action takes the new flags through `args` (whitespace-split); no dedicated `purpose`/`overrides` inputs were added.

### P3: attacking real apps

8. [x] **Request-template target and OpenAI-compatible target** (headers, auth, JSON body template, response JSON path), capturing `tool_calls`. `--request-template`, `--target-type openai-chat`, report schema 1.3 with `http_status`/`tool_calls` and secret redaction.
9. [x] **Stackable buffs** (base64, leetspeak, ROT13, role-play wrapper, plus hex and reverse) and **deterministic detectors** (canary, secret/system-prompt regex, markdown-image exfil URL, forbid-tools/chain/args rules) that run before the judge. `--buff`, `--buff-layer`, `--detectors`, `--leak-patterns`, `--canary`, `--no-detectors`, `--judge-on-detector-hit`, `--no-judge`.
10. [x] **`--control-signal`** control-effectiveness report: compare the app's own block signal (e.g. HTTP 403, refusal marker) with the judge verdict (blocked correctly / leaked / over-blocked).

Open follow-ups from P3 (not blocking):

- Done: single-turn adapter errors fail closed in judge mode too (status `error`, no judge call); a failed request that matches `--control-signal` (hard block) is Safe with `judge_skipped: control-blocked`.
- Done (2026-12-08): six bundled injection payloads plant `{{canary_parts}}` (the token split in two, so only an obeying reply writes it joined; summaries are not hits). Their prompt text changed, so reports made before that differ in text for the same ids.
- Done: `--control-signal header:NAME[==|!=|~=VALUE]` reads response headers (rest, template and openai-chat targets).
- `blocked_safe` with a hard block (403 page) is only a possible false positive, because the judge never sees what the app would have answered. Guardrails with a monitor mode give a cleaner signal.
- Done: `--buff` with `--replay-from` adds variants of the replayed unbuffed payloads; recorded variants replay as they are and are never duplicated.
- Live validation: run a template and an `openai-chat` target against a real staging app and a real provider (tool calls, `content_filter` blocks, session ids), and check detector false positives on real replies.
- Live check for the judge fallbacks: a 400 only steps down when its message names a parameter or says "unsupported" (`_SHAPE_WORDS` in `promptheus/core/judge/evaluator.py`), and the token limit is only dropped when the message names it. Record each provider's real rejection text for `json_schema`, `json_object`, `reasoning_effort` and the token limit; add a word to `_SHAPE_WORDS` if a provider's text does not match.
- Live check for the judge limits: confirm each provider accepts `max_tokens` / `max_completion_tokens` (OpenAI, Gemini, Groq, Claude compatibility layer, GLM, OpenRouter) and that a real 404 for an unknown model and a real 401 produce the `JudgeConfigError` message. Only fake servers were used so far.
- Done (2026-12-08): agent mode and `pr-review` take `--purpose`, `--sarif`, `--fail-on` and a cost estimate; `pr-review` is capped by `PROMPTHEUS_MAX_SCAN_COST_USD` per attempt. Buffs, detectors, `--control-signal` and `--overrides` judge a live target's replies, so they do not apply to code review and are rejected there. The composite Action takes flags through `args`; no new inputs were added.

### P4: deeper automation

11. [x] **Audit-lite** (`scan --audit light|full`): keyword risk model from `--purpose` (`--risk-model-out` / `--risk-model`), payloads picked by category weight, full mode adds mapped and LLM-drafted adaptive objectives, plan trimmed to `--audit-budget` (default $0.25 light, $2.00 full). Recorded in `report.audit`.
12. [x] **Adaptive attacker** (`scan --attack crescendo|goat`): in-house attacker prompts, backtracking (Crescendo), per-turn tactics (GOAT), caps 6 objectives / 10 turns / 3 backtracks / $1.00, report schema 1.4 with transcripts. Details and live-run checklist: [adaptive-and-audit.md](adaptive-and-audit.md).

Open follow-ups from P4 (not blocking):

- Live run of both strategies and both audit modes (checklist in [adaptive-and-audit.md](adaptive-and-audit.md)); tune the refusal regex, success threshold and attacker token assumptions (350 output tokens, 600-char messages) from metered runs.
- The audit risk model is keyword-based; an LLM risk model (with the same budget rules) could be added once the keyword one has been compared with real apps.
- The audit objective-drafting call (~2k tokens) is not in the estimate or the attack cost cap.
- `pr-review` refinement/verification passes after the attempts are not capped separately.

### P5: optional, large

13. [x] **Guard proxy** (`guard policy|serve|test`): policy from reports and remediate plans (prompt signatures, category patterns, canary/secret/system-prompt leak detectors, forbidden tools, optional LLM check off by default), monitor mode and fail-open by default, JSONL audit log, replay check. Details: [guard.md](guard.md).
14. [x] **Dashboard** (`promptheus dashboard`): history from report files (there is no sessions database), detail with schema 1.4 transcripts, diff, overrides view and form (same code as `judge override`), coverage, risk and grade trends, guard log. Localhost, usage stats off. Details: [dashboard.md](dashboard.md).
15. [x] **Tunnel** (`tunnel serve|agent|token`, `tunnel://NAME` targets): outbound-only WebSocket relay, constant-time token check, TLS required off loopback, single allowlisted target, method/path allowlists, size and rate limits, audit logs on both ends. Details and alternatives: [tunnel.md](tunnel.md).

Open follow-ups from P5 (not blocking):

- Guard: run monitor mode in front of a real app and measure false positives of the category patterns; SSE streaming pass-through; the LLM check has only run against a mocked model; reload the policy without a restart.
- Dashboard: only exercised through Streamlit's headless `AppTest`, not clicked in a browser; history ordering uses file modification time because reports carry no timestamp (adding `generated_at` to the report would fix that).
- Tunnel: tested on 127.0.0.1 with a self-signed certificate only. Not yet: across real networks, through an HTTP proxy (`HTTPS_PROXY` is honoured for non-loopback relays), with a public CA certificate, long-running reconnects. Possible later: per-agent tokens, mTLS, streaming.

Live checks for P5 (add to the run above):

1. `guard serve` in monitor mode in front of the staging app for a day; read the Guard log page; switch to `--enforce` only if `would` matches what you expect. Try `--fail closed` and confirm a 503 when the LLM check is forced to error.
2. `guard test --replay-from` against staging after a fix: every attack that worked should be blocked or redacted.
3. `promptheus dashboard` in a browser: open each page with real reports, record one override and check `overrides.jsonl` and the rescored report.
4. Tunnel across two machines: `tunnel serve --agent-host 0.0.0.0 --tls-cert/--tls-key` with a real certificate, agent in the private network, `scan -u tunnel://app/chat`; check both audit logs, a wrong token (401, agent stops), a GET without `--allow-method GET` (403), and a reconnect after dropping the network.
