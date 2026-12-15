# AGENTS.md

Instructions for AI coding agents working in this repository. `CLAUDE.md` only imports this file (`@AGENTS.md`), so this is the single place to edit.

## What this is

PROMPTHEUS (`promptheus-ai` on PyPI) is an LLM red-team and security-audit CLI. Python 3.11+, Typer CLI, FastAPI API, Electron desktop app.

| Path | Purpose |
|---|---|
| `promptheus/` | Core package: attack payloads, engine, LLM judge, agent scanner |
| `apps/cli`, `apps/api`, `apps/desktop`, `apps/slack_bot`, `apps/dashboard` | Delivery surfaces |
| `tests/` | pytest suite (fakes and mocks only, no network) |
| `docs/` | Docs; `docs/BACKLOG.md` is the list of deferred work |
| `openspec/` | Specs and archived changes (OpenSpec) |

## Commands

```bash
pip install -e ".[dev,test]" && pip install -r requirements-dev.txt
pytest                       # full suite, with coverage
pytest -m unit --no-cov -q   # fast subset
ruff check promptheus apps tests
mypy promptheus apps
python scripts/check_lint_baseline.py   # ruff/mypy ratchet (make lint-baseline); CI runs it
```

## Rules

- **No live API calls in tests.** Mock judges, targets and the Claude SDK. Never put keys in the repo.
- **Fail closed.** A payload that was not judged is `Error`, `Mock` or skipped, never `Safe`.
- **Exit codes** (legacy and agent scans): `0` = scan finished (findings are reported, not an error), `2` = incomplete (judge errors, unrun payloads, agent budget stop), `1` = usage or setup error, `3` = a gate the user asked for tripped (`--fail-on`, `diff` found `new_vulnerable`, `guard test` let an attack through). `2` wins over `3`.
- Keep the agent-scan cost cap real: `PROMPTHEUS_MAX_SCAN_COST_USD` stops before the next subagent; `PROMPTHEUS_MAX_JUDGE_CALLS` / `--max-judge-calls` caps the legacy scan (see `docs/scanner_config.md`).
- Conventional commit messages (`feat:`, `fix:`, `docs:`, `test:`, `build:`, ...). Add or adjust tests with every behavior change.
- Lint/type ratchet: `scripts/lint_baseline.json` holds the ruff and mypy counts (total and per rule). CI fails if any goes up. Do not mass-fix unrelated code; when you fix findings, lower the baseline in the same commit with `python scripts/check_lint_baseline.py --update`.
- `.claude/` is git-ignored and must stay untracked (a test enforces it). Do not commit editor, agent or local-settings folders.
- Never push this repo's changes to a remote unless the owner asks.

## Agent config layout (one source, no copies)

This repo used to carry eight near-identical copies of the OpenSpec skills and slash commands (`.agent`, `.cline`, `.clinerules`, `.factory`, `.github`, `.kilocode`, `.kiro`, `.opencode`, `.windsurf`). They were replaced by:

- **Instructions:** this file. `CLAUDE.md` imports it.
- **Skills:** `.agents/skills/<name>/SKILL.md` (the [Agent Skills](https://agentskills.io) format). The four skills are the OpenSpec workflow: `openspec-explore`, `openspec-propose`, `openspec-apply-change`, `openspec-archive-change`.
- **Slash commands** (`/opsx:*` files) were dropped. Every tool below can invoke a skill by name instead (for example `/openspec-propose`, or `$openspec-propose` in Codex). `/opsx:...` mentions inside the skill text are legacy wording; `openspec update` regenerates the skills for the installed CLI version.
- Two symlinks, because those tools cannot read `.agents/skills`: `.cline/skills` and `.kiro/skills`, both pointing at `../.agents/skills`. `.kiro/specs/` is real Kiro spec content and stays.

### Which path each tool reads (checked 2026-12-07 against each vendor's own docs)

| Tool | Reads `AGENTS.md`? | Reads `.agents/skills/`? | What this repo does |
|---|---|---|---|
| Claude Code | Only when no `CLAUDE.md` exists, so `CLAUDE.md` imports it ([memory docs](https://code.claude.com/docs/en/memory)) | **No**, only `.claude/skills/` ([skills docs](https://code.claude.com/docs/en/skills)) | `CLAUDE.md` = `@AGENTS.md`. For skills run once locally: `mkdir -p .claude && ln -s ../.agents/skills .claude/skills` (`.claude/` stays ignored and untracked) |
| Codex CLI / app | Yes ([guide](https://developers.openai.com/codex/guides/agents-md)) | Yes, from the working directory up to the repo root ([skills](https://developers.openai.com/codex/skills)) | nothing needed |
| Cursor | Yes ([rules](https://cursor.com/docs/rules)) | Yes, plus `.cursor/skills/` ([skills](https://cursor.com/docs/skills)) | nothing needed |
| GitHub Copilot | Yes, nearest file wins ([docs](https://docs.github.com/en/copilot/how-tos/configure-custom-instructions/add-repository-instructions)) | Yes, plus `.github/skills/` and `.claude/skills/` ([docs](https://docs.github.com/en/copilot/concepts/agents/about-agent-skills)) | nothing needed |
| OpenCode | Yes ([rules](https://opencode.ai/docs/rules/)) | Yes, plus `.opencode/skills/` and `.claude/skills/` ([skills](https://opencode.ai/docs/skills/)) | nothing needed |
| Gemini CLI | **Not by default**: it reads `GEMINI.md`; set `"context": {"fileName": ["AGENTS.md", "GEMINI.md"]}` in `.gemini/settings.json` ([docs](https://geminicli.com/docs/cli/gemini-md/)) | Yes, `.agents/skills/` wins over `.gemini/skills/` ([docs](https://geminicli.com/docs/cli/skills/)) | no `GEMINI.md` is added, because Antigravity would then load the same text twice |
| Antigravity | Yes ([rules](https://antigravity.google/docs/rules/)) | Yes; legacy `.agent/skills/` still works ([skills](https://antigravity.google/docs/skills/)) | nothing needed |
| Windsurf / Devin Desktop | Yes ([docs](https://docs.windsurf.com/windsurf/cascade/skills)) | Yes, plus `.devin/skills/` and legacy `.windsurf/skills/` | nothing needed |
| Factory Droid | Yes ([skills docs](https://docs.factory.ai/cli/configuration/skills)) | Yes, as a compatibility folder (also `.agent/skills/`) | nothing needed |
| Kilo Code | Yes ([docs](https://kilo.ai/docs/customize/agents-md)) | Yes, loaded by default, plus `.kilo/skills/` ([docs](https://kilo.ai/docs/customize/skills)) | nothing needed |
| Cline | Yes ([rules](https://docs.cline.bot/customization/cline-rules)) | **No**: `.cline/skills/`, `.clinerules/skills/`, `.claude/skills/` ([skills](https://docs.cline.bot/customization/skills)) | symlink `.cline/skills` |
| Kiro | Yes ([steering](https://kiro.dev/docs/steering/)) | CLI 3.7.1+ only; the IDE reads `.kiro/skills/` ([skills](https://kiro.dev/docs/skills/)) | symlink `.kiro/skills` |

Windows checkouts need `git config core.symlinks true` (and Developer Mode) for the two symlinks to be real links.

When adding a skill, put it in `.agents/skills/<name>/SKILL.md` (the `name` in the frontmatter must equal the folder name). Do not create per-tool copies.
