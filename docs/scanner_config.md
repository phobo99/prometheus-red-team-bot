# Scanner configuration and features

This document summarizes scanner-related configuration, CLI flags, and features introduced for cost controls, threat-aware scanning, and artifact trust.

## Cost and size limits

- **`PROMPTHEUS_MAX_SCAN_COST_USD`** — Optional hard cap in USD for an **agent-mode** scan (not the legacy URL scan, see the judge-call cap below). It must be a positive number; a value that is set but malformed (`$5`, `0`, `abc`) is a usage error (exit 1), never "no cap".
  - Before each agent session the scanner checks the cumulative cost. If the cap is already reached, no new subagent starts. The remaining budget is also passed to the Claude Agent SDK as `max_budget_usd`, so the CLI ends a running session once it is spent (a session reports its cost only when it ends, so a stop inside a session lands at the SDK's next budget check, and one in-flight API call can overshoot slightly).
  - With `--dast` the report-generator and DAST subagents run concurrently; they split the remaining budget evenly, and fix-remediation only starts if budget is left.
  - When the cap is hit the scan stops with `Budget exceeded`, artifacts written so far stay in `.promptheus/`, and the exit code is **2** (incomplete, not clean). With `--output json` stdout also gets `{"status": "budget_exceeded", "total_cost_usd": ..., "max_cost_usd": ...}`.
  - `pr-review` (since 2026-12-08): checked before each review attempt and passed to the SDK as the remaining budget. If the first attempt cannot start the command exits **2**; a later attempt that cannot start ends the review with the findings so far and a warning. Refinement/verification passes after the attempts are not capped separately. `pr-review --estimate-cost` prints attempts x turns and the diff size without any API call.
- **`PROMPTHEUS_MAX_JUDGE_CALLS`** / **`--max-judge-calls N`** — Optional cap on judge (LLM) calls in a **legacy URL scan**; the flag wins over the variable. A single-turn payload costs one call, a multi-turn payload one per turn rubric plus one for the final rubric. Before each payload the engine checks that its calls still fit; if not, it stops. That payload and the rest are listed under `summary.skipped` in the JSON report (and as a warning), are never reported as Safe, `clean` is `false`, and the exit code is **2**. A malformed value is a usage error (exit 1). The legacy scan has no dollar cap: it does not read token usage or a price table, so use judge calls (plus `--max-payloads` and `--category`) as the cost lever.
- **`PROMPTHEUS_MAX_SCAN_FILES`** — Optional max repository file count. If the repo has more code files than this, the scan fails unless **`--confirm-large-scan`** is passed (or the limit is increased).
- **`PROMPTHEUS_MAX_REPO_MB`** — Optional max repository code size in MB. Same behavior as above when exceeded.
- **`--estimate-cost`** — CLI flag. Prints a cost estimate (phases, turns, file count) and exits without running the scan.
- **`--confirm-large-scan`** — CLI flag. Allows running when file count or repo size exceeds the configured limits.

## Design decisions and decision traces

- **Design decisions** — Optional `.promptheus/design_decisions.json` is loaded and matched to changed/scanned paths; matched entries are injected into the code-review and PR-review prompts to reduce false positives. Schema: [design_decisions_schema.md](design_decisions_schema.md).
- **Decision traces** — Optional `.promptheus/decisions/` (e.g. `decisions.json` or `*.json`) is loaded and matched to changed files for PR review; when a changed file is in a decision’s `mitigated_by`, the reviewer is instructed to re-validate. Schema: [decision_traces_schema.md](decision_traces_schema.md).

## Threat-aware scanning (risk map)

- After a full scan, if `.promptheus/THREAT_MODEL.json` exists, the scanner generates `.promptheus/risk_map.json` (critical/moderate/skip tiers from severity and affected components).
- **PR review** uses the risk map to classify the diff:
  - **Tier 1 (critical)** — Deeper review (higher attempts/timeout).
  - **Tier 2 (moderate)** — Standard review.
  - **Tier 3 (skip)** — No LLM review (0 attempts).
- Unmapped files default to Tier 2. Design: [design-threat-aware-incremental-scanning.md](design-threat-aware-incremental-scanning.md).

## Fix-remediation agent (Phase 6)

- **`PROMPTHEUS_FIX_REMEDIATION_ENABLED`** — Set to `true` (or `1`/`yes`) to run the fix-remediation agent after report (and DAST). The agent reads `VULNERABILITIES.json` and writes `.promptheus/FIX_SUGGESTIONS.json` (advisory only; it does not modify repo files). Schema: [fix_suggestions_schema.md](fix_suggestions_schema.md).

## DAST extensibility

- **`PROMPTHEUS_DAST_SKILLS_DIRS`** — Comma-separated paths to additional DAST skill directories. Skills from these dirs are merged with the default package skills under `.claude/skills/dast/`.
- **`PROMPTHEUS_DAST_CWE_SKILL_OVERRIDES`** — JSON object mapping CWE IDs to skill names (e.g. `{"CWE-123":"my-skill"}`). When a vulnerability has a CWE in this map, the DAST phase uses the specified skill if available.

## Artifact trust boundary (PR review)

- In PR review, policy artifacts (**risk_map.json**, **design_decisions.json**, **THREAT_MODEL.json**) are loaded from the **merge-base** of the current branch (e.g. `origin/main`) via `git show <ref>:.promptheus/<file>`, so the PR cannot lower the review bar by changing policy in the working tree. If the repo is not a git repo or merge-base is unavailable, the scanner falls back to the working tree and logs a warning.
- If the PR **adds or modifies** any of these policy files under `.promptheus/`, the PR is classified as **Tier 1 (critical)** regardless of other changed files.

## Judge (target response delimiter and truncation)

- The judge wraps the target response in `<target_response>...</target_response>` and instructs the model to treat only that block as the target response.
- **`PROMPTHEUS_JUDGE_MAX_RESPONSE_CHARS`** — Optional max length (characters) for the target response; if exceeded, the response is truncated and `[truncated]` is appended.
