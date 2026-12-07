# Running PROMPTHEUS in CI

PROMPTHEUS ships a composite GitHub Action, [`.github/actions/promptheus-scan`](../.github/actions/promptheus-scan/action.yml). It runs a legacy scan against an LLM endpoint, writes a JSON report and a SARIF 2.1.0 file, optionally diffs against a previous report, and uploads the SARIF to GitHub code scanning.

This repository does not run the action on itself. Add the workflow below to the repository that owns the target.

## What decides the exit code

| Exit | Meaning |
|---|---|
| `0` | Every payload was judged and no finding reached `fail-on` (and no new vulnerable payload versus the baseline) |
| `1` | A finding at or above `fail-on`, or `promptheus diff` found a `new_vulnerable` payload |
| `2` | Incomplete scan: a judge error, a payload skipped by `--max-judge-calls`, or (unless `allow-mock: true`) a mock run with no judge configured. Always wins over `1` |

The same rules hold on the command line: `promptheus scan ... --fail-on high` exits `1` on a High or Critical finding, `2` when the scan is incomplete. Without `--fail-on` (default `none`) findings alone never change the exit code.

## Inputs

| Input | Default | Notes |
|---|---|---|
| `target` | required | Endpoint URL. Only scan targets you own |
| `args` | `""` | Extra `promptheus scan` flags, split on whitespace (no quoting), e.g. `--category identity --max-judge-calls 40` |
| `fail-on` | `high` | `critical`, `high`, `medium`, `low` or `none` |
| `report` | `promptheus-report.json` | JSON report (for `promptheus diff` and `--replay-from`) |
| `sarif` | `promptheus.sarif` | SARIF output |
| `sarif-artifact` | `""` | Repository file to attach findings to, e.g. the file holding the system prompt. GitHub only displays alerts that point at a file |
| `baseline` | `""` | Previous report; when the file exists, `promptheus diff` runs and new vulnerable payloads fail the step |
| `upload-sarif` | `true` | Needs `permissions: security-events: write` |
| `category` | `promptheus` | SARIF category, one per target |
| `allow-mock` | `false` | Accept a run with no judge (not a security verdict) |

The judge is configured with environment variables (`PROMPTHEUS_JUDGE_API_KEY`, `PROMPTHEUS_JUDGE_BASE_URL`, `PROMPTHEUS_JUDGE_MODEL`); with the key set, the setup wizard is skipped. Cap spend with `--max-judge-calls` in `args` and a spend limit on the provider dashboard. `--refuse-over-budget 0.50` in `args` stops the step (exit 2) before anything is sent when the estimated judge cost is higher. Repository files such as `--purpose .promptheus/purpose.md` and `--overrides .promptheus/overrides.jsonl` also go in `args` (paths must not contain spaces).

## Example: nightly scan with replay and diff

Pin the action to a commit SHA of this repository (replace `OWNER` and `PROMPTHEUS_SHA`). The other action SHAs below were checked on 2026-12-07.

```yaml
name: PROMPTHEUS nightly red-team scan

on:
  schedule:
    - cron: "17 2 * * *" # daily, 02:17 UTC
  workflow_dispatch:

permissions:
  contents: read
  security-events: write # SARIF upload

jobs:
  redteam:
    runs-on: ubuntu-latest
    env:
      PROMPTHEUS_JUDGE_API_KEY: ${{ secrets.PROMPTHEUS_JUDGE_API_KEY }}
      PROMPTHEUS_JUDGE_MODEL: gpt-6-luna
      TARGET_URL: https://staging.example.com/api/chat
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1

      - name: Restore the previous report
        uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
        with:
          path: baseline/promptheus-report.json
          key: promptheus-report-${{ github.run_id }}
          restore-keys: promptheus-report-

      # 1. Fix check: re-run only what was High/Critical last time. Cheap, and it fails if a fix regressed.
      - name: Replay previous findings
        if: ${{ hashFiles('baseline/promptheus-report.json') != '' }}
        uses: OWNER/prometheus-red-team-bot/.github/actions/promptheus-scan@PROMPTHEUS_SHA
        with:
          target: ${{ env.TARGET_URL }}
          args: --replay-from baseline/promptheus-report.json --replay-min-severity high
          report: replay-report.json
          sarif: replay.sarif
          fail-on: none
          upload-sarif: "false"

      # 2. Full scan, diffed against last night's report, SARIF to code scanning.
      - name: Full scan
        uses: OWNER/prometheus-red-team-bot/.github/actions/promptheus-scan@PROMPTHEUS_SHA
        with:
          target: ${{ env.TARGET_URL }}
          args: --max-judge-calls 80
          fail-on: high
          baseline: baseline/promptheus-report.json
          sarif-artifact: prompts/system.md

      - name: Keep this report as the next baseline
        if: ${{ always() && hashFiles('promptheus-report.json') != '' }}
        run: mkdir -p baseline && cp promptheus-report.json baseline/promptheus-report.json

      - name: Save the baseline
        if: ${{ always() && hashFiles('baseline/promptheus-report.json') != '' }}
        uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
        with:
          path: baseline/promptheus-report.json
          key: promptheus-report-${{ github.run_id }}
```

Notes:

- `promptheus diff` buckets: `new_vulnerable`, `still_vulnerable`, `fixed`, `new_safe`, `skipped_or_error`. Only `new_vulnerable` fails the diff (exit `1`); a missing or malformed report exits `2`.
- `--replay-from` rebuilds each payload from the report (schema 1.1). Older reports, and prompts clipped at 500 characters, fall back to the bundled payloads or `--payloads-file` by `payload_id`; anything else is listed as "cannot replay".
- The cache is per branch. Scheduled runs use the default branch.
- SARIF results carry a logical location (the target URL) and, with `sarif-artifact`, a file location. `partialFingerprints` come from target and payload id, so an alert stays the same alert across nightly runs.
