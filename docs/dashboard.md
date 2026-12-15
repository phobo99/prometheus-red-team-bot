# Dashboard (`promptheus dashboard`)

The existing Streamlit app, extended. Local files only, no database, no telemetry.

```bash
promptheus dashboard                         # http://127.0.0.1:8501, usage stats off
promptheus dashboard --reports data/reports:ci-reports --port 8600
promptheus dashboard --print-command         # show the streamlit command it would run
```

It runs `streamlit run apps/dashboard/main.py --server.address 127.0.0.1 --browser.gatherUsageStats false`
with `STREAMLIT_BROWSER_GATHER_USAGE_STATS=false`. A non-loopback `--host` prints a warning: there is no
login and the Overrides page rewrites reports.

## Pages

| Page | Shows |
|---|---|
| History | Every report found under the report folders, newest first: target, totals, grade, risk score, attack/audit mode |
| Scan detail | One report's results; multi-turn and adaptive-attack results show the schema 1.4 transcript turn by turn |
| Diff | Two reports through `promptheus diff` logic: new vulnerable, still vulnerable, fixed, new safe, skipped/error |
| Overrides | `overrides.jsonl` as a table, and a form that records an override with the same code as `promptheus judge override` (appends the record and rescores the report) |
| Coverage | `promptheus coverage` for one report: tested and vulnerable ids per OWASP / ATLAS entry |
| Trends | Risk score and grade over time per target |
| Guard log | `guard-audit.jsonl`: decisions, what monitor mode would have blocked, top rules, per-day counts |
| Run scan | The original quick scan form |

## Where history comes from

PROMPTHEUS has no sessions database. History is the JSON reports on disk: `scan --report-file PATH` or
`--save-report` (writes to `data/reports/`). The dashboard scans `PROMPTHEUS_DASHBOARD_REPORTS`
(`--reports`, folders separated by `:` on macOS/Linux) or `data/reports` and the current folder, up to
3 levels deep, at most 2000 files of 50 MB each, skipping `.git`, `.venv`, `node_modules` and hidden
folders. Files that are not scan reports are ignored. Reports carry no timestamp, so the file's
modification time is used for ordering and trends.
