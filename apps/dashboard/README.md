# Dashboard app

Streamlit UI for local scan results: history, scan detail with transcripts, diff, overrides,
coverage, trends, the guard audit log, and the original quick-scan form.

**Run:**

```bash
promptheus dashboard                    # 127.0.0.1:8501, usage stats off
promptheus dashboard --reports data/reports --port 8600
# or directly
streamlit run apps/dashboard/main.py --server.address 127.0.0.1 --browser.gatherUsageStats false
```

History comes from JSON report files (`scan --report-file` / `--save-report`); there is no database.
Details: [docs/dashboard.md](../../docs/dashboard.md).

Requires: `promptheus-ai` (Streamlit is a core dependency; there is no `dashboard` extra).
