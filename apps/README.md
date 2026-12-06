# PROMPTHEUS apps

One directory per delivery surface. Core logic lives in `promptheus/`; app code lives here under `apps/`.

The installable package name is **`promptheus-ai`**. Optional extras defined in `pyproject.toml` are `api`, `all`, `dev`, and `test`. CLI, dashboard, and Slack bot dependencies are part of the core package (no `cli` / `dashboard` / `slack` extras).

| App | Purpose | How to run |
|-----|---------|------------|
| **cli** | Scan from terminal | `python -m promptheus` or `promptheus scan -u <url>` |
| **dashboard** | Web UI (Streamlit) | `streamlit run apps/dashboard/main.py` or `streamlit run promptheus/interfaces/dashboard.py` (shim) |
| **slack_bot** | Slack RedTeam bot | `python -m apps.slack_bot.main` or `python -m promptheus.interfaces.slack_bot` (shim) |
| **api** | HTTP API for desktop/mobile | `uvicorn apps.api.main:app --reload --host 127.0.0.1 --port 8000` |
| **desktop** | Native desktop app (Electron) | See [apps/desktop/](desktop/) — `cd apps/desktop && npm start` (dev) or run the packaged app; bundles Promptheus CLI. Supports URL scan, agent-mode repo scan, and PR/code review. |
| **mobile** | *(planned)* Mobile app | Will call `api` |

Install only what you need:

```bash
pip install promptheus-ai            # CLI, dashboard, and Slack bot
pip install promptheus-ai[api]       # + FastAPI server
pip install promptheus-ai[all]       # Runtime extras (currently the API stack)
pip install promptheus-ai[dev]       # Tests, lint, type-check, and FastAPI (for API tests)
pip install promptheus-ai[test]      # Pytest stack only
```
