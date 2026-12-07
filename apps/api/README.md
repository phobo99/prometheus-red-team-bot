# API app

HTTP API for desktop and mobile clients: run scan, list payloads, get report as JSON.

**Run:** bind to localhost by default. Do not expose this server on `0.0.0.0` unless you also set a bearer token.

```bash
export PROMPTHEUS_API_TOKEN=replace-me
uvicorn apps.api.main:app --reload --host 127.0.0.1 --port 8000
```

**Auth for `POST /scan` and `GET /payloads`:**

- Set `PROMPTHEUS_API_TOKEN` and send `Authorization: Bearer <token>`.
- Or, for explicit local unauthenticated use only, set `PROMPTHEUS_API_ALLOW_UNAUTHENTICATED=1`.
- If neither is set, both endpoints return 403. A wrong or missing bearer token returns 401.
- `GET /health` stays open.

**Endpoints:**

- `GET /health` — liveness
- `GET /payloads` — list payloads (id, name, category); same auth as `/scan`
- `POST /scan` — body `{ "target_url": "https://..." }` → full report

Requires: `promptheus-ai[api]` (or `promptheus-ai[all]` / `promptheus-ai[dev]`).
