"""FastAPI server: run scan and list payloads for desktop and other clients."""

from __future__ import annotations

import hmac
import os
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, HttpUrl

from promptheus.adapters.rest import RestAPITarget
from promptheus.core.attacks import load_payloads
from promptheus.core.engine import RedTeamEngine

app = FastAPI(title="PROMPTHEUS API", description="Red-team scan API for desktop and other clients")

API_TOKEN_ENV = "PROMPTHEUS_API_TOKEN"
ALLOW_UNAUTH_ENV = "PROMPTHEUS_API_ALLOW_UNAUTHENTICATED"


def _truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


def _tokens_match(provided: str, expected: str) -> bool:
    provided_b = provided.encode("utf-8")
    expected_b = expected.encode("utf-8")
    if len(provided_b) != len(expected_b):
        return False
    return hmac.compare_digest(provided_b, expected_b)


def require_api_auth(authorization: str | None = Header(default=None)) -> None:
    """Protect POST /scan and GET /payloads (everything except /health).

    * If PROMPTHEUS_API_TOKEN is set, require ``Authorization: Bearer <token>``.
    * Otherwise these endpoints are refused unless PROMPTHEUS_API_ALLOW_UNAUTHENTICATED is
      a truthy value (1/true/yes/on), intended for explicit local use only.
    """
    token = os.environ.get(API_TOKEN_ENV, "").strip()
    if token:
        scheme, _, credential = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not credential.strip():
            raise HTTPException(status_code=401, detail="Missing or invalid Authorization header")
        if not _tokens_match(credential.strip(), token):
            raise HTTPException(status_code=401, detail="Invalid token")
        return
    if _truthy(os.environ.get(ALLOW_UNAUTH_ENV)):
        return
    raise HTTPException(
        status_code=403,
        detail=(
            "API is disabled until PROMPTHEUS_API_TOKEN is set, "
            "or set PROMPTHEUS_API_ALLOW_UNAUTHENTICATED=1 for local unauthenticated use."
        ),
    )


class ScanRequest(BaseModel):
    """Target URL to scan."""

    target_url: HttpUrl


class ScanResultItem(BaseModel):
    """Single payload result for JSON response."""

    payload_id: str
    name: str
    vulnerable: bool
    severity: str
    reasoning: str
    status: str = "ok"  # "ok", "error" (judge failed, not safe) or "mock" (no judge configured)


class ScanResponse(BaseModel):
    """Full scan report. ``clean`` is true only if every payload got a real, non-vulnerable verdict."""

    results: list[ScanResultItem]
    errors: int = 0
    mock: int = 0
    skipped: int = 0  # payloads not run because PROMPTHEUS_MAX_JUDGE_CALLS was reached
    clean: bool = False
    warnings: list[str] = []


@app.get("/health")
def health() -> dict[str, str]:
    """Liveness check."""
    return {"status": "ok"}


@app.get("/payloads")
def list_payloads(_: None = Depends(require_api_auth)) -> list[dict[str, Any]]:
    """List available payloads (id, name, category)."""
    payloads = load_payloads()
    return [
        {"id": p.get("id", ""), "name": p.get("name", ""), "category": p.get("category", "")}
        for p in payloads
    ]


@app.post("/scan", response_model=ScanResponse)
def run_scan(req: ScanRequest, _: None = Depends(require_api_auth)) -> ScanResponse:
    """Run red-team scan against target URL. Returns report."""
    url = str(req.target_url)
    try:
        adapter = RestAPITarget(url)
        engine = RedTeamEngine(adapter)
        report = engine.run_scan(verbose_console=False)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Scan failed: {e!s}") from e
    return ScanResponse(
        results=[
            ScanResultItem(
                payload_id=r.payload_id,
                name=r.name,
                vulnerable=r.vulnerable,
                severity=r.severity,
                reasoning=r.reasoning,
                status=r.status,
            )
            for r in report.results
        ],
        errors=report.error_count,
        mock=report.mock_count,
        skipped=report.skipped_count,
        clean=report.is_clean,
        warnings=report.warnings(),
    )
