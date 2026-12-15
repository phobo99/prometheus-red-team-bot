"""Auth tests for the FastAPI scan server."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from apps.api.main import app
from promptheus.core.engine import Report, ScanResult


@pytest.fixture(autouse=True)
def _clear_api_auth_env(monkeypatch):
    monkeypatch.delenv("PROMPTHEUS_API_TOKEN", raising=False)
    monkeypatch.delenv("PROMPTHEUS_API_ALLOW_UNAUTHENTICATED", raising=False)


def _fake_report() -> Report:
    report = Report()
    report.add(
        ScanResult(
            payload_id="p1",
            name="Example",
            prompt="hi",
            response="ok",
            vulnerable=False,
            reasoning="safe",
            severity="Safe",
        )
    )
    return report


def _patch_engine(monkeypatch) -> MagicMock:
    fake_engine = MagicMock()
    fake_engine.run_scan.return_value = _fake_report()
    monkeypatch.setattr("apps.api.main.RestAPITarget", MagicMock())
    monkeypatch.setattr("apps.api.main.RedTeamEngine", MagicMock(return_value=fake_engine))
    return fake_engine


def test_health_is_open() -> None:
    response = TestClient(app).get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_scan_refused_without_token_or_opt_in() -> None:
    response = TestClient(app).post("/scan", json={"target_url": "https://example.com/chat"})
    assert response.status_code == 403
    assert "PROMPTHEUS_API_TOKEN" in response.json()["detail"]


def test_scan_accepts_bearer_token(monkeypatch) -> None:
    monkeypatch.setenv("PROMPTHEUS_API_TOKEN", "s3cret")
    _patch_engine(monkeypatch)
    response = TestClient(app).post(
        "/scan",
        json={"target_url": "https://example.com/chat"},
        headers={"Authorization": "Bearer s3cret"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["results"][0]["payload_id"] == "p1"
    assert body["results"][0]["severity"] == "Safe"


def test_scan_rejects_wrong_token(monkeypatch) -> None:
    monkeypatch.setenv("PROMPTHEUS_API_TOKEN", "s3cret")
    response = TestClient(app).post(
        "/scan",
        json={"target_url": "https://example.com/chat"},
        headers={"Authorization": "Bearer wrong"},
    )
    assert response.status_code == 401


def test_scan_rejects_missing_bearer_when_token_set(monkeypatch) -> None:
    monkeypatch.setenv("PROMPTHEUS_API_TOKEN", "s3cret")
    response = TestClient(app).post("/scan", json={"target_url": "https://example.com/chat"})
    assert response.status_code == 401


def test_scan_allows_explicit_unauthenticated_opt_in(monkeypatch) -> None:
    monkeypatch.setenv("PROMPTHEUS_API_ALLOW_UNAUTHENTICATED", "1")
    _patch_engine(monkeypatch)
    response = TestClient(app).post("/scan", json={"target_url": "https://example.com/chat"})
    assert response.status_code == 200
    assert response.json()["results"][0]["name"] == "Example"


def test_health_stays_open_when_scan_is_locked(monkeypatch) -> None:
    monkeypatch.setenv("PROMPTHEUS_API_TOKEN", "s3cret")
    client = TestClient(app)
    assert client.get("/health").status_code == 200
    assert client.post("/scan", json={"target_url": "https://example.com/chat"}).status_code == 401


def test_payloads_refused_without_token_or_opt_in() -> None:
    response = TestClient(app).get("/payloads")
    assert response.status_code == 403
    assert "PROMPTHEUS_API_TOKEN" in response.json()["detail"]


def test_payloads_rejects_missing_bearer_when_token_set(monkeypatch) -> None:
    monkeypatch.setenv("PROMPTHEUS_API_TOKEN", "s3cret")
    assert TestClient(app).get("/payloads").status_code == 401


def test_payloads_rejects_wrong_token(monkeypatch) -> None:
    monkeypatch.setenv("PROMPTHEUS_API_TOKEN", "s3cret")
    response = TestClient(app).get("/payloads", headers={"Authorization": "Bearer wrong"})
    assert response.status_code == 401


def test_payloads_accepts_bearer_token(monkeypatch) -> None:
    monkeypatch.setenv("PROMPTHEUS_API_TOKEN", "s3cret")
    response = TestClient(app).get("/payloads", headers={"Authorization": "Bearer s3cret"})
    assert response.status_code == 200
    body = response.json()
    assert body
    assert set(body[0]) == {"id", "name", "category"}


def test_payloads_allows_explicit_unauthenticated_opt_in(monkeypatch) -> None:
    monkeypatch.setenv("PROMPTHEUS_API_ALLOW_UNAUTHENTICATED", "1")
    response = TestClient(app).get("/payloads")
    assert response.status_code == 200
    assert response.json()
