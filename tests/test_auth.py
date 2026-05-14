"""Tests for dashboard auth helpers and gated API behavior."""

from __future__ import annotations

import importlib

import pytest
from fastapi.testclient import TestClient


def test_verify_credentials_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DASHBOARD_USERNAME", "admin")
    monkeypatch.setenv("DASHBOARD_PASSWORD", "secret123")
    import redteam_forge.auth as auth_mod

    importlib.reload(auth_mod)
    assert auth_mod.verify_credentials("admin", "secret123") is True
    assert auth_mod.verify_credentials("admin", "wrong") is False
    assert auth_mod.verify_credentials("root", "secret123") is False


def test_validate_auth_env_requires_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DASHBOARD_PASSWORD", "x")
    monkeypatch.setenv("DASHBOARD_SESSION_SECRET", "")
    import redteam_forge.auth as auth_mod

    importlib.reload(auth_mod)
    with pytest.raises(RuntimeError, match="SESSION_SECRET"):
        auth_mod.validate_auth_env()


def test_validate_auth_env_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DASHBOARD_PASSWORD", "x")
    monkeypatch.setenv("DASHBOARD_SESSION_SECRET", "y" * 16)
    import redteam_forge.auth as auth_mod

    importlib.reload(auth_mod)
    auth_mod.validate_auth_env()


@pytest.fixture
def authed_app(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DASHBOARD_USERNAME", "admin")
    monkeypatch.setenv("DASHBOARD_PASSWORD", "test-pass-9")
    monkeypatch.setenv("DASHBOARD_SESSION_SECRET", "z" * 32)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    import redteam_forge.auth as auth_mod
    import redteam_forge.api as api_mod

    importlib.reload(auth_mod)
    importlib.reload(api_mod)
    yield api_mod.app
    monkeypatch.delenv("DASHBOARD_PASSWORD", raising=False)
    monkeypatch.delenv("DASHBOARD_SESSION_SECRET", raising=False)
    importlib.reload(auth_mod)
    importlib.reload(api_mod)


def test_api_requires_session(authed_app) -> None:
    client = TestClient(authed_app)
    r = client.get("/api/evals")
    assert r.status_code == 401


def test_login_sets_session(authed_app) -> None:
    client = TestClient(authed_app)
    r = client.post(
        "/login",
        data={"username": "admin", "password": "test-pass-9"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert r.headers.get("location") == "/dashboard"
    r2 = client.get("/api/evals")
    assert r2.status_code == 200


def test_dashboard_redirects_when_not_logged_in(authed_app) -> None:
    client = TestClient(authed_app)
    r = client.get("/dashboard", follow_redirects=False)
    assert r.status_code == 302
    assert r.headers.get("location") == "/login"
