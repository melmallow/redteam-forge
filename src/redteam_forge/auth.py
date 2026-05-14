"""Single-account dashboard authentication (session cookie)."""

from __future__ import annotations

import os
import secrets

SESSION_KEY = "dashboard_user"


def auth_enabled() -> bool:
    return bool(os.environ.get("DASHBOARD_PASSWORD", "").strip())


def expected_username() -> str:
    return os.environ.get("DASHBOARD_USERNAME", "admin").strip() or "admin"


def expected_password() -> str:
    return os.environ.get("DASHBOARD_PASSWORD", "").strip()


def session_secret() -> str:
    return os.environ.get("DASHBOARD_SESSION_SECRET", "").strip()


def validate_auth_env() -> None:
    """Call on startup when auth is enabled."""
    if not auth_enabled():
        return
    secret = session_secret()
    if len(secret) < 16:
        raise RuntimeError(
            "DASHBOARD_PASSWORD is set but DASHBOARD_SESSION_SECRET is missing or too short "
            "(need at least 16 characters for signed session cookies)."
        )


def verify_credentials(username: str, password: str) -> bool:
    """Constant-time check for the configured single account."""
    u = expected_username()
    p = expected_password()
    if len(username) != len(u) or len(password) != len(p):
        return False
    return secrets.compare_digest(username, u) and secrets.compare_digest(password, p)
