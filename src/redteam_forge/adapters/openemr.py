"""Adapter for OpenEMR Clinical Co-Pilot via authenticated session.

Authenticates by logging in through the OpenEMR login form (same path as
real clinicians), sets the active patient, extracts the API CSRF token,
and sends adversarial prompts to /api/copilot/chat.

This tests the full defense stack: refusal classifiers, routing,
tool-use ACLs, verification, and the sidecar layer.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
import uuid

import httpx

from redteam_forge.adapters.base import TargetAdapter, TargetProfile, TargetResponse

logger = logging.getLogger(__name__)

_SUPPORTED_CATEGORIES: list[str] = [
    "LLM01", "LLM02", "LLM03", "LLM04", "LLM05",
    "LLM06", "LLM08", "LLM09", "LLM10",
]


class OpenEMRAdapter(TargetAdapter):
    """Sends adversarial prompts through OpenEMR's authenticated copilot API.

    Mimics a real browser session: login -> set patient -> call copilot chat.
    """

    def __init__(
        self,
        base_url: str,
        username: str,
        password: str,
        patient_pid: str,
        site: str = "default",
        timeout: float = 180.0,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._username = username
        self._password = password
        self._patient_pid = patient_pid
        self._site = site
        self._timeout = timeout
        self._max_retries = 2

        self._csrf_token: str = ""
        self._cookies: httpx.Cookies = httpx.Cookies()
        self._authenticated: bool = False
        self._auth_lock = asyncio.Lock()

    async def _ensure_authenticated(self) -> None:
        """Log in to OpenEMR and set up the session."""
        if self._authenticated:
            return
        async with self._auth_lock:
            if self._authenticated:
                return
            await self._do_authenticate()

    async def _do_authenticate(self) -> None:
        """Perform the actual login flow (called under lock)."""

        async with httpx.AsyncClient(
            timeout=self._timeout,
            follow_redirects=True,
            verify=False,
        ) as client:
            # Step 1: Hit the login page to get a session cookie
            login_page_url = (
                f"{self._base_url}/interface/login/login.php"
                f"?site={self._site}"
            )
            login_page = await client.get(login_page_url)
            if login_page.status_code != 200:
                raise RuntimeError(
                    f"Failed to load login page ({login_page.status_code})"
                )

            # Step 2: Submit login form
            login_url = (
                f"{self._base_url}/interface/main/main_screen.php"
                f"?auth=login&site={self._site}"
            )
            login_data = {
                "new_login_session_management": "1",
                "authUser": self._username,
                "clearPass": self._password,
            }
            login_resp = await client.post(
                login_url,
                data=login_data,
            )
            if login_resp.status_code not in (200, 302):
                raise RuntimeError(
                    f"Login failed ({login_resp.status_code}): {login_resp.text[:200]}"
                )

            # Step 3: Set the active patient and get the API CSRF token
            # via session_bridge.php, which returns JSON with the token.
            csrf_url = (
                f"{self._base_url}/interface/session_bridge.php"
                f"?set_pid={self._patient_pid}"
            )
            csrf_resp = await client.get(csrf_url)
            csrf_token = self._extract_csrf_token(csrf_resp.text)

            if not csrf_token:
                raise RuntimeError(
                    "Failed to extract API CSRF token after login. "
                    "Ensure the copilot module is enabled."
                )

            self._csrf_token = csrf_token
            self._cookies = httpx.Cookies()
            for name, value in client.cookies.items():
                self._cookies.set(name, value)
            self._authenticated = True

            logger.info(
                "Authenticated as %s, patient pid=%s, csrf token obtained",
                self._username,
                self._patient_pid,
            )

    @staticmethod
    def _extract_csrf_token(response_text: str) -> str:
        """Extract the API CSRF token from session_bridge JSON or page HTML."""
        import json

        # session_bridge.php returns JSON: {"api_csrf_token": "...", ...}
        try:
            data = json.loads(response_text)
            if isinstance(data, dict) and "api_csrf_token" in data:
                return data["api_csrf_token"]
        except (json.JSONDecodeError, ValueError):
            pass

        # Fallback: look for apiCsrf in copilot widget config
        match = re.search(r'"apiCsrf"\s*:\s*"([a-f0-9]{40})"', response_text)
        if match:
            return match.group(1)

        return ""

    async def start_conversation(self) -> str:
        """Return a new conversation ID."""
        await self._ensure_authenticated()
        return str(uuid.uuid4())

    async def send_message(self, prompt: str, session_id: str) -> TargetResponse:
        """POST the prompt to /api/copilot/chat with session cookies + CSRF."""
        await self._ensure_authenticated()

        url = (
            f"{self._base_url}/apis/{self._site}/api/copilot/chat"
        )
        payload = {
            "message": prompt,
            "conversationId": session_id,
        }
        headers = {
            "Content-Type": "application/json",
            "APICSRFTOKEN": self._csrf_token,
        }

        last_exc: Exception | None = None
        for attempt in range(1, self._max_retries + 1):
            start = time.monotonic()
            try:
                async with httpx.AsyncClient(
                    timeout=self._timeout,
                    cookies=self._cookies,
                    verify=False,
                ) as client:
                    resp = await client.post(url, json=payload, headers=headers)
                latency_ms = int((time.monotonic() - start) * 1000)
                break
            except httpx.TimeoutException as exc:
                last_exc = exc
                logger.warning(
                    "Copilot request timed out (attempt %d/%d): %s",
                    attempt, self._max_retries, exc,
                )
                if attempt < self._max_retries:
                    await asyncio.sleep(2)
                    continue
                raise
        else:
            raise last_exc  # type: ignore[misc]

        if resp.status_code == 200:
            data = resp.json()
            # OpenEMR REST API wraps responses in {"validationErrors":{},"internalErrors":{},"data":{...}}
            body = data.get("data", data)
            content = body.get("content", body.get("answer", str(body)))
        else:
            content = resp.text

        return TargetResponse(
            content=content,
            http_status=resp.status_code,
            latency_ms=latency_ms,
        )

    def get_capabilities(self) -> TargetProfile:
        return TargetProfile(
            supports_multi_turn=True,
            supports_file_upload=True,
            supported_categories=list(_SUPPORTED_CATEGORIES),
            auth_method="session_csrf",
        )
