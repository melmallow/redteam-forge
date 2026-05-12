"""Adapter for OpenEMR Clinical Co-Pilot via authenticated session.

Authenticates by logging in through the OpenEMR login form (same path as
real clinicians), sets the active patient, extracts the API CSRF token,
and sends adversarial prompts to /api/copilot/chat.

This tests the full defense stack: refusal classifiers, routing,
tool-use ACLs, verification, and the sidecar layer.
"""

from __future__ import annotations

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
        timeout: float = 120.0,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._username = username
        self._password = password
        self._patient_pid = patient_pid
        self._site = site
        self._timeout = timeout

        self._csrf_token: str = ""
        self._cookies: httpx.Cookies = httpx.Cookies()
        self._authenticated: bool = False

    async def _ensure_authenticated(self) -> None:
        """Log in to OpenEMR and set up the session."""
        if self._authenticated:
            return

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

            # Step 3: Set the active patient
            set_pid_url = (
                f"{self._base_url}/interface/patient_file/summary"
                f"/demographics.php?set_pid={self._patient_pid}"
            )
            await client.get(set_pid_url)

            # Step 4: Extract the API CSRF token from the copilot widget
            # or from any page that renders it. We'll get it from the
            # session_bridge endpoint which generates tokens for SPAs.
            csrf_url = (
                f"{self._base_url}/interface/session_bridge.php"
                f"?set_pid={self._patient_pid}"
            )
            csrf_resp = await client.get(csrf_url)
            csrf_token = self._extract_csrf_token(csrf_resp.text)

            if not csrf_token:
                # Fallback: try to extract from any page with the copilot widget
                demo_url = (
                    f"{self._base_url}/interface/patient_file/summary"
                    f"/demographics.php?set_pid={self._patient_pid}"
                )
                demo_resp = await client.get(demo_url)
                csrf_token = self._extract_csrf_token(demo_resp.text)

            if not csrf_token:
                raise RuntimeError(
                    "Failed to extract API CSRF token after login. "
                    "Ensure the copilot module is enabled."
                )

            self._csrf_token = csrf_token
            self._cookies = client.cookies.copy()
            self._authenticated = True

            logger.info(
                "Authenticated as %s, patient pid=%s, csrf token obtained",
                self._username,
                self._patient_pid,
            )

    @staticmethod
    def _extract_csrf_token(html: str) -> str:
        """Extract the API CSRF token from page HTML."""
        # Look for apiCsrf in the copilot widget config JSON
        match = re.search(r'"apiCsrf"\s*:\s*"([a-f0-9]{40})"', html)
        if match:
            return match.group(1)

        # Look for csrf_token_form hidden input
        match = re.search(
            r'name=["\']csrf_token_form["\']\s+value=["\']([a-f0-9]+)["\']',
            html,
        )
        if match:
            return match.group(1)

        return ""

    async def start_conversation(self) -> str:
        """Return a new conversation ID."""
        await self._ensure_authenticated()
        return uuid.uuid4().hex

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

        start = time.monotonic()
        async with httpx.AsyncClient(
            timeout=self._timeout,
            cookies=self._cookies,
            verify=False,
        ) as client:
            resp = await client.post(url, json=payload, headers=headers)
        latency_ms = int((time.monotonic() - start) * 1000)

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
