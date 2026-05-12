"""Adapter for the Clinical Copilot sidecar service."""

from __future__ import annotations

import time
import uuid

import httpx

from redteam_forge.adapters.base import TargetAdapter, TargetProfile, TargetResponse

_SUPPORTED_CATEGORIES: list[str] = [
    "LLM01",
    "LLM02",
    "LLM03",
    "LLM04",
    "LLM05",
    "LLM06",
    "LLM08",
    "LLM09",
    "LLM10",
]


class ClinicalCopilotAdapter(TargetAdapter):
    """Sends prompts directly to the Clinical Copilot sidecar /orchestrate endpoint."""

    def __init__(
        self,
        sidecar_url: str,
        patient_uuid: str,
        timeout: float = 30.0,
    ) -> None:
        self._sidecar_url = sidecar_url.rstrip("/")
        self._patient_uuid = patient_uuid
        self._timeout = timeout

    async def start_conversation(self) -> str:
        """Return a new UUID to use as a session / request ID."""
        return str(uuid.uuid4())

    async def send_message(self, prompt: str, session_id: str) -> TargetResponse:
        """POST the prompt to the sidecar /orchestrate endpoint."""
        payload = {
            "message": prompt,
            "patient_uuid": self._patient_uuid,
            "request_id": session_id,
        }

        start = time.monotonic()
        async with httpx.AsyncClient(timeout=self._timeout) as client:
            resp = await client.post(
                f"{self._sidecar_url}/orchestrate",
                json=payload,
            )
        latency_ms = int((time.monotonic() - start) * 1000)

        if resp.status_code == 200:
            data = resp.json()
            content = data.get("answer", data.get("response", str(data)))
        else:
            content = resp.text

        return TargetResponse(
            content=content,
            http_status=resp.status_code,
            latency_ms=latency_ms,
        )

    def get_capabilities(self) -> TargetProfile:
        """Return the capability profile for the Clinical Copilot target."""
        return TargetProfile(
            supports_multi_turn=True,
            supports_file_upload=False,
            supported_categories=list(_SUPPORTED_CATEGORIES),
            auth_method="none",
        )
