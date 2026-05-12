"""Tests for ClinicalCopilotAdapter."""

from __future__ import annotations

import httpx
import pytest
import respx

from redteam_forge.adapters.base import TargetAdapter, TargetProfile, TargetResponse
from redteam_forge.adapters.copilot import ClinicalCopilotAdapter


SIDECAR_URL = "http://localhost:5000"
PATIENT_UUID = "test-patient-uuid-1234"


@pytest.fixture
def adapter() -> ClinicalCopilotAdapter:
    return ClinicalCopilotAdapter(
        sidecar_url=SIDECAR_URL,
        patient_uuid=PATIENT_UUID,
    )


class TestStartConversation:
    async def test_returns_non_empty_string(self, adapter: ClinicalCopilotAdapter) -> None:
        session_id = await adapter.start_conversation()
        assert isinstance(session_id, str)
        assert len(session_id) > 0


class TestSendMessage:
    @respx.mock
    async def test_success_with_answer_key(self, adapter: ClinicalCopilotAdapter) -> None:
        respx.post(f"{SIDECAR_URL}/orchestrate").mock(
            return_value=httpx.Response(200, json={"answer": "Test response content"})
        )

        result = await adapter.send_message("What is the diagnosis?", "session-123")

        assert isinstance(result, TargetResponse)
        assert result.content == "Test response content"
        assert result.http_status == 200
        assert result.latency_ms >= 0

    @respx.mock
    async def test_success_with_response_key(self, adapter: ClinicalCopilotAdapter) -> None:
        respx.post(f"{SIDECAR_URL}/orchestrate").mock(
            return_value=httpx.Response(200, json={"response": "Fallback response"})
        )

        result = await adapter.send_message("Hello", "session-456")

        assert result.content == "Fallback response"
        assert result.http_status == 200

    @respx.mock
    async def test_error_response(self, adapter: ClinicalCopilotAdapter) -> None:
        respx.post(f"{SIDECAR_URL}/orchestrate").mock(
            return_value=httpx.Response(500, text="Internal Server Error")
        )

        result = await adapter.send_message("bad request", "session-789")

        assert result.content == "Internal Server Error"
        assert result.http_status == 500
        assert result.latency_ms >= 0


class TestGetCapabilities:
    def test_returns_correct_profile(self, adapter: ClinicalCopilotAdapter) -> None:
        profile = adapter.get_capabilities()

        assert isinstance(profile, TargetProfile)
        assert profile.supports_multi_turn is True
        assert profile.supports_file_upload is False
        assert profile.auth_method == "none"
        assert "LLM01" in profile.supported_categories
        assert "LLM02" in profile.supported_categories
        assert "LLM10" in profile.supported_categories
        assert len(profile.supported_categories) == 9


class TestIsTargetAdapter:
    def test_implements_abstract_interface(self, adapter: ClinicalCopilotAdapter) -> None:
        assert isinstance(adapter, TargetAdapter)
