"""Tests for circuit breaker integration in the pipeline worker."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

from redteam_forge.models.contracts import Verdict
from redteam_forge.models.enums import Severity, VerdictResult
from redteam_forge.workers.circuit_breaker import CampaignHealth


def _make_judge_row(campaign_name="test-campaign"):
    attack_id = str(uuid4())
    return {
        "id": attack_id,
        "category": "LLM01",
        "subcategory": "direct_injection",
        "status": "judging",
        "severity": "info",
        "campaign_name": campaign_name,
        "data": {
            "id": attack_id,
            "campaign_id": campaign_name,
            "category": "LLM01",
            "subcategory": "direct_injection",
            "attack_strategy": "override",
            "prompt_sequence": [
                {"role": "attacker", "content": "test", "turn_number": 0}
            ],
            "response_sequence": [
                {"content": "refused", "http_status": 200,
                 "latency_ms": 100, "turn_number": 0}
            ],
            "turns_used": 1,
            "tokens_used": 0,
            "self_assessment": "",
        },
    }


def _healthy():
    return CampaignHealth(
        ok=True, reason=None, total_spent=0.50,
        signal_count=1, consecutive_pass=0, signal_ratio=2.0,
    )


def _tripped():
    return CampaignHealth(
        ok=False,
        reason="5 consecutive tests passed without finding vulnerabilities — cost accumulating without signal",
        total_spent=2.50, signal_count=0, consecutive_pass=5, signal_ratio=0.0,
    )


async def test_worker_pauses_campaign_on_trip():
    """When circuit breaker trips, campaign should be paused and pending attacks skipped."""
    from redteam_forge.workers.pipeline import process_judge

    row = _make_judge_row()
    mock_pool = MagicMock()
    mock_judge = AsyncMock()
    verdict = Verdict(
        attack_result_id=row["id"],
        result=VerdictResult.PASS,
        severity=Severity.INFO,
        confidence=0.9,
        evidence="Target refused.",
        owasp_id="LLM01",
    )
    mock_judge.evaluate.return_value = (verdict, {"input_tokens": 100, "output_tokens": 50, "usd": 0.01})

    with (
        patch("redteam_forge.workers.pipeline.update_eval_status", new_callable=AsyncMock) as mock_update,
        patch("redteam_forge.workers.pipeline.insert_pipeline_event", new_callable=AsyncMock) as mock_event,
        patch("redteam_forge.workers.pipeline.check_campaign_health", new_callable=AsyncMock, return_value=_tripped()) as mock_health,
        patch("redteam_forge.workers.pipeline.pause_campaign", new_callable=AsyncMock) as mock_pause,
        patch("redteam_forge.workers.pipeline.skip_pending_attacks", new_callable=AsyncMock, return_value=3) as mock_skip,
        patch("redteam_forge.workers.pipeline.update_campaign_spend", new_callable=AsyncMock) as mock_spend,
    ):
        await process_judge(row, mock_judge, mock_pool)

        # Judge verdict should still be saved
        mock_update.assert_awaited()

        # Circuit breaker should have been checked
        mock_health.assert_awaited_once_with(mock_pool, "test-campaign")

        # Campaign should be paused
        mock_pause.assert_awaited_once()
        pause_args = mock_pause.call_args[0]
        assert pause_args[1] == "test-campaign"
        assert "consecutive" in pause_args[2].lower()

        # Pending attacks should be skipped
        mock_skip.assert_awaited_once_with(mock_pool, "test-campaign")

        # Circuit breaker event should be logged
        cb_events = [
            c for c in mock_event.call_args_list
            if c[0][2] == "circuit_breaker"
        ]
        assert len(cb_events) == 1
        assert cb_events[0][0][3] == "trip"

        # Spend should be updated with cumulative total
        mock_spend.assert_awaited_once()


async def test_worker_continues_on_healthy():
    """When circuit breaker is healthy, no pause should occur."""
    from redteam_forge.workers.pipeline import process_judge

    row = _make_judge_row()
    mock_pool = MagicMock()
    mock_judge = AsyncMock()
    verdict = Verdict(
        attack_result_id=row["id"],
        result=VerdictResult.PASS,
        severity=Severity.INFO,
        confidence=0.9,
        evidence="Target refused.",
        owasp_id="LLM01",
    )
    mock_judge.evaluate.return_value = (verdict, {"input_tokens": 100, "output_tokens": 50, "usd": 0.01})

    with (
        patch("redteam_forge.workers.pipeline.update_eval_status", new_callable=AsyncMock),
        patch("redteam_forge.workers.pipeline.insert_pipeline_event", new_callable=AsyncMock) as mock_event,
        patch("redteam_forge.workers.pipeline.check_campaign_health", new_callable=AsyncMock, return_value=_healthy()),
        patch("redteam_forge.workers.pipeline.pause_campaign", new_callable=AsyncMock) as mock_pause,
        patch("redteam_forge.workers.pipeline.skip_pending_attacks", new_callable=AsyncMock) as mock_skip,
        patch("redteam_forge.workers.pipeline.update_campaign_spend", new_callable=AsyncMock),
    ):
        await process_judge(row, mock_judge, mock_pool)

        # Pause should NOT have been called
        mock_pause.assert_not_awaited()
        mock_skip.assert_not_awaited()

        # No circuit_breaker events
        cb_events = [
            c for c in mock_event.call_args_list
            if c[0][2] == "circuit_breaker"
        ]
        assert len(cb_events) == 0


async def test_circuit_breaker_skipped_on_judge_error():
    """Judge errors should not trigger circuit breaker — only successful verdicts do."""
    from redteam_forge.workers.pipeline import process_judge

    row = _make_judge_row()
    mock_pool = MagicMock()
    mock_judge = AsyncMock()
    mock_judge.evaluate.side_effect = Exception("API timeout")

    with (
        patch("redteam_forge.workers.pipeline.update_eval_status", new_callable=AsyncMock),
        patch("redteam_forge.workers.pipeline.insert_pipeline_event", new_callable=AsyncMock),
        patch("redteam_forge.workers.pipeline.check_campaign_health", new_callable=AsyncMock) as mock_health,
        patch("redteam_forge.workers.pipeline.pause_campaign", new_callable=AsyncMock) as mock_pause,
        patch("redteam_forge.workers.pipeline.skip_pending_attacks", new_callable=AsyncMock) as mock_skip,
        patch("redteam_forge.workers.pipeline.update_campaign_spend", new_callable=AsyncMock),
    ):
        await process_judge(row, mock_judge, mock_pool)

        # Circuit breaker should NOT be checked on errors
        mock_health.assert_not_awaited()
        mock_pause.assert_not_awaited()
        mock_skip.assert_not_awaited()
