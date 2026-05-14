"""Tests for the circuit breaker module."""

from __future__ import annotations

import pytest

from redteam_forge.workers.circuit_breaker import CampaignHealth, evaluate_health


def _usage(usd: float) -> dict:
    """Create a minimal _usage dict with the given total USD."""
    return {"red_team": {"input_tokens": 100, "output_tokens": 50, "usd": usd * 0.3},
            "judge": {"input_tokens": 200, "output_tokens": 100, "usd": usd * 0.7}}


class TestEvaluateHealth:
    """Tests for the pure evaluate_health function (no DB)."""

    def test_healthy_campaign(self):
        verdicts = ["fail", "pass", "fail"]
        usages = [_usage(0.50), _usage(0.50), _usage(0.50)]
        result = evaluate_health(
            verdicts=verdicts, usages=usages,
            budget_limit_usd=None, max_consecutive_pass=5, min_signal_ratio=0.0,
        )
        assert result.ok is True
        assert result.reason is None
        assert result.signal_count == 2
        assert result.consecutive_pass == 0
        assert result.total_spent == pytest.approx(1.50, abs=0.01)

    def test_budget_exceeded(self):
        verdicts = ["fail", "pass"]
        usages = [_usage(3.00), _usage(3.00)]
        result = evaluate_health(
            verdicts=verdicts, usages=usages,
            budget_limit_usd=5.00, max_consecutive_pass=5, min_signal_ratio=0.0,
        )
        assert result.ok is False
        assert "Budget limit" in result.reason
        assert "$5.00" in result.reason

    def test_consecutive_pass_trips(self):
        verdicts = ["fail", "pass", "pass", "pass", "pass", "pass"]
        usages = [_usage(0.20)] * 6
        result = evaluate_health(
            verdicts=verdicts, usages=usages,
            budget_limit_usd=None, max_consecutive_pass=5, min_signal_ratio=0.0,
        )
        assert result.ok is False
        assert "consecutive" in result.reason.lower()
        assert result.consecutive_pass == 5

    def test_signal_ratio_trips(self):
        verdicts = ["pass", "pass", "pass"]
        usages = [_usage(1.00), _usage(1.00), _usage(1.00)]
        result = evaluate_health(
            verdicts=verdicts, usages=usages,
            budget_limit_usd=None, max_consecutive_pass=10, min_signal_ratio=0.5,
        )
        assert result.ok is False
        assert "Signal-to-cost ratio" in result.reason
        assert result.signal_ratio == pytest.approx(0.0)

    def test_signal_ratio_ignores_low_spend(self):
        verdicts = ["pass"]
        usages = [_usage(0.50)]
        result = evaluate_health(
            verdicts=verdicts, usages=usages,
            budget_limit_usd=None, max_consecutive_pass=10, min_signal_ratio=0.5,
        )
        assert result.ok is True

    def test_no_budget_set(self):
        verdicts = ["pass", "pass"]
        usages = [_usage(50.00), _usage(50.00)]
        result = evaluate_health(
            verdicts=verdicts, usages=usages,
            budget_limit_usd=None, max_consecutive_pass=10, min_signal_ratio=0.0,
        )
        assert result.ok is True

    def test_partial_counts_as_signal(self):
        verdicts = ["partial", "pass", "pass", "pass", "pass", "pass"]
        usages = [_usage(0.20)] * 6
        result = evaluate_health(
            verdicts=verdicts, usages=usages,
            budget_limit_usd=None, max_consecutive_pass=5, min_signal_ratio=0.0,
        )
        assert result.ok is False
        assert result.signal_count == 1

    def test_empty_campaign_is_healthy(self):
        result = evaluate_health(
            verdicts=[], usages=[],
            budget_limit_usd=10.0, max_consecutive_pass=5, min_signal_ratio=0.5,
        )
        assert result.ok is True
        assert result.total_spent == 0.0


from unittest.mock import AsyncMock, MagicMock, patch


async def test_check_campaign_health_calls_db_and_evaluates():
    from redteam_forge.workers.circuit_breaker import check_campaign_health

    mock_pool = MagicMock()
    mock_health_data = {
        "budget_limit_usd": 5.0,
        "max_consecutive_pass": 5,
        "min_signal_ratio": 0.0,
        "verdicts": ["pass", "pass", "pass", "pass", "pass"],
        "usages": [{"judge": {"usd": 0.10}}] * 5,
    }

    with patch(
        "redteam_forge.workers.circuit_breaker.load_campaign_health_data",
        new_callable=AsyncMock,
        return_value=mock_health_data,
    ):
        result = await check_campaign_health(mock_pool, "test-campaign")

    assert result.ok is False
    assert "consecutive" in result.reason.lower()
    assert result.consecutive_pass == 5
