"""Tests for circuit breaker DB helpers (mocked)."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock

import pytest


async def test_pause_campaign():
    from redteam_forge.db.connection import pause_campaign

    mock_conn = AsyncMock()
    mock_pool = MagicMock()
    mock_pool.acquire.return_value.__aenter__ = AsyncMock(return_value=mock_conn)
    mock_pool.acquire.return_value.__aexit__ = AsyncMock(return_value=False)

    await pause_campaign(mock_pool, "campaign-1", "Budget exceeded")

    mock_conn.execute.assert_awaited_once()
    sql = mock_conn.execute.call_args[0][0]
    assert "paused" in sql.lower()
    assert mock_conn.execute.call_args[0][1] == "campaign-1"


async def test_skip_pending_attacks():
    from redteam_forge.db.connection import skip_pending_attacks

    mock_conn = AsyncMock()
    mock_conn.execute.return_value = "UPDATE 3"
    mock_pool = MagicMock()
    mock_pool.acquire.return_value.__aenter__ = AsyncMock(return_value=mock_conn)
    mock_pool.acquire.return_value.__aexit__ = AsyncMock(return_value=False)

    count = await skip_pending_attacks(mock_pool, "campaign-1")

    assert count == 3
    sql = mock_conn.execute.call_args[0][0]
    assert "skipped" in sql.lower()
    assert "pending_attack" in sql.lower()


async def test_update_campaign_spend():
    from redteam_forge.db.connection import update_campaign_spend

    mock_conn = AsyncMock()
    mock_pool = MagicMock()
    mock_pool.acquire.return_value.__aenter__ = AsyncMock(return_value=mock_conn)
    mock_pool.acquire.return_value.__aexit__ = AsyncMock(return_value=False)

    await update_campaign_spend(mock_pool, "campaign-1", 4.56)

    mock_conn.execute.assert_awaited_once()
    args = mock_conn.execute.call_args[0]
    assert args[1] == 4.56
    assert args[2] == "campaign-1"


async def test_load_campaign_health_data():
    from redteam_forge.db.connection import load_campaign_health_data

    mock_conn = AsyncMock()
    mock_conn.fetchrow.return_value = {
        "budget_limit_usd": 10.0,
        "config": json.dumps({"max_consecutive_pass": 3, "min_signal_ratio": 0.5}),
    }
    mock_conn.fetch.return_value = [
        {"data": json.dumps({"verdict": {"result": "pass"}, "_usage": {"judge": {"usd": 0.5}}})},
        {"data": json.dumps({"verdict": {"result": "fail"}, "_usage": {"judge": {"usd": 0.5}}})},
    ]

    mock_pool = MagicMock()
    mock_pool.acquire.return_value.__aenter__ = AsyncMock(return_value=mock_conn)
    mock_pool.acquire.return_value.__aexit__ = AsyncMock(return_value=False)

    data = await load_campaign_health_data(mock_pool, "campaign-1")

    assert data["budget_limit_usd"] == 10.0
    assert data["max_consecutive_pass"] == 3
    assert data["min_signal_ratio"] == 0.5
    assert len(data["verdicts"]) == 2
    assert len(data["usages"]) == 2
