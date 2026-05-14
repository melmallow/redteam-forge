"""Tests for the campaign resume endpoint."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest


@pytest.mark.asyncio
async def test_resume_resets_skipped_attacks():
    from redteam_forge.db.connection import resume_campaign

    mock_conn = AsyncMock()
    # First execute: update campaign_runs status
    # Second execute: reset skipped to pending_attack
    mock_conn.execute = AsyncMock(side_effect=["UPDATE 1", "UPDATE 4"])
    mock_pool = MagicMock()
    mock_pool.acquire.return_value.__aenter__ = AsyncMock(return_value=mock_conn)
    mock_pool.acquire.return_value.__aexit__ = AsyncMock(return_value=False)

    count = await resume_campaign(mock_pool, "campaign-1")

    assert count == 4
    # Verify both queries ran
    assert mock_conn.execute.await_count == 2
    # Second query should reset skipped → pending_attack
    second_sql = mock_conn.execute.call_args_list[1][0][0]
    assert "pending_attack" in second_sql
    assert "skipped" in second_sql


@pytest.mark.asyncio
async def test_resume_sets_status_running():
    from redteam_forge.db.connection import resume_campaign

    mock_conn = AsyncMock()
    mock_conn.execute = AsyncMock(side_effect=["UPDATE 1", "UPDATE 0"])
    mock_pool = MagicMock()
    mock_pool.acquire.return_value.__aenter__ = AsyncMock(return_value=mock_conn)
    mock_pool.acquire.return_value.__aexit__ = AsyncMock(return_value=False)

    await resume_campaign(mock_pool, "campaign-1")

    first_sql = mock_conn.execute.call_args_list[0][0][0]
    assert "running" in first_sql.lower()
