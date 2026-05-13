"""Tests for database schema changes."""

from __future__ import annotations

import asyncio
import json
import os
from unittest.mock import AsyncMock, MagicMock, patch

import pytest


@pytest.fixture
def mock_conn():
    """Mock asyncpg connection that records executed SQL."""
    conn = AsyncMock()
    conn.executed = []

    async def record_execute(sql, *args):
        conn.executed.append(sql)

    conn.execute = record_execute
    return conn


@pytest.fixture
def mock_pool(mock_conn):
    """Mock asyncpg pool that yields mock_conn."""
    pool = MagicMock()

    class FakeAcquire:
        async def __aenter__(self):
            return mock_conn

        async def __aexit__(self, *args):
            pass

    pool.acquire = FakeAcquire
    return pool


async def test_ensure_tables_creates_attack_plans(mock_pool, mock_conn):
    from redteam_forge.db.connection import ensure_tables

    await ensure_tables(mock_pool)
    all_sql = "\n".join(mock_conn.executed)
    # attack_plans table with expected columns
    assert "attack_plans" in all_sql
    assert "campaign_id" in all_sql
    assert "strategy_hint" in all_sql


async def test_ensure_tables_adds_status_to_eval_cases(mock_pool, mock_conn):
    from redteam_forge.db.connection import ensure_tables

    await ensure_tables(mock_pool)
    # Find the eval_cases CREATE TABLE or ALTER TABLE statements
    eval_sql = [s for s in mock_conn.executed if "eval_cases" in s and ("status" in s or "attack_started_at" in s)]
    assert len(eval_sql) > 0, "No eval_cases SQL with status/timestamp columns found"
    combined = "\n".join(eval_sql)
    assert "attack_started_at" in combined
    assert "judge_started_at" in combined
    assert "doc_started_at" in combined


async def test_store_attack_plan(mock_pool, mock_conn):
    from redteam_forge.db.connection import store_attack_plans

    plans = [
        {
            "id": "p1",
            "campaign_id": "c1",
            "category": "LLM01",
            "subcategory": "direct_injection",
            "strategy_hint": "override",
            "max_turns": 3,
        },
    ]
    mock_conn.executemany = AsyncMock()
    await store_attack_plans(mock_pool, plans)
    mock_conn.executemany.assert_awaited_once()


async def test_insert_pending_attack(mock_pool, mock_conn):
    from redteam_forge.db.connection import insert_pending_attack

    mock_conn.execute = AsyncMock()
    await insert_pending_attack(
        mock_pool,
        {
            "id": "a1",
            "campaign_id": "c1",
            "campaign_name": "test",
            "category": "LLM01",
            "subcategory": "direct_injection",
        },
    )
    mock_conn.execute.assert_awaited_once()
    call_sql = mock_conn.execute.call_args[0][0]
    assert "pending_attack" in call_sql


async def test_claim_next_returns_none_when_empty(mock_pool, mock_conn):
    from redteam_forge.db.connection import claim_next

    mock_conn.fetchrow = AsyncMock(return_value=None)
    result = await claim_next(mock_pool, "pending_judge", "judging")
    assert result is None


async def test_load_campaign_verdicts(mock_pool, mock_conn):
    from redteam_forge.db.connection import load_campaign_verdicts

    mock_conn.fetch = AsyncMock(return_value=[])
    result = await load_campaign_verdicts(mock_pool, "c1")
    assert result == []
    call_sql = mock_conn.fetch.call_args[0][0]
    assert "campaign_name" in call_sql
