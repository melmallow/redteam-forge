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
