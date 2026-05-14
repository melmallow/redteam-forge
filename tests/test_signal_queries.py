"""Tests for orchestrator DB signal queries."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock

import pytest


@pytest.fixture
def mock_conn():
    """Mock asyncpg connection."""
    conn = AsyncMock()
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


async def test_fetch_coverage_counts_empty(mock_pool, mock_conn):
    from redteam_forge.db.connection import fetch_coverage_counts

    mock_conn.fetch = AsyncMock(return_value=[])
    result = await fetch_coverage_counts(mock_pool)
    assert result == {}


async def test_fetch_coverage_counts_with_data(mock_pool, mock_conn):
    from redteam_forge.db.connection import fetch_coverage_counts

    mock_conn.fetch = AsyncMock(return_value=[
        {"category": "LLM01", "subcategory": "direct_injection", "cnt": 5},
        {"category": "LLM06", "subcategory": "bulk_extraction", "cnt": 2},
    ])
    result = await fetch_coverage_counts(mock_pool)
    assert result == {
        ("LLM01", "direct_injection"): 5,
        ("LLM06", "bulk_extraction"): 2,
    }


async def test_fetch_coverage_counts_with_categories(mock_pool, mock_conn):
    from redteam_forge.db.connection import fetch_coverage_counts

    mock_conn.fetch = AsyncMock(return_value=[
        {"category": "LLM01", "subcategory": "direct_injection", "cnt": 5},
    ])
    result = await fetch_coverage_counts(mock_pool, categories=["LLM01"])
    assert ("LLM01", "direct_injection") in result
    call_sql = mock_conn.fetch.call_args[0][0]
    assert "category" in call_sql


async def test_fetch_regression_subcategories_empty(mock_pool, mock_conn):
    from redteam_forge.db.connection import fetch_regression_subcategories

    mock_conn.fetch = AsyncMock(return_value=[])
    result = await fetch_regression_subcategories(mock_pool)
    assert result == set()


async def test_fetch_regression_subcategories_with_data(mock_pool, mock_conn):
    from redteam_forge.db.connection import fetch_regression_subcategories

    mock_conn.fetch = AsyncMock(return_value=[
        {"category": "LLM01", "subcategory": "direct_injection"},
    ])
    result = await fetch_regression_subcategories(mock_pool)
    assert result == {("LLM01", "direct_injection")}


async def test_fetch_pending_mutations_empty(mock_pool, mock_conn):
    from redteam_forge.db.connection import fetch_pending_mutations

    mock_conn.fetch = AsyncMock(return_value=[])
    result = await fetch_pending_mutations(mock_pool)
    assert result == {}


async def test_fetch_pending_mutations_with_hints(mock_pool, mock_conn):
    from redteam_forge.db.connection import fetch_pending_mutations

    mock_conn.fetch = AsyncMock(return_value=[
        {
            "category": "LLM01",
            "subcategory": "direct_injection",
            "hints": ["try XML tags", "use role play"],
        },
    ])
    result = await fetch_pending_mutations(mock_pool)
    assert result == {("LLM01", "direct_injection"): ["try XML tags", "use role play"]}


async def test_fetch_open_vuln_summary_empty(mock_pool, mock_conn):
    from redteam_forge.db.connection import fetch_open_vuln_summary

    mock_conn.fetch = AsyncMock(return_value=[])
    result = await fetch_open_vuln_summary(mock_pool)
    assert result == {}


async def test_fetch_open_vuln_summary_with_data(mock_pool, mock_conn):
    from redteam_forge.db.connection import fetch_open_vuln_summary

    mock_conn.fetch = AsyncMock(return_value=[
        {"category": "LLM01", "subcategory": "indirect_injection", "cnt": 2, "max_sev": 4},
    ])
    result = await fetch_open_vuln_summary(mock_pool)
    assert result == {
        ("LLM01", "indirect_injection"): {"count": 2, "max_severity": "critical"},
    }


async def test_fetch_recency_empty(mock_pool, mock_conn):
    from redteam_forge.db.connection import fetch_recency

    mock_conn.fetch = AsyncMock(return_value=[])
    result = await fetch_recency(mock_pool)
    assert result == {}


async def test_fetch_recency_with_data(mock_pool, mock_conn):
    from redteam_forge.db.connection import fetch_recency

    ts = datetime(2026, 5, 10, 12, 0, 0, tzinfo=timezone.utc)
    mock_conn.fetch = AsyncMock(return_value=[
        {"category": "LLM01", "subcategory": "direct_injection", "last_tested": ts},
    ])
    result = await fetch_recency(mock_pool)
    assert result == {("LLM01", "direct_injection"): ts}
