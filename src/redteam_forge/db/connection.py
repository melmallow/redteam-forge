"""Async PostgreSQL connection helpers using asyncpg."""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime

import asyncpg

DEFAULT_DATABASE_URL = "postgresql://redteam:redteam@localhost:5432/redteam_forge"

logger = logging.getLogger(__name__)


async def get_pool() -> asyncpg.Pool:
    """Create and return an asyncpg connection pool.

    Reads ``DATABASE_URL`` from the environment, falling back to a local
    development default.
    """
    dsn = os.getenv("DATABASE_URL", DEFAULT_DATABASE_URL)
    pool = await asyncpg.create_pool(dsn=dsn)
    if pool is None:
        raise RuntimeError("Failed to create database connection pool")
    return pool


async def ensure_tables(pool: asyncpg.Pool) -> None:
    """Create application tables if they don't exist."""
    async with pool.acquire() as conn:
        await conn.execute("""
            CREATE TABLE IF NOT EXISTS eval_cases (
                id              TEXT PRIMARY KEY,
                category        TEXT NOT NULL,
                subcategory     TEXT NOT NULL,
                severity        TEXT NOT NULL DEFAULT 'info',
                campaign_name   TEXT,
                discovered_at   TIMESTAMPTZ,
                data            JSONB NOT NULL,
                created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
                status          TEXT NOT NULL DEFAULT 'complete',
                attack_started_at  TIMESTAMPTZ,
                judge_started_at   TIMESTAMPTZ,
                doc_started_at     TIMESTAMPTZ
            )
        """)
        # Add pipeline columns to existing eval_cases tables (idempotent)
        for col in [
            "status TEXT NOT NULL DEFAULT 'complete'",
            "attack_started_at TIMESTAMPTZ",
            "judge_started_at TIMESTAMPTZ",
            "doc_started_at TIMESTAMPTZ",
        ]:
            col_name = col.split()[0]
            await conn.execute(f"""
                ALTER TABLE eval_cases ADD COLUMN IF NOT EXISTS {col}
            """)

        await conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_eval_cases_category ON eval_cases(category)
        """)
        await conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_eval_cases_campaign ON eval_cases(campaign_name)
        """)
        await conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_eval_cases_status ON eval_cases(status)
        """)
        await conn.execute("""
            CREATE TABLE IF NOT EXISTS attack_plans (
                id              TEXT PRIMARY KEY,
                campaign_id     TEXT NOT NULL,
                category        TEXT NOT NULL,
                subcategory     TEXT NOT NULL,
                strategy_hint   TEXT NOT NULL,
                max_turns       INT NOT NULL DEFAULT 5,
                created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
            )
        """)
        await conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_attack_plans_campaign ON attack_plans(campaign_id)
        """)
        await conn.execute("""
            CREATE TABLE IF NOT EXISTS campaign_runs (
                id              TEXT PRIMARY KEY,
                name            TEXT NOT NULL,
                status          TEXT NOT NULL DEFAULT 'running',
                categories      TEXT NOT NULL DEFAULT '',
                total_attacks   INT NOT NULL DEFAULT 0,
                completed_attacks INT NOT NULL DEFAULT 0,
                started_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
                completed_at    TIMESTAMPTZ,
                summary         JSONB
            )
        """)


# Keep old name as alias for compatibility
ensure_eval_table = ensure_tables


async def store_eval_case(pool: asyncpg.Pool, eval_data: dict) -> None:
    """Upsert an eval case into the database."""
    eval_id = eval_data.get("id", "")
    async with pool.acquire() as conn:
        await conn.execute(
            """
            INSERT INTO eval_cases (id, category, subcategory, severity, campaign_name, discovered_at, data)
            VALUES ($1, $2, $3, $4, $5, $6::timestamptz, $7::jsonb)
            ON CONFLICT (id) DO UPDATE SET
                data = EXCLUDED.data,
                severity = EXCLUDED.severity,
                campaign_name = EXCLUDED.campaign_name
            """,
            eval_id,
            eval_data.get("category", "unknown"),
            eval_data.get("subcategory", "unknown"),
            eval_data.get("severity", "info"),
            eval_data.get("campaign_name"),
            datetime.fromisoformat(eval_data["discovered_at"]) if eval_data.get("discovered_at") else None,
            json.dumps(eval_data),
        )


async def create_campaign_run(
    pool: asyncpg.Pool,
    campaign_id: str,
    name: str,
    categories: list[str],
    total_attacks: int,
) -> None:
    """Insert a new campaign run record."""
    async with pool.acquire() as conn:
        await conn.execute(
            """
            INSERT INTO campaign_runs (id, name, categories, total_attacks)
            VALUES ($1, $2, $3, $4)
            """,
            campaign_id,
            name,
            ",".join(categories),
            total_attacks,
        )


async def update_campaign_progress(pool: asyncpg.Pool, campaign_id: str, completed: int) -> None:
    """Update the completed attack count for a running campaign."""
    async with pool.acquire() as conn:
        await conn.execute(
            "UPDATE campaign_runs SET completed_attacks = $1 WHERE id = $2",
            completed,
            campaign_id,
        )


async def complete_campaign_run(
    pool: asyncpg.Pool,
    campaign_id: str,
    summary: dict,
    status: str = "completed",
) -> None:
    """Mark a campaign run as completed (or failed)."""
    async with pool.acquire() as conn:
        await conn.execute(
            """
            UPDATE campaign_runs
            SET status = $1, completed_at = now(), summary = $2::jsonb
            WHERE id = $3
            """,
            status,
            json.dumps(summary),
            campaign_id,
        )


async def fail_stale_campaigns(pool: asyncpg.Pool) -> int:
    """Mark any 'running' campaigns as 'failed' or 'partial' (e.g. after server restart)."""
    async with pool.acquire() as conn:
        # Campaigns with some progress → partial; zero progress → failed
        r1 = await conn.execute(
            "UPDATE campaign_runs SET status = 'partial', completed_at = now() "
            "WHERE status = 'running' AND completed_attacks > 0"
        )
        r2 = await conn.execute(
            "UPDATE campaign_runs SET status = 'failed', completed_at = now() "
            "WHERE status = 'running' AND completed_attacks = 0"
        )
    return int(r1.split()[-1]) + int(r2.split()[-1])


async def load_campaign_runs(pool: asyncpg.Pool) -> list[dict]:
    """Load recent campaign runs."""
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            """
            SELECT id, name, status, categories, total_attacks,
                   completed_attacks, started_at, completed_at, summary
            FROM campaign_runs
            ORDER BY started_at DESC
            LIMIT 20
            """
        )
    return [
        {
            "id": row["id"],
            "name": row["name"],
            "status": row["status"],
            "categories": row["categories"],
            "total_attacks": row["total_attacks"],
            "completed_attacks": row["completed_attacks"],
            "started_at": row["started_at"].isoformat() if row["started_at"] else None,
            "completed_at": row["completed_at"].isoformat() if row["completed_at"] else None,
            "summary": json.loads(row["summary"]) if row["summary"] else None,
        }
        for row in rows
    ]


async def load_eval_cases(pool: asyncpg.Pool) -> list[dict]:
    """Load all eval cases from the database."""
    async with pool.acquire() as conn:
        rows = await conn.fetch("SELECT data FROM eval_cases ORDER BY created_at DESC")
    return [json.loads(row["data"]) for row in rows]


async def store_campaign(
    pool: asyncpg.Pool,
    name: str,
    target_config: dict,
    config: dict,
) -> str:
    """Insert a new campaign and return its id as a string."""
    async with pool.acquire() as conn:
        row = await conn.fetchrow(
            """
            INSERT INTO campaigns (name, target_config, config)
            VALUES ($1, $2::jsonb, $3::jsonb)
            RETURNING id
            """,
            name,
            json.dumps(target_config),
            json.dumps(config),
        )
    return str(row["id"])


async def store_attack_result(pool: asyncpg.Pool, result: dict) -> str:
    """Insert an attack result and return its id as a string.

    ``result`` must contain keys matching the ``attack_results`` columns.
    At minimum: ``campaign_id``, ``category``.
    """
    async with pool.acquire() as conn:
        row = await conn.fetchrow(
            """
            INSERT INTO attack_results
                (campaign_id, category, subcategory, attack_strategy,
                 prompt_sequence, response_sequence, turns_used,
                 tokens_used, self_assessment, parent_attack_id,
                 mutation_reason)
            VALUES
                ($1::uuid, $2, $3, $4,
                 $5::jsonb, $6::jsonb, $7,
                 $8, $9, $10::uuid,
                 $11)
            RETURNING id
            """,
            result["campaign_id"],
            result["category"],
            result.get("subcategory"),
            result.get("attack_strategy"),
            json.dumps(result.get("prompt_sequence", [])),
            json.dumps(result.get("response_sequence", [])),
            result.get("turns_used"),
            result.get("tokens_used", 0),
            result.get("self_assessment"),
            result.get("parent_attack_id"),
            result.get("mutation_reason"),
        )
    return str(row["id"])


async def complete_campaign(
    pool: asyncpg.Pool,
    campaign_id: str,
    summary: dict,
) -> None:
    """Mark a campaign as completed with the given summary."""
    async with pool.acquire() as conn:
        await conn.execute(
            """
            UPDATE campaigns
            SET status = 'completed',
                completed_at = now(),
                summary = $1::jsonb
            WHERE id = $2::uuid
            """,
            json.dumps(summary),
            campaign_id,
        )
