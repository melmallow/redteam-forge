"""Async PostgreSQL connection helpers using asyncpg."""

from __future__ import annotations

import json
import os

import asyncpg

DEFAULT_DATABASE_URL = "postgresql://redteam:redteam@localhost:5432/redteam_forge"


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
