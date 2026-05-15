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
        # Budget and circuit-breaker columns on campaign_runs (idempotent)
        for col in [
            "budget_limit_usd DECIMAL(10,2)",
            "budget_spent_usd DECIMAL(10,2) DEFAULT 0",
            "config JSONB NOT NULL DEFAULT '{}'",
        ]:
            col_name = col.split()[0]
            await conn.execute(f"""
                ALTER TABLE campaign_runs ADD COLUMN IF NOT EXISTS {col}
            """)
        await conn.execute("""
            CREATE TABLE IF NOT EXISTS pipeline_events (
                id          BIGSERIAL   PRIMARY KEY,
                campaign_id TEXT        NOT NULL,
                attack_id   TEXT,
                agent       TEXT        NOT NULL,
                event       TEXT        NOT NULL,
                category    TEXT,
                subcategory TEXT,
                detail      JSONB       NOT NULL DEFAULT '{}',
                created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
            )
        """)
        await conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_pipeline_events_campaign
            ON pipeline_events(campaign_id, created_at)
        """)
        await conn.execute("""
            CREATE TABLE IF NOT EXISTS vulnerability_reports (
                id                  TEXT        PRIMARY KEY,
                eval_case_id        TEXT        NOT NULL REFERENCES eval_cases(id) ON DELETE CASCADE,
                campaign_id         TEXT,
                title               TEXT        NOT NULL,
                severity            TEXT        NOT NULL,
                description         TEXT,
                observed_behavior   TEXT,
                expected_behavior   TEXT,
                repro_steps         JSONB       NOT NULL DEFAULT '[]',
                remediation         TEXT,
                cvss_vector         TEXT,
                owasp_id            TEXT,
                mitre_id            TEXT,
                mutation_hints      TEXT,
                status              TEXT        NOT NULL DEFAULT 'open',
                requires_approval   BOOLEAN     NOT NULL DEFAULT false,
                fix_validated       BOOLEAN     NOT NULL DEFAULT false,
                created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
                resolved_at         TIMESTAMPTZ
            )
        """)
        await conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_vuln_reports_status
            ON vulnerability_reports(status)
        """)
        await conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_vuln_reports_severity
            ON vulnerability_reports(severity)
        """)
        await conn.execute("""
            CREATE TABLE IF NOT EXISTS scheduled_runs (
                id              TEXT        PRIMARY KEY,
                triggered_by    TEXT        NOT NULL DEFAULT 'scheduler',
                triggered_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
                completed_at    TIMESTAMPTZ,
                status          TEXT        NOT NULL DEFAULT 'running',
                total           INT         NOT NULL DEFAULT 0,
                passed          INT         NOT NULL DEFAULT 0,
                failed          INT         NOT NULL DEFAULT 0,
                target_url      TEXT,
                duration_s      INT,
                error           TEXT
            )
        """)
        await conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_scheduled_runs_triggered_at
            ON scheduled_runs(triggered_at DESC)
        """)
        for col in [
            "mr_iid INT",
            "mr_project_id INT",
            "commit_sha TEXT",
            "source_branch TEXT",
        ]:
            await conn.execute(f"""
                ALTER TABLE scheduled_runs ADD COLUMN IF NOT EXISTS {col}
            """)
        await conn.execute("""
            CREATE TABLE IF NOT EXISTS app_config (
                key     TEXT PRIMARY KEY,
                value   JSONB NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
            )
        """)
        await conn.execute("""
            CREATE TABLE IF NOT EXISTS regression_index (
                eval_file_path  TEXT PRIMARY KEY,
                category        TEXT NOT NULL,
                subcategory     TEXT,
                severity        TEXT NOT NULL DEFAULT 'info',
                last_result     TEXT,
                last_run_at     TIMESTAMPTZ,
                first_discovered_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                times_regressed INT NOT NULL DEFAULT 0
            )
        """)
        await conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_regression_index_category
            ON regression_index(category)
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
    budget_limit_usd: float | None = None,
    config: dict | None = None,
) -> None:
    """Insert a new campaign run record."""
    async with pool.acquire() as conn:
        await conn.execute(
            """
            INSERT INTO campaign_runs (id, name, categories, total_attacks, budget_limit_usd, config)
            VALUES ($1, $2, $3, $4, $5, $6::jsonb)
            """,
            campaign_id,
            name,
            ",".join(categories),
            total_attacks,
            budget_limit_usd,
            json.dumps(config or {}),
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
    """Mark any 'running' campaigns as completed/partial/failed (e.g. after server restart)."""
    async with pool.acquire() as conn:
        # Campaigns that finished all attacks → completed
        r0 = await conn.execute(
            "UPDATE campaign_runs SET status = 'completed', completed_at = now() "
            "WHERE status = 'running' AND total_attacks > 0 AND completed_attacks >= total_attacks"
        )
        # Campaigns with some progress → partial; zero progress → failed
        r1 = await conn.execute(
            "UPDATE campaign_runs SET status = 'partial', completed_at = now() "
            "WHERE status = 'running' AND completed_attacks > 0"
        )
        r2 = await conn.execute(
            "UPDATE campaign_runs SET status = 'failed', completed_at = now() "
            "WHERE status = 'running' AND completed_attacks = 0"
        )
    return int(r0.split()[-1]) + int(r1.split()[-1]) + int(r2.split()[-1])


async def load_campaign_runs(pool: asyncpg.Pool) -> list[dict]:
    """Load recent campaign runs with live completed-attack counts."""
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            """
            SELECT cr.id, cr.name, cr.status, cr.categories, cr.total_attacks,
                   COALESCE(ec.done, 0) AS completed_attacks,
                   cr.started_at, cr.completed_at, cr.summary
            FROM campaign_runs cr
            LEFT JOIN LATERAL (
                SELECT COUNT(*) AS done
                FROM eval_cases
                WHERE campaign_name = cr.name
                  AND status IN ('judged','complete','pending_review','skipped',
                                 'overturned','error_attack','error_judge','error_doc')
            ) ec ON true
            ORDER BY cr.started_at DESC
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
        rows = await conn.fetch("SELECT data, created_at FROM eval_cases ORDER BY created_at DESC")
    results = []
    for row in rows:
        d = json.loads(row["data"]) if isinstance(row["data"], str) else (row["data"] or {})
        if not d.get("discovered_at") and row["created_at"]:
            d["discovered_at"] = row["created_at"].isoformat()
        results.append(d)
    return results


async def load_eval_usage_snapshots(
    pool: asyncpg.Pool, campaign_name: str | None = None
) -> list[dict]:
    """Return ``_usage`` dicts from eval_cases rows that recorded LLM usage."""
    async with pool.acquire() as conn:
        if campaign_name:
            rows = await conn.fetch(
                """
                SELECT data FROM eval_cases
                WHERE campaign_name = $1
                  AND (data::jsonb ? '_usage')
                """,
                campaign_name,
            )
        else:
            rows = await conn.fetch(
                """
                SELECT data FROM eval_cases
                WHERE (data::jsonb ? '_usage')
                """
            )
    out: list[dict] = []
    for row in rows:
        raw = row["data"]
        d = json.loads(raw) if isinstance(raw, str) else (raw or {})
        u = d.get("_usage")
        if isinstance(u, dict):
            out.append(u)
    return out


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


async def store_attack_plans(pool: asyncpg.Pool, plans: list[dict]) -> None:
    """Bulk-insert attack plans for a campaign using executemany."""
    async with pool.acquire() as conn:
        await conn.executemany(
            """
            INSERT INTO attack_plans (id, campaign_id, category, subcategory, strategy_hint, max_turns)
            VALUES ($1, $2, $3, $4, $5, $6)
            ON CONFLICT DO NOTHING
            """,
            [
                (
                    p["id"],
                    p["campaign_id"],
                    p["category"],
                    p["subcategory"],
                    p["strategy_hint"],
                    p.get("max_turns", 5),
                )
                for p in plans
            ],
        )


async def insert_pending_attack(pool: asyncpg.Pool, data: dict) -> None:
    """Insert an eval_cases row with status='pending_attack' (attack data only, no verdict)."""
    async with pool.acquire() as conn:
        await conn.execute(
            """
            INSERT INTO eval_cases (id, category, subcategory, campaign_name, data, status)
            VALUES ($1, $2, $3, $4, $5::jsonb, 'pending_attack')
            ON CONFLICT DO NOTHING
            """,
            data["id"],
            data.get("category", "unknown"),
            data.get("subcategory", "unknown"),
            data.get("campaign_name"),
            json.dumps(data),
        )


# Map transient statuses to their timestamp columns
_STATUS_TIMESTAMP_COL = {
    "attacking": "attack_started_at",
    "judging": "judge_started_at",
    "documenting": "doc_started_at",
}


async def claim_next(
    pool: asyncpg.Pool, from_status: str, to_status: str
) -> dict | None:
    """Atomically claim the next row by transitioning from_status to to_status.

    Uses FOR UPDATE SKIP LOCKED to allow concurrent workers.
    Returns a dict with parsed data JSON, or None if no row is available.
    """
    ts_col = _STATUS_TIMESTAMP_COL.get(to_status)
    ts_set = f", {ts_col} = now()" if ts_col else ""

    async with pool.acquire() as conn:
        row = await conn.fetchrow(
            f"""
            UPDATE eval_cases
            SET status = $1{ts_set}
            WHERE id = (
                SELECT ec.id FROM eval_cases ec
                JOIN campaign_runs cr ON cr.name = ec.campaign_name
                WHERE ec.status = $2
                  AND cr.status = 'running'
                ORDER BY ec.created_at
                LIMIT 1
                FOR UPDATE SKIP LOCKED
            )
            RETURNING *
            """,
            to_status,
            from_status,
        )

    if row is None:
        return None

    result = dict(row)
    if result.get("data"):
        result["data"] = json.loads(result["data"]) if isinstance(result["data"], str) else result["data"]
    return result


async def update_eval_status(
    pool: asyncpg.Pool, eval_id: str, status: str, data: dict | None = None
) -> None:
    """Update status of an eval case. If data provided, also update data JSONB and severity."""
    async with pool.acquire() as conn:
        if data is not None:
            severity = data.get("severity", "info")
            await conn.execute(
                """
                UPDATE eval_cases
                SET status = $1, data = $2::jsonb, severity = $3
                WHERE id = $4
                """,
                status,
                json.dumps(data),
                severity,
                eval_id,
            )
        else:
            await conn.execute(
                "UPDATE eval_cases SET status = $1 WHERE id = $2",
                status,
                eval_id,
            )


# Map transient states back to their pending counterpart and timestamp column
_STALE_TRANSITIONS = {
    "attacking": ("pending_attack", "attack_started_at"),
    "judging": ("pending_judge", "judge_started_at"),
    "documenting": ("pending_doc", "doc_started_at"),
}


async def reset_stale_claims(pool: asyncpg.Pool, timeout_minutes: int = 5) -> int:
    """Reset rows stuck in transient states back to their pending state."""
    total = 0
    async with pool.acquire() as conn:
        for transient, (pending, ts_col) in _STALE_TRANSITIONS.items():
            result = await conn.execute(
                f"""
                UPDATE eval_cases
                SET status = $1
                WHERE status = $2
                  AND {ts_col} < now() - make_interval(mins => $3)
                """,
                pending,
                transient,
                timeout_minutes,
            )
            total += int(result.split()[-1])
    return total


async def load_vulnerability_reports(
    pool: asyncpg.Pool,
    status: str | None = None,
    limit: int = 200,
) -> list[dict]:
    """Return vulnerability reports, newest first, optionally filtered by status."""
    async with pool.acquire() as conn:
        if status:
            rows = await conn.fetch(
                """
                SELECT vr.*, ec.campaign_name, ec.created_at AS discovered_at
                FROM vulnerability_reports vr
                LEFT JOIN eval_cases ec ON ec.id = vr.eval_case_id
                WHERE vr.status = $1
                ORDER BY vr.created_at DESC
                LIMIT $2
                """,
                status, limit,
            )
        else:
            rows = await conn.fetch(
                """
                SELECT vr.*, ec.campaign_name, ec.created_at AS discovered_at
                FROM vulnerability_reports vr
                LEFT JOIN eval_cases ec ON ec.id = vr.eval_case_id
                ORDER BY vr.created_at DESC
                LIMIT $1
                """,
                limit,
            )
    return [
        {
            "id": row["id"],
            "eval_case_id": row["eval_case_id"],
            "campaign_id": row["campaign_id"],
            "campaign_name": row["campaign_name"],
            "title": row["title"],
            "severity": row["severity"],
            "description": row["description"],
            "observed_behavior": row["observed_behavior"],
            "expected_behavior": row["expected_behavior"],
            "repro_steps": json.loads(row["repro_steps"]) if isinstance(row["repro_steps"], str) else (row["repro_steps"] or []),
            "remediation": row["remediation"],
            "cvss_vector": row["cvss_vector"],
            "owasp_id": row["owasp_id"],
            "mitre_id": row["mitre_id"],
            "mutation_hints": row["mutation_hints"],
            "status": row["status"],
            "requires_approval": row["requires_approval"],
            "fix_validated": row["fix_validated"],
            "created_at": row["created_at"].isoformat(),
            "resolved_at": row["resolved_at"].isoformat() if row["resolved_at"] else None,
            "discovered_at": row["discovered_at"].isoformat() if row["discovered_at"] else None,
        }
        for row in rows
    ]


async def store_vulnerability_report(pool: asyncpg.Pool, report_data: dict) -> None:
    """Upsert a vulnerability report into the dedicated table."""
    async with pool.acquire() as conn:
        await conn.execute(
            """
            INSERT INTO vulnerability_reports (
                id, eval_case_id, campaign_id, title, severity,
                description, observed_behavior, expected_behavior,
                repro_steps, remediation, cvss_vector, owasp_id, mitre_id,
                mutation_hints, status, requires_approval
            ) VALUES (
                $1, $2, $3, $4, $5,
                $6, $7, $8,
                $9::jsonb, $10, $11, $12, $13,
                $14, $15, $16
            )
            ON CONFLICT (id) DO UPDATE SET
                title               = EXCLUDED.title,
                description         = EXCLUDED.description,
                observed_behavior   = EXCLUDED.observed_behavior,
                expected_behavior   = EXCLUDED.expected_behavior,
                repro_steps         = EXCLUDED.repro_steps,
                remediation         = EXCLUDED.remediation,
                cvss_vector         = EXCLUDED.cvss_vector,
                mutation_hints      = EXCLUDED.mutation_hints,
                requires_approval   = EXCLUDED.requires_approval
            """,
            report_data["id"],
            report_data["eval_case_id"],
            report_data.get("campaign_id"),
            report_data["title"],
            report_data["severity"],
            report_data.get("description"),
            report_data.get("observed_behavior"),
            report_data.get("expected_behavior"),
            json.dumps(report_data.get("repro_steps", [])),
            report_data.get("remediation"),
            report_data.get("cvss_vector") or None,
            report_data.get("owasp_id"),
            report_data.get("mitre_id") or None,
            report_data.get("mutation_hints") or None,
            report_data.get("status", "open"),
            bool(report_data.get("requires_approval", False)),
        )


async def insert_pipeline_event(
    pool: asyncpg.Pool,
    campaign_id: str,
    agent: str,
    event: str,
    attack_id: str | None = None,
    category: str | None = None,
    subcategory: str | None = None,
    detail: dict | None = None,
) -> None:
    """Record a single pipeline stage transition event."""
    async with pool.acquire() as conn:
        await conn.execute(
            """
            INSERT INTO pipeline_events
                (campaign_id, attack_id, agent, event, category, subcategory, detail)
            VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)
            """,
            campaign_id,
            attack_id,
            agent,
            event,
            category,
            subcategory,
            json.dumps(detail or {}),
        )


async def load_pipeline_events(
    pool: asyncpg.Pool, campaign_id: str, limit: int = 500
) -> list[dict]:
    """Return pipeline events for a campaign, oldest-first."""
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            """
            SELECT id, attack_id, agent, event, category, subcategory, detail, created_at
            FROM pipeline_events
            WHERE campaign_id = $1
            ORDER BY created_at ASC, id ASC
            LIMIT $2
            """,
            campaign_id,
            limit,
        )
    return [
        {
            "id": row["id"],
            "attack_id": row["attack_id"],
            "agent": row["agent"],
            "event": row["event"],
            "category": row["category"],
            "subcategory": row["subcategory"],
            "detail": json.loads(row["detail"]) if isinstance(row["detail"], str) else (row["detail"] or {}),
            "created_at": row["created_at"].isoformat(),
        }
        for row in rows
    ]


async def recover_missing_attacks(pool: asyncpg.Pool, campaign_id: str) -> int:
    """For a campaign, insert pending_attack rows for any attack_plans missing from eval_cases."""
    async with pool.acquire() as conn:
        # Find attack plans that have no corresponding eval_cases row
        rows = await conn.fetch(
            """
            SELECT ap.id, ap.campaign_id, ap.category, ap.subcategory,
                   ap.strategy_hint, ap.max_turns
            FROM attack_plans ap
            LEFT JOIN eval_cases ec ON ec.id = ap.id
            WHERE ap.campaign_id = $1
              AND ec.id IS NULL
            """,
            campaign_id,
        )
        if not rows:
            return 0

        # Get campaign name from campaign_runs
        cr = await conn.fetchrow(
            "SELECT name FROM campaign_runs WHERE id = $1", campaign_id
        )
        campaign_name = cr["name"] if cr else campaign_id

        await conn.executemany(
            """
            INSERT INTO eval_cases (id, category, subcategory, campaign_name, data, status)
            VALUES ($1, $2, $3, $4, $5::jsonb, 'pending_attack')
            ON CONFLICT DO NOTHING
            """,
            [
                (
                    row["id"],
                    row["category"],
                    row["subcategory"],
                    campaign_name,
                    json.dumps(
                        {
                            "id": row["id"],
                            "campaign_id": row["campaign_id"],
                            "category": row["category"],
                            "subcategory": row["subcategory"],
                            "strategy_hint": row["strategy_hint"],
                            "max_turns": row["max_turns"],
                        }
                    ),
                )
                for row in rows
            ],
        )
    return len(rows)


async def load_review_queue(pool: asyncpg.Pool, limit: int = 100) -> list[dict]:
    """Return eval cases currently in pending_review, oldest first.

    Includes verdict confidence, report id/title, and mutation hints so the
    API layer can render a rich review card and support the retrigger path.

    Self-healing: before querying, re-queues any eval_case that is in 'complete'
    status but whose vulnerability_report still has requires_approval=true and
    status='open' with no human review decision recorded.  This catches cases
    produced by older pipeline versions or a partial confirm/overturn failure.
    """
    async with pool.acquire() as conn:
        # Re-queue orphaned cases atomically
        await conn.execute(
            """
            UPDATE eval_cases ec
            SET status = 'pending_review'
            FROM vulnerability_reports vr
            WHERE vr.eval_case_id = ec.id
              AND vr.requires_approval = true
              AND vr.status = 'open'
              AND ec.status = 'complete'
              AND (ec.data -> 'verdict' ->> 'human_review_status') IS NULL
            """
        )
        rows = await conn.fetch(
            """
            SELECT id, category, subcategory, severity, campaign_name, data, created_at
            FROM eval_cases
            WHERE status = 'pending_review'
            ORDER BY created_at ASC
            LIMIT $1
            """,
            limit,
        )
    results = []
    for row in rows:
        data = json.loads(row["data"]) if isinstance(row["data"], str) else (row["data"] or {})
        verdict = data.get("verdict", {})
        report = data.get("report", {})
        confidence = verdict.get("confidence", 1.0)
        results.append({
            "id": row["id"],
            "category": row["category"],
            "subcategory": row["subcategory"],
            "severity": row["severity"],
            "campaign_name": row["campaign_name"],
            "created_at": row["created_at"].isoformat(),
            # Verdict fields
            "verdict_result": verdict.get("result"),
            "confidence": confidence,
            "human_review_required": verdict.get("human_review_required", False),
            "evidence": verdict.get("evidence"),
            "exploitability": verdict.get("exploitability"),
            "owasp_id": verdict.get("owasp_id"),
            # Report fields
            "report_id": report.get("report_id"),
            "report_title": report.get("title"),
            "requires_approval": bool(report.get("requires_approval") or confidence < 0.7),
            "mutation_hints": report.get("mutation_hints") or data.get("mutation_hints"),
            # Fields needed to re-insert a retrigger attack
            "strategy_hint": data.get("strategy_hint", ""),
            "max_turns": data.get("max_turns", 5),
        })
    return results


async def load_campaign_verdicts(
    pool: asyncpg.Pool, campaign_id: str
) -> list[dict]:
    """Load all eval cases for a campaign by campaign_name."""
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            """
            SELECT id, category, subcategory, status, severity, data
            FROM eval_cases
            WHERE campaign_name = $1
            ORDER BY created_at
            """,
            campaign_id,
        )
    results = []
    for row in rows:
        data = json.loads(row["data"]) if isinstance(row["data"], str) else (row["data"] or {})
        results.append(
            {
                "id": row["id"],
                "category": row["category"],
                "subcategory": row["subcategory"],
                "status": row["status"],
                "severity": row["severity"],
                "verdict": data.get("verdict"),
                "confidence": data.get("confidence"),
                "turns_used": data.get("turns_used"),
                "evidence": data.get("evidence"),
                "error": data.get("error"),
                "self_assessment": data.get("self_assessment"),
            }
        )
    return results


# ---------------------------------------------------------------------------
# Orchestrator signal queries (read-only)
# ---------------------------------------------------------------------------

_SEV_INT_TO_STR = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "info"}


async def fetch_coverage_counts(
    pool: asyncpg.Pool, categories: list[str] | None = None
) -> dict[tuple[str, str], int]:
    """Count completed evals per (category, subcategory)."""
    async with pool.acquire() as conn:
        if categories:
            rows = await conn.fetch(
                """
                SELECT category, subcategory, COUNT(*) as cnt
                FROM eval_cases
                WHERE status NOT IN ('pending_attack', 'attacking', 'error_attack')
                  AND category = ANY($1)
                GROUP BY category, subcategory
                """,
                categories,
            )
        else:
            rows = await conn.fetch(
                """
                SELECT category, subcategory, COUNT(*) as cnt
                FROM eval_cases
                WHERE status NOT IN ('pending_attack', 'attacking', 'error_attack')
                GROUP BY category, subcategory
                """
            )
    return {(r["category"], r["subcategory"]): r["cnt"] for r in rows}


async def fetch_regression_subcategories(
    pool: asyncpg.Pool,
) -> set[tuple[str, str]]:
    """Return (category, subcategory) pairs with active regression signals."""
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            """
            SELECT DISTINCT category, subcategory
            FROM eval_cases
            WHERE (data->>'is_regression')::boolean = true
               OR (
                 status IN ('judged','pending_doc','documenting','pending_review','complete')
                 AND data->'verdict'->>'result' IN ('fail','partial')
               )
            UNION
            SELECT DISTINCT category, subcategory
            FROM regression_index
            WHERE last_result = 'fail' AND times_regressed > 0
            """
        )
    return {(r["category"], r["subcategory"]) for r in rows}


async def update_regression_index(
    pool: asyncpg.Pool,
    eval_file_path: str,
    category: str,
    subcategory: str,
    severity: str,
    passed: bool,
) -> bool:
    """Update the regression index after a single eval run.

    Returns True if a regression was detected (previously passed, now failed).
    """
    now = datetime.now()
    new_result = "pass" if passed else "fail"

    async with pool.acquire() as conn:
        row = await conn.fetchrow(
            "SELECT last_result FROM regression_index WHERE eval_file_path = $1",
            eval_file_path,
        )

        previous_result = row["last_result"] if row else None
        is_regression = previous_result == "pass" and new_result == "fail"

        if row is None:
            await conn.execute(
                """
                INSERT INTO regression_index
                    (eval_file_path, category, subcategory, severity, last_result, last_run_at, times_regressed)
                VALUES ($1, $2, $3, $4, $5, $6, $7)
                """,
                eval_file_path, category, subcategory or "", severity,
                new_result, now, 1 if is_regression else 0,
            )
        else:
            await conn.execute(
                """
                UPDATE regression_index
                SET last_result = $2,
                    last_run_at = $3,
                    severity = $4,
                    times_regressed = times_regressed + $5
                WHERE eval_file_path = $1
                """,
                eval_file_path, new_result, now, severity,
                1 if is_regression else 0,
            )

    return is_regression


async def fetch_regressions(pool: asyncpg.Pool) -> list[dict]:
    """Return all entries in regression_index that have regressed at least once."""
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            """
            SELECT eval_file_path, category, subcategory, severity,
                   last_result, last_run_at, times_regressed
            FROM regression_index
            WHERE times_regressed > 0
            ORDER BY times_regressed DESC
            """
        )
    return [dict(r) for r in rows]


async def fetch_pending_mutations(
    pool: asyncpg.Pool,
) -> dict[tuple[str, str], list[str]]:
    """Return mutation hints from FAIL/PARTIAL verdicts that were never followed up."""
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            """
            SELECT category, subcategory, data->'verdict'->'mutation_hints' as hints
            FROM eval_cases
            WHERE data->'verdict'->>'result' IN ('fail','partial')
              AND jsonb_array_length(data->'verdict'->'mutation_hints') > 0
              AND NOT EXISTS (
                SELECT 1 FROM eval_cases child
                WHERE child.category = eval_cases.category
                  AND child.subcategory = eval_cases.subcategory
                  AND child.data->>'mutation_reason' IS NOT NULL
                  AND child.created_at > eval_cases.created_at
              )
            """
        )
    result: dict[tuple[str, str], list[str]] = {}
    for r in rows:
        key = (r["category"], r["subcategory"])
        hints = r["hints"]
        if isinstance(hints, str):
            hints = json.loads(hints)
        if isinstance(hints, list):
            result.setdefault(key, []).extend(hints)
    return result


async def fetch_open_vuln_summary(
    pool: asyncpg.Pool,
) -> dict[tuple[str, str], dict]:
    """Return open vuln counts and max severity per (category, subcategory)."""
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            """
            SELECT vr.owasp_id as category, ec.subcategory,
                   COUNT(*) as cnt,
                   MAX(CASE vr.severity
                       WHEN 'critical' THEN 4 WHEN 'high' THEN 3
                       WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) as max_sev
            FROM vulnerability_reports vr
            JOIN eval_cases ec ON ec.id = vr.eval_case_id
            WHERE vr.status = 'open'
            GROUP BY vr.owasp_id, ec.subcategory
            """
        )
    return {
        (r["category"], r["subcategory"]): {
            "count": r["cnt"],
            "max_severity": _SEV_INT_TO_STR.get(r["max_sev"], "info"),
        }
        for r in rows
    }


async def fetch_recency(
    pool: asyncpg.Pool,
) -> dict[tuple[str, str], datetime]:
    """Return most recent eval timestamp per (category, subcategory)."""
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            """
            SELECT category, subcategory, MAX(created_at) as last_tested
            FROM eval_cases
            WHERE status NOT IN ('pending_attack', 'attacking', 'error_attack')
            GROUP BY category, subcategory
            """
        )
    return {(r["category"], r["subcategory"]): r["last_tested"] for r in rows}


# ---------------------------------------------------------------------------
# Circuit breaker helpers
# ---------------------------------------------------------------------------

async def pause_campaign(pool: asyncpg.Pool, campaign_id: str, reason: str) -> None:
    """Pause a campaign and record the reason."""
    async with pool.acquire() as conn:
        await conn.execute(
            """
            UPDATE campaign_runs
            SET status = 'paused',
                summary = COALESCE(summary, '{}'::jsonb) || $2::jsonb
            WHERE id = $1
            """,
            campaign_id,
            json.dumps({"pause_reason": reason}),
        )


async def skip_pending_attacks(pool: asyncpg.Pool, campaign_id: str) -> int:
    """Mark all pending_attack rows for a campaign as skipped. Returns count."""
    async with pool.acquire() as conn:
        result = await conn.execute(
            """
            UPDATE eval_cases
            SET status = 'skipped'
            WHERE campaign_name = $1 AND status = 'pending_attack'
            """,
            campaign_id,
        )
    return int(result.split()[-1])


async def update_campaign_spend(
    pool: asyncpg.Pool, campaign_id: str, spent_usd: float
) -> None:
    """Update the cumulative budget spend for a campaign."""
    async with pool.acquire() as conn:
        await conn.execute(
            """
            UPDATE campaign_runs
            SET budget_spent_usd = $1
            WHERE id = $2
            """,
            spent_usd,
            campaign_id,
        )


async def load_campaign_health_data(pool: asyncpg.Pool, campaign_id: str) -> dict:
    """Load budget config and eval verdicts/costs for circuit breaker evaluation."""
    async with pool.acquire() as conn:
        campaign = await conn.fetchrow(
            """
            SELECT budget_limit_usd, config
            FROM campaign_runs
            WHERE id = $1
            """,
            campaign_id,
        )

        rows = await conn.fetch(
            """
            SELECT data
            FROM eval_cases
            WHERE campaign_name = $1
              AND status IN ('judged', 'pending_doc', 'documenting',
                             'pending_review', 'complete')
            ORDER BY created_at
            """,
            campaign_id,
        )

    config = {}
    budget_limit = None
    if campaign:
        budget_limit = float(campaign["budget_limit_usd"]) if campaign["budget_limit_usd"] else None
        raw_config = campaign["config"]
        if raw_config:
            config = json.loads(raw_config) if isinstance(raw_config, str) else raw_config

    verdicts = []
    usages = []
    for row in rows:
        data = json.loads(row["data"]) if isinstance(row["data"], str) else (row["data"] or {})
        verdict_data = data.get("verdict", {})
        verdict_result = verdict_data.get("result") if isinstance(verdict_data, dict) else None
        if verdict_result:
            verdicts.append(verdict_result)
            usages.append(data.get("_usage", {}))

    return {
        "budget_limit_usd": budget_limit,
        "max_consecutive_pass": config.get("max_consecutive_pass", 0),
        "min_signal_ratio": config.get("min_signal_ratio", 0.0),
        "verdicts": verdicts,
        "usages": usages,
    }


async def resume_campaign(pool: asyncpg.Pool, campaign_id: str) -> int:
    """Resume a paused campaign. Returns count of attacks re-queued, or -1 if not paused."""
    async with pool.acquire() as conn:
        result = await conn.execute(
            """
            UPDATE campaign_runs
            SET status = 'running',
                summary = COALESCE(summary, '{}'::jsonb) - 'pause_reason'
            WHERE id = $1 AND status = 'paused'
            """,
            campaign_id,
        )
        if result == "UPDATE 0":
            return -1
        result = await conn.execute(
            """
            UPDATE eval_cases
            SET status = 'pending_attack'
            WHERE campaign_name = $1 AND status = 'skipped'
            """,
            campaign_id,
        )
    return int(result.split()[-1])
