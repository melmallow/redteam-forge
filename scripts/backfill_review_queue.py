#!/usr/bin/env python3
"""Backfill: transition existing 'complete' eval cases to 'pending_review'.

Any case that would have been held for human review under the new routing logic
— CRITICAL/HIGH severity, or verdict confidence < 0.7 — but was already written
to 'complete' by the old pipeline gets re-queued here.

Usage
-----
# Dry run (default) — shows what would change, touches nothing:
    DATABASE_URL=postgresql://... python scripts/backfill_review_queue.py

# Apply the changes:
    DATABASE_URL=postgresql://... python scripts/backfill_review_queue.py --apply

# Confidence threshold other than 0.7:
    DATABASE_URL=postgresql://... python scripts/backfill_review_queue.py --apply --threshold 0.8

Get your Railway DATABASE_URL from:
    Railway dashboard → your project → redteam-forge service → Variables tab
    (copy the value of DATABASE_URL)
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys

REQUIRES_APPROVAL_SEVERITIES = {"critical", "high"}
DEFAULT_CONFIDENCE_THRESHOLD = 0.7


async def run(apply: bool, threshold: float) -> None:
    try:
        import asyncpg
    except ImportError:
        print("asyncpg not installed. Run: pip install asyncpg")
        sys.exit(1)

    db_url = os.environ.get("DATABASE_URL", "")
    if not db_url:
        print("ERROR: DATABASE_URL environment variable is not set.")
        print()
        print("Get it from Railway: dashboard → project → redteam-forge → Variables")
        print("Then run:  DATABASE_URL='postgresql://...' python scripts/backfill_review_queue.py")
        sys.exit(1)

    print(f"Connecting to database…")
    pool = await asyncpg.create_pool(dsn=db_url)

    # ── Find candidates ──────────────────────────────────────────────────────
    # We only backfill rows that:
    #   1. Are currently 'complete'
    #   2. Have a 'verdict' key in data (went through the judge)
    #   3. Have a 'report' key in data (went through the doc agent)
    #   4. Meet at least one human-review criterion:
    #        - severity in (critical, high)
    #        - verdict.confidence < threshold
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            """
            SELECT
                id,
                category,
                subcategory,
                severity,
                campaign_name,
                data,
                (data->'verdict'->>'confidence')::float  AS confidence,
                data->'verdict'->>'result'               AS verdict_result
            FROM eval_cases
            WHERE status = 'complete'
              AND data ? 'verdict'
              AND data ? 'report'
              AND (
                  severity IN ('critical', 'high')
                  OR (
                      data->'verdict'->>'confidence' IS NOT NULL
                      AND (data->'verdict'->>'confidence')::float < $1
                  )
              )
            ORDER BY created_at ASC
            """,
            threshold,
        )

    if not rows:
        print("✓ No rows matched the backfill criteria — queue is already up to date.")
        await pool.close()
        return

    print(f"\nFound {len(rows)} eval case(s) eligible for pending_review:\n")
    print(f"  {'ID':36s}  {'SEV':8s}  {'CONF':6s}  {'VERDICT':8s}  CATEGORY/SUBCATEGORY")
    print("  " + "-" * 80)
    for row in rows:
        conf = f"{row['confidence']:.2f}" if row["confidence"] is not None else " n/a"
        reason_parts = []
        if row["severity"] in REQUIRES_APPROVAL_SEVERITIES:
            reason_parts.append("sev")
        if row["confidence"] is not None and row["confidence"] < threshold:
            reason_parts.append("conf")
        flags = "+".join(reason_parts)
        print(
            f"  {row['id']:36s}  {row['severity']:8s}  {conf:6s}  "
            f"{(row['verdict_result'] or 'n/a'):8s}  "
            f"{row['category']}/{row['subcategory']}  [{flags}]"
        )

    if not apply:
        print(f"\n[DRY RUN] No changes made.")
        print(f"Re-run with --apply to transition these {len(rows)} row(s) to pending_review.")
        await pool.close()
        return

    # ── Apply ────────────────────────────────────────────────────────────────
    print(f"\nApplying…")
    updated = 0
    async with pool.acquire() as conn:
        for row in rows:
            data = json.loads(row["data"]) if isinstance(row["data"], str) else (row["data"] or {})

            # Annotate the verdict so the review UI knows why it's queued
            if "verdict" in data:
                reasons = []
                if row["severity"] in REQUIRES_APPROVAL_SEVERITIES:
                    reasons.append(f"{row['severity']} severity requires approval")
                if row["confidence"] is not None and row["confidence"] < threshold:
                    reasons.append(f"low confidence ({row['confidence']:.2f} < {threshold})")
                data["verdict"]["human_review_required"] = True
                data["verdict"]["human_review_reason_auto"] = "; ".join(reasons)
                data["verdict"]["human_review_status"] = "pending"

            await conn.execute(
                """
                UPDATE eval_cases
                SET status = 'pending_review',
                    data   = $1::jsonb,
                    severity = $2
                WHERE id = $3
                """,
                json.dumps(data),
                row["severity"],
                row["id"],
            )
            updated += 1
            print(f"  ✓ {row['id'][:12]}… → pending_review")

    print(f"\n✓ Backfill complete: {updated} row(s) transitioned to pending_review.")
    print("Refresh the Review Queue tab in the dashboard to see them.")
    await pool.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--apply",
        action="store_true",
        default=False,
        help="Actually apply changes (default is dry-run)",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=DEFAULT_CONFIDENCE_THRESHOLD,
        help=f"Confidence threshold below which verdicts are queued (default {DEFAULT_CONFIDENCE_THRESHOLD})",
    )
    args = parser.parse_args()

    if not args.apply:
        print("=" * 60)
        print("DRY RUN — pass --apply to commit changes")
        print("=" * 60)

    asyncio.run(run(apply=args.apply, threshold=args.threshold))


if __name__ == "__main__":
    main()
