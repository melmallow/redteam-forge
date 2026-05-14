#!/usr/bin/env python3
"""One-time backfill: create vulnerability_reports rows from eval_cases that have reports.

Usage:
    uv run python scripts/backfill_vuln_reports.py

Requires DATABASE_URL in env (or .env file).
"""

import asyncio
import json
import os
import sys

import asyncpg


async def main():
    db_url = os.environ.get("DATABASE_URL")
    if not db_url:
        # Try loading from .env
        env_path = os.path.join(os.path.dirname(__file__), "..", ".env")
        if os.path.exists(env_path):
            for line in open(env_path):
                if line.startswith("DATABASE_URL="):
                    db_url = line.split("=", 1)[1].strip().strip('"').strip("'")
                    break
    if not db_url:
        print("ERROR: DATABASE_URL not set")
        sys.exit(1)

    conn = await asyncpg.connect(db_url)

    # Fetch all eval_cases that have a report in their data JSONB
    rows = await conn.fetch("""
        SELECT id, category, data, campaign_name
        FROM eval_cases
        WHERE data::text LIKE '%"report"%'
          AND status IN ('complete', 'pending_review')
    """)

    print(f"Found {len(rows)} eval cases with reports")

    inserted = 0
    skipped = 0
    errors = 0

    for row in rows:
        data = json.loads(row["data"]) if isinstance(row["data"], str) else (row["data"] or {})
        report = data.get("report")
        if not report:
            skipped += 1
            continue

        report_id = report.get("report_id") or report.get("id") or f"backfill-{row['id']}"
        campaign_id = data.get("campaign_id", row.get("campaign_name", ""))

        try:
            await conn.execute("""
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
                ON CONFLICT (id) DO NOTHING
            """,
                report_id,
                row["id"],
                campaign_id,
                report.get("title", "Untitled"),
                report.get("severity", data.get("severity", "info")),
                report.get("description"),
                report.get("observed_behavior") or report.get("_observed_behavior"),
                report.get("expected_behavior") or report.get("_expected_behavior"),
                json.dumps(report.get("repro_steps", [])),
                report.get("remediation"),
                report.get("cvss_vector") or None,
                report.get("owasp_id") or row["category"],
                report.get("mitre_id") or None,
                report.get("mutation_hints") or report.get("_mutation_hints") or None,
                "open",
                report.get("requires_approval", False) or report.get("_requires_approval", False),
            )
            inserted += 1
            print(f"  + {report_id}: {report.get('title', '?')}")
        except Exception as exc:
            errors += 1
            print(f"  ! {row['id']}: {exc}")

    await conn.close()
    print(f"\nDone: {inserted} inserted, {skipped} skipped (no report), {errors} errors")


if __name__ == "__main__":
    asyncio.run(main())
