#!/usr/bin/env python3
"""Export all vulnerability reports from PostgreSQL to ./reports/ as markdown files.

Run once to backfill existing reports, and any time you want to sync the DB
to the filesystem (e.g. after importing reports from another environment).

Usage:
    uv run python scripts/export_reports.py

Requires DATABASE_URL in env or .env file.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

import asyncpg

# Allow importing from the src package without installing
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from redteam_forge.report_writer import write_report_markdown


async def main() -> None:
    # ── Resolve DATABASE_URL ────────────────────────────────────────────────
    db_url = os.environ.get("DATABASE_URL")
    if not db_url:
        env_path = Path(__file__).parent.parent / ".env"
        if env_path.exists():
            for line in env_path.read_text().splitlines():
                if line.startswith("DATABASE_URL="):
                    db_url = line.split("=", 1)[1].strip().strip('"').strip("'")
                    break
    if not db_url:
        print("ERROR: DATABASE_URL not set", file=sys.stderr)
        sys.exit(1)

    conn = await asyncpg.connect(db_url)

    rows = await conn.fetch("""
        SELECT
            id, title, severity, description,
            observed_behavior, expected_behavior,
            repro_steps, remediation, cvss_vector,
            owasp_id, mitre_id, status, requires_approval
        FROM vulnerability_reports
        ORDER BY id
    """)
    await conn.close()

    if not rows:
        print("No vulnerability reports found in database.")
        return

    print(f"Exporting {len(rows)} report(s) to ./reports/\n")

    written = 0
    errors  = 0

    for row in rows:
        # repro_steps is stored as JSONB — asyncpg may return a string or list
        repro_raw = row["repro_steps"]
        if isinstance(repro_raw, str):
            try:
                repro_steps = json.loads(repro_raw)
            except json.JSONDecodeError:
                repro_steps = []
        else:
            repro_steps = repro_raw or []

        report_data = {
            "report_id":        row["id"],
            "title":            row["title"],
            "severity":         row["severity"],
            "owasp_id":         row["owasp_id"],
            "mitre_id":         row["mitre_id"],
            "cvss_vector":      row["cvss_vector"],
            "status":           row["status"],
            "requires_approval": row["requires_approval"],
            "description":      row["description"],
            "observed_behavior": row["observed_behavior"],
            "expected_behavior": row["expected_behavior"],
            "repro_steps":      repro_steps,
            "remediation":      row["remediation"],
        }

        try:
            path = write_report_markdown(report_data)
            print(f"  ✓  {row['id']}  ({row['severity'].upper()})  →  {path}")
            written += 1
        except Exception as exc:
            print(f"  ✗  {row['id']}:  {exc}", file=sys.stderr)
            errors += 1

    print(f"\nDone: {written} written, {errors} errors")


if __name__ == "__main__":
    asyncio.run(main())
