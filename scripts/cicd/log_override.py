#!/usr/bin/env python3
"""
CI/CD override logger — records manual security reviewer override events
for audit trail retention.

Usage:
    python log_override.py --reviewer jsmith \
                           --findings ./reports/findings.json \
                           --output ./reports/override_log.json

Always exits 0 so that logging never breaks the pipeline.
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path


def parse_args():
    parser = argparse.ArgumentParser(
        description="Log a manual security override for audit purposes."
    )
    parser.add_argument(
        "--reviewer",
        required=True,
        help="GitLab username of the reviewer who approved the override.",
    )
    parser.add_argument(
        "--findings",
        default=None,
        help="Path to findings.json (to log what was overridden).",
    )
    parser.add_argument(
        "--output",
        default="./reports/override_log.json",
        help="Path to append the log entry (default: ./reports/override_log.json).",
    )
    return parser.parse_args()


def main():
    args = parse_args()

    # ------------------------------------------------------------------
    # Build findings summary (if findings file provided)
    # ------------------------------------------------------------------
    findings_summary = {}
    if args.findings:
        try:
            with open(args.findings, "r") as f:
                report = json.load(f)
            findings_summary = report.get("by_severity", {})
        except (OSError, json.JSONDecodeError) as exc:
            print(
                f"[log_override] WARNING: could not read findings — {exc}",
                file=sys.stderr,
            )

    # ------------------------------------------------------------------
    # Create log entry
    # ------------------------------------------------------------------
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "reviewer": args.reviewer,
        "action": "security_override",
        "findings_summary": findings_summary,
        "message": f"Critical finding override acknowledged by {args.reviewer}",
    }

    # ------------------------------------------------------------------
    # Read existing log, append, write back
    # ------------------------------------------------------------------
    output_path = Path(args.output)
    log_entries = []

    if output_path.exists():
        try:
            with open(output_path, "r") as f:
                log_entries = json.load(f)
            if not isinstance(log_entries, list):
                log_entries = []
        except (OSError, json.JSONDecodeError):
            log_entries = []

    log_entries.append(entry)

    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w") as f:
            json.dump(log_entries, f, indent=2)
    except OSError as exc:
        print(
            f"[log_override] WARNING: could not write log — {exc}",
            file=sys.stderr,
        )

    # ------------------------------------------------------------------
    # Print entry to stdout for CI trace retention
    # ------------------------------------------------------------------
    print(json.dumps(entry, indent=2))

    sys.exit(0)


if __name__ == "__main__":
    main()
