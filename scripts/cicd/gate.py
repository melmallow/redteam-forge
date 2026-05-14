#!/usr/bin/env python3
"""
CI/CD severity gate — reads findings.json and determines whether the
pipeline should pass or fail based on severity thresholds.

Usage:
    python gate.py --findings ./reports/findings.json \
                   --block-on critical \
                   --warn-on high,medium,low

Exit codes:
    0  — no blocking findings (pipeline may proceed)
    1  — blocking findings detected (pipeline must stop)
"""

import argparse
import json
import sys
from pathlib import Path


def parse_args():
    parser = argparse.ArgumentParser(
        description="Severity gate for CI/CD pipelines."
    )
    parser.add_argument(
        "--findings",
        required=True,
        help="Path to findings.json (evaluate.py output).",
    )
    parser.add_argument(
        "--block-on",
        required=True,
        help='Severity level that blocks the pipeline (e.g. "critical").',
    )
    parser.add_argument(
        "--warn-on",
        required=True,
        help='Comma-separated severity levels that produce warnings (e.g. "high,medium,low").',
    )
    return parser.parse_args()


def main():
    args = parse_args()

    # Normalise levels to uppercase for comparison
    block_level = args.block_on.strip().upper()
    warn_levels = [l.strip().upper() for l in args.warn_on.split(",") if l.strip()]

    # ------------------------------------------------------------------
    # Read findings
    # ------------------------------------------------------------------
    findings_path = Path(args.findings)
    try:
        with open(findings_path, "r") as f:
            report = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[gate] ERROR: cannot read {findings_path} — {exc}", file=sys.stderr)
        sys.exit(1)

    by_severity = report.get("by_severity", {})

    # ------------------------------------------------------------------
    # Evaluate blocking level
    # ------------------------------------------------------------------
    block_count = by_severity.get(block_level, 0)
    blocked = block_count > 0

    if blocked:
        print(
            f"[gate] BLOCKED: {block_count} {block_level} finding(s) detected. "
            "Pipeline cannot proceed."
        )

    # ------------------------------------------------------------------
    # Evaluate warning levels
    # ------------------------------------------------------------------
    for level in warn_levels:
        count = by_severity.get(level, 0)
        if count > 0:
            print(f"[gate] WARNING: {count} {level} finding(s)")

    # ------------------------------------------------------------------
    # Final verdict
    # ------------------------------------------------------------------
    if blocked:
        print("[gate] Pipeline blocked by severity gate.")
        sys.exit(1)
    else:
        print("[gate] No blocking findings. Pipeline may proceed.")
        sys.exit(0)


if __name__ == "__main__":
    main()
