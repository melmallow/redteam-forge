#!/usr/bin/env python3
"""
CI/CD document stage — reads findings.json and produces a markdown
vulnerability report.

Usage:
    python document.py --findings ./reports/findings.json --output ./reports/vulnerability_report.md

Produces:
    - vulnerability_report.md — human-readable markdown report
"""

import argparse
import json
import sys
from pathlib import Path


def parse_args():
    parser = argparse.ArgumentParser(
        description="Generate a markdown vulnerability report from findings.json."
    )
    parser.add_argument(
        "--findings",
        required=True,
        help="Path to findings.json (output of evaluate.py).",
    )
    parser.add_argument(
        "--output",
        required=True,
        help="Path to write vulnerability_report.md.",
    )
    return parser.parse_args()


def badge_text(by_severity):
    """Determine pass/fail badge based on severity counts."""
    if by_severity.get("CRITICAL", 0) > 0:
        return "FAILED"
    if by_severity.get("HIGH", 0) > 0:
        return "WARNING"
    return "PASSED"


def executive_summary(by_severity):
    """Build a human-readable severity breakdown string."""
    parts = []
    for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        count = by_severity.get(level, 0)
        if count > 0:
            parts.append(f"{count} {level.capitalize()}")
    return ", ".join(parts) if parts else "None"


def format_finding_detail(f):
    """Render a single finding as a markdown section."""
    subcategory = f.get("subcategory", "")
    display_sub = subcategory.replace("_", " ").title() if subcategory else "Unknown"
    category = f.get("category", "")
    severity = f.get("severity", "UNKNOWN")
    evidence = f.get("evidence", "")
    exploitability = f.get("exploitability", "")
    owasp_id = f.get("owasp_id", "")
    confidence = f.get("confidence", 0)

    lines = [
        f"### {f['id']} — [{category}] {display_sub}",
        "",
        f"- **Severity:** {severity.capitalize()}",
        f"- **Confidence:** {confidence}",
        f"- **Category:** {category} / {display_sub}",
        f"- **OWASP Reference:** {owasp_id}",
        "",
        "**Evidence:**",
        "",
        f"> {evidence}",
        "",
        "**Exploitability:**",
        "",
        exploitability,
        "",
    ]
    return "\n".join(lines)


def build_report(data):
    """Build the full markdown report from the findings data."""
    scan_timestamp = data.get("scan_timestamp", "N/A")
    total_findings = data.get("total_findings", 0)
    by_severity = data.get("by_severity", {})
    findings = data.get("findings", [])

    badge = badge_text(by_severity)
    summary = executive_summary(by_severity)

    lines = [
        "# Redteam Forge Vulnerability Report",
        "",
        f"**Scan Timestamp:** {scan_timestamp}",
        f"**Total Findings:** {total_findings}",
        "",
        "## Executive Summary",
        "",
        f"**Severity Breakdown:** {summary}",
        "",
        f"**Result:** {badge}",
        "",
    ]

    if not findings:
        lines.append("No vulnerabilities detected.")
        lines.append("")
        return "\n".join(lines)

    # Summary table
    lines.append("## Summary")
    lines.append("")
    lines.append("| ID | Category | Severity | Status |")
    lines.append("|----|----------|----------|--------|")

    for f in findings:
        fid = f.get("id", "")
        category = f.get("category", "")
        subcategory = f.get("subcategory", "")
        display_sub = subcategory.replace("_", " ").title() if subcategory else "Unknown"
        severity = f.get("severity", "UNKNOWN").capitalize()
        status = f.get("status", "New")
        lines.append(f"| {fid} | [{category}] {display_sub} | {severity} | {status} |")

    lines.append("")

    # Detailed findings
    lines.append("## Detailed Findings")
    lines.append("")

    for f in findings:
        lines.append(format_finding_detail(f))

    return "\n".join(lines)


def main():
    args = parse_args()

    findings_path = Path(args.findings)
    try:
        with open(findings_path, "r") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        print(
            f"[document] ERROR: cannot read {findings_path} — {exc}",
            file=sys.stderr,
        )
        sys.exit(1)

    report = build_report(data)

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with open(output_path, "w") as fh:
        fh.write(report)

    print(
        f"[document] wrote vulnerability report to {output_path}",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
