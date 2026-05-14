#!/usr/bin/env python3
"""
CI/CD notify stage — posts a structured summary comment on a GitLab Merge Request.

Usage:
    python notify_gitlab.py --findings ./reports/findings.json --mr-iid 42 --project-id 12345

Requires:
    - GITLAB_API_TOKEN env var (or --token)
    - Optional: GITLAB_URL env var (or --gitlab-url), defaults to https://gitlab.com
"""

import argparse
import json
import os
import sys

import requests


def parse_args():
    parser = argparse.ArgumentParser(
        description="Post a findings summary comment on a GitLab Merge Request."
    )
    parser.add_argument(
        "--findings",
        required=True,
        help="Path to findings.json (evaluate.py output).",
    )
    parser.add_argument(
        "--mr-iid",
        required=True,
        help="GitLab MR internal ID.",
    )
    parser.add_argument(
        "--project-id",
        required=True,
        help="GitLab project ID.",
    )
    parser.add_argument(
        "--token",
        default=None,
        help="GitLab API token. Defaults to env var GITLAB_API_TOKEN.",
    )
    parser.add_argument(
        "--gitlab-url",
        default=None,
        help="GitLab instance URL. Defaults to env var GITLAB_URL or https://gitlab.com.",
    )
    return parser.parse_args()


def build_comment(findings_data):
    """Build a markdown comment from findings data."""
    findings = findings_data.get("findings", [])

    if not findings:
        return "**Redteam Forge** \u2014 No vulnerabilities detected. All clear."

    # Count by severity
    severity_counts = {}
    for f in findings:
        sev = f.get("severity", "UNKNOWN")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    # Build summary line
    summary_parts = []
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        count = severity_counts.get(sev, 0)
        if count > 0:
            label = sev.capitalize()
            summary_parts.append(f"{count} {label}")

    summary = ", ".join(summary_parts) + " findings"
    header = f"**Redteam Forge** \u2014 {summary}"

    # Build table
    rows = ["| ID | Category | Severity | Status |", "|----|----------|----------|--------|"]
    for f in findings:
        finding_id = f.get("id", "")
        category = f.get("category", "")
        subcategory = f.get("subcategory", "")
        display_name = subcategory.replace("_", " ").title() if subcategory else "Unknown"
        severity = f.get("severity", "").capitalize()
        status = f.get("status", "New")
        rows.append(f"| {finding_id} | [{category}] {display_name} | {severity} | {status} |")

    table = "\n".join(rows)

    return f"{header}\n\n{table}\n\n[View full report](artifacts/reports/vulnerability_report.md)"


def main():
    args = parse_args()

    # Handle empty / null MR IID (non-MR pipelines)
    if not args.mr_iid or args.mr_iid.strip().lower() in ("", "null"):
        print(
            "[notify_gitlab] No MR IID provided (non-MR pipeline). Skipping.",
            file=sys.stderr,
        )
        sys.exit(0)

    # Resolve token
    token = args.token or os.environ.get("GITLAB_API_TOKEN")
    if not token:
        print(
            "[notify_gitlab] ERROR: No GitLab API token. Set GITLAB_API_TOKEN or use --token.",
            file=sys.stderr,
        )
        sys.exit(1)

    # Resolve GitLab URL
    gitlab_url = (
        args.gitlab_url
        or os.environ.get("GITLAB_URL")
        or "https://gitlab.com"
    )
    gitlab_url = gitlab_url.rstrip("/")

    # Read findings
    try:
        with open(args.findings, "r") as f:
            findings_data = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        print(
            f"[notify_gitlab] ERROR: cannot read {args.findings} \u2014 {exc}",
            file=sys.stderr,
        )
        sys.exit(1)

    # Build comment
    comment = build_comment(findings_data)

    # Post to GitLab Notes API
    url = (
        f"{gitlab_url}/api/v4/projects/{args.project_id}"
        f"/merge_requests/{args.mr_iid}/notes"
    )
    headers = {"PRIVATE-TOKEN": token}
    body = {"body": comment}

    try:
        resp = requests.post(url, headers=headers, json=body, timeout=30)
        print(
            f"[notify_gitlab] POST {url} \u2014 status {resp.status_code}",
            file=sys.stderr,
        )
        resp.raise_for_status()
    except requests.RequestException as exc:
        print(f"[notify_gitlab] ERROR: {exc}", file=sys.stderr)
        sys.exit(1)

    print("[notify_gitlab] Comment posted successfully.", file=sys.stderr)
    sys.exit(0)


if __name__ == "__main__":
    main()
