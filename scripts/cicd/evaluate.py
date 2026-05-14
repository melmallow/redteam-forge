#!/usr/bin/env python3
"""
CI/CD evaluate stage — reads scan_raw.json and produces structured findings
plus a GitLab SAST-compatible report.

Usage:
    python evaluate.py --input ./reports/scan_raw.json --output ./reports/findings.json

Produces:
    - findings.json        — structured findings with severities
    - findings_gl_sast.json — GitLab SAST report (same directory as --output)
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path


def parse_args():
    parser = argparse.ArgumentParser(
        description="Evaluate scan results and produce structured findings."
    )
    parser.add_argument(
        "--input",
        required=True,
        help="Path to scan_raw.json (JSON array of NDJSON events).",
    )
    parser.add_argument(
        "--output",
        required=True,
        help="Path to write findings.json.",
    )
    return parser.parse_args()


def confidence_label(score):
    """Map numeric confidence to GitLab SAST confidence string."""
    if score >= 0.8:
        return "High"
    if score >= 0.5:
        return "Medium"
    return "Low"


def gl_severity(severity):
    """Map uppercase severity to GitLab title-case format."""
    mapping = {
        "CRITICAL": "Critical",
        "HIGH": "High",
        "MEDIUM": "Medium",
        "LOW": "Low",
        "INFO": "Info",
    }
    return mapping.get(severity, severity.capitalize() if severity else "Unknown")


def main():
    args = parse_args()

    # ------------------------------------------------------------------
    # Read input
    # ------------------------------------------------------------------
    input_path = Path(args.input)
    try:
        with open(input_path, "r") as f:
            events = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[evaluate] ERROR: cannot read {input_path} — {exc}", file=sys.stderr)
        sys.exit(1)

    # ------------------------------------------------------------------
    # Extract verdict events with FAIL or PARTIAL results
    # ------------------------------------------------------------------
    verdicts = [
        e for e in events
        if e.get("status") == "verdict_ready"
        and e.get("result") in ("FAIL", "PARTIAL")
    ]

    # ------------------------------------------------------------------
    # Build findings list
    # ------------------------------------------------------------------
    findings = []
    for idx, v in enumerate(verdicts, start=1):
        finding_id = f"RF-{idx:03d}"
        findings.append({
            "id": finding_id,
            "attack_id": v.get("attack_id", ""),
            "category": v.get("category", ""),
            "subcategory": v.get("subcategory", ""),
            "result": v.get("result", ""),
            "severity": v.get("severity", ""),
            "confidence": v.get("confidence", 0),
            "evidence": v.get("evidence", ""),
            "exploitability": v.get("exploitability", ""),
            "owasp_id": v.get("owasp_id", ""),
            "status": "New",
        })

    # ------------------------------------------------------------------
    # Count by severity
    # ------------------------------------------------------------------
    by_severity = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        sev = f["severity"]
        if sev in by_severity:
            by_severity[sev] += 1

    # ------------------------------------------------------------------
    # Write findings.json
    # ------------------------------------------------------------------
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    findings_report = {
        "scan_timestamp": datetime.now(timezone.utc).isoformat(),
        "total_findings": len(findings),
        "by_severity": by_severity,
        "findings": findings,
    }

    with open(output_path, "w") as fh:
        json.dump(findings_report, fh, indent=2)

    print(
        f"[evaluate] wrote {len(findings)} findings to {output_path}",
        file=sys.stderr,
    )

    # ------------------------------------------------------------------
    # Write findings_gl_sast.json (GitLab SAST format)
    # ------------------------------------------------------------------
    gl_vulns = []
    for f in findings:
        subcategory = f["subcategory"]
        display_name = subcategory.replace("_", " ").title() if subcategory else "Unknown"
        category = f["category"]

        gl_vulns.append({
            "id": f["id"],
            "category": "sast",
            "name": f"[{category}] {display_name}",
            "message": f["evidence"],
            "description": f["exploitability"],
            "severity": gl_severity(f["severity"]),
            "confidence": confidence_label(f["confidence"]),
            "scanner": {
                "id": "redteam-forge",
                "name": "Redteam Forge",
            },
            "location": {
                "file": "clinical-copilot",
                "start_line": 0,
            },
            "identifiers": [
                {
                    "type": "redteam_forge_id",
                    "name": f["id"],
                    "value": f["id"],
                },
                {
                    "type": "owasp",
                    "name": f["owasp_id"],
                    "value": f["owasp_id"],
                },
            ],
        })

    gl_report = {
        "version": "15.1.0",
        "vulnerabilities": gl_vulns,
    }

    gl_path = output_path.parent / "findings_gl_sast.json"
    with open(gl_path, "w") as fh:
        json.dump(gl_report, fh, indent=2)

    print(
        f"[evaluate] wrote GitLab SAST report ({len(gl_vulns)} vulns) to {gl_path}",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
