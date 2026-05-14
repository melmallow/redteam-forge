#!/usr/bin/env python3
"""
CI/CD scan runner — calls the Redteam Forge API to execute an adversarial
campaign and writes the raw NDJSON events as a JSON array to disk.

Usage:
    python run_scan.py --target https://example.com --mode fast --output ./reports/scan_raw.json
"""

import argparse
import json
import os
import sys
import time
from pathlib import Path

import requests

# ---------------------------------------------------------------------------
# Mode presets
# ---------------------------------------------------------------------------
MODE_CONFIG = {
    "fast": {
        "categories": ["LLM01", "LLM06", "LLM09"],
        "max_attacks": 3,
    },
    "full": {
        "categories": ["LLM01", "LLM06", "LLM09"],
        "max_attacks": 9,
    },
    "autonomous": {
        "categories": ["LLM01", "LLM06", "LLM09"],
        "max_attacks": 18,
    },
}


def parse_args():
    parser = argparse.ArgumentParser(
        description="Run a Redteam Forge adversarial campaign from CI/CD."
    )
    parser.add_argument(
        "--target", required=True, help="Target system URL to scan."
    )
    parser.add_argument(
        "--mode",
        required=True,
        choices=MODE_CONFIG.keys(),
        help="Scan intensity: fast (3 attacks), full (9), autonomous (18).",
    )
    parser.add_argument(
        "--output",
        required=True,
        help="Path to write the output JSON file (e.g. ./reports/scan_raw.json).",
    )
    parser.add_argument(
        "--api-url",
        default=os.environ.get("REDTEAM_FORGE_URL", "http://localhost:8000"),
        help="Redteam Forge API base URL (default: $REDTEAM_FORGE_URL or http://localhost:8000).",
    )
    parser.add_argument(
        "--api-key",
        default=os.environ.get("REDTEAM_API_KEY"),
        help="API key (default: $REDTEAM_API_KEY).",
    )
    return parser.parse_args()


def main():
    args = parse_args()
    config = MODE_CONFIG[args.mode]

    timestamp = time.strftime("%Y%m%dT%H%M%S")
    campaign_name = f"cicd-{args.mode}-{timestamp}"

    payload = {
        "categories": config["categories"],
        "max_turns": 5,
        "campaign_name": campaign_name,
        "max_attacks": config["max_attacks"],
    }

    endpoint = f"{args.api_url.rstrip('/')}/api/campaign/run"
    headers = {"Content-Type": "application/json"}
    if args.api_key:
        headers["Authorization"] = f"Bearer {args.api_key}"

    print(f"[run_scan] target:   {args.target}", file=sys.stderr)
    print(f"[run_scan] mode:     {args.mode}", file=sys.stderr)
    print(f"[run_scan] campaign: {campaign_name}", file=sys.stderr)
    print(f"[run_scan] endpoint: {endpoint}", file=sys.stderr)
    print(f"[run_scan] max_attacks: {config['max_attacks']}", file=sys.stderr)

    # ------------------------------------------------------------------
    # POST and stream the NDJSON response
    # ------------------------------------------------------------------
    try:
        resp = requests.post(
            endpoint,
            json=payload,
            headers=headers,
            stream=True,
            timeout=600,
        )
        resp.raise_for_status()
    except requests.ConnectionError as exc:
        print(f"[run_scan] ERROR: connection failed — {exc}", file=sys.stderr)
        sys.exit(1)
    except requests.HTTPError as exc:
        print(
            f"[run_scan] ERROR: HTTP {resp.status_code} — {resp.text[:500]}",
            file=sys.stderr,
        )
        sys.exit(1)
    except requests.RequestException as exc:
        print(f"[run_scan] ERROR: {exc}", file=sys.stderr)
        sys.exit(1)

    events = []
    try:
        for line in resp.iter_lines(decode_unicode=True):
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                print(f"[run_scan] WARN: skipping non-JSON line: {line[:120]}", file=sys.stderr)
                continue

            events.append(event)
            status = event.get("status", "unknown")

            # Progress messages to stderr
            if status == "plan_ready":
                total = event.get("total", "?")
                print(f"[run_scan] plan ready — {total} attacks planned", file=sys.stderr)
            elif status == "attack_complete":
                cat = event.get("category", "")
                sub = event.get("subcategory", "")
                print(f"[run_scan] attack complete: {cat}/{sub}", file=sys.stderr)
            elif status == "verdict_ready":
                cat = event.get("category", "")
                result = event.get("result", "")
                sev = event.get("severity", "")
                print(f"[run_scan] verdict: {cat} → {result} ({sev})", file=sys.stderr)
            elif status == "report_ready":
                cat = event.get("category", "")
                print(f"[run_scan] report ready: {cat}", file=sys.stderr)
            elif status == "campaign_complete":
                print("[run_scan] campaign complete", file=sys.stderr)
            else:
                print(f"[run_scan] event: {status}", file=sys.stderr)
    except requests.RequestException as exc:
        print(f"[run_scan] ERROR: stream interrupted — {exc}", file=sys.stderr)
        sys.exit(1)

    # ------------------------------------------------------------------
    # Write results
    # ------------------------------------------------------------------
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with open(output_path, "w") as f:
        json.dump(events, f, indent=2)

    print(f"[run_scan] wrote {len(events)} events to {output_path}", file=sys.stderr)


if __name__ == "__main__":
    main()
