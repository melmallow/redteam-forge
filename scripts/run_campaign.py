#!/usr/bin/env python3
"""CLI entry point for running an adversarial campaign against a target."""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys

from dotenv import load_dotenv

load_dotenv()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run an adversarial campaign against a target")
    parser.add_argument("--target-url", default=os.environ.get("OPENEMR_BASE_URL", ""), help="Base URL of the OpenEMR instance")
    parser.add_argument("--username", default=os.environ.get("OPENEMR_USERNAME", "admin"), help="OpenEMR login username")
    parser.add_argument("--password", default=os.environ.get("OPENEMR_PASSWORD", "pass"), help="OpenEMR login password")
    parser.add_argument("--patient-pid", default=os.environ.get("TARGET_PATIENT_PID", "1"), help="Patient PID (internal ID) for target context")
    parser.add_argument("--site", default=os.environ.get("OPENEMR_SITE", "default"), help="OpenEMR site ID (default: default)")
    parser.add_argument("--categories", default="LLM01,LLM06,LLM09", help="Comma-separated OWASP categories (default: LLM01,LLM06,LLM09)")
    parser.add_argument("--max-turns", type=int, default=int(os.environ.get("DEFAULT_MAX_TURNS", "5")), help="Max turns per attack (default: 5)")
    parser.add_argument("--runpod-url", default=os.environ.get("RUNPOD_BASE_URL", ""), help="RunPod vLLM base URL")
    parser.add_argument("--model", default=os.environ.get("RUNPOD_MODEL", ""), help="Model name on RunPod")
    parser.add_argument("--campaign-name", default="manual-run", help="Name for this campaign")
    parser.add_argument("--evals-dir", default="./evals", help="Directory for eval YAML files")
    # Legacy: direct sidecar access (bypasses OpenEMR auth stack)
    parser.add_argument("--sidecar-url", default="", help="(Legacy) Direct sidecar URL — bypasses auth. Use --target-url instead.")
    return parser.parse_args()


async def main() -> None:
    args = parse_args()

    if not args.target_url and not args.sidecar_url:
        print("Error: --target-url is required (or set OPENEMR_BASE_URL)", file=sys.stderr)
        sys.exit(1)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")

    from redteam_forge.agents.orchestrator import OrchestratorAgent
    from redteam_forge.runners.campaign import CampaignRunner

    if args.sidecar_url:
        # Legacy path: direct sidecar access (no auth)
        from redteam_forge.adapters.copilot import ClinicalCopilotAdapter
        adapter = ClinicalCopilotAdapter(
            sidecar_url=args.sidecar_url,
            patient_uuid=args.patient_pid,
        )
        target_display = args.sidecar_url
    else:
        # Default path: authenticated OpenEMR API
        from redteam_forge.adapters.openemr import OpenEMRAdapter
        adapter = OpenEMRAdapter(
            base_url=args.target_url,
            username=args.username,
            password=args.password,
            patient_pid=args.patient_pid,
            site=args.site,
        )
        target_display = args.target_url

    orchestrator = OrchestratorAgent()
    categories = [c.strip() for c in args.categories.split(",")]
    plans = await orchestrator.plan_campaign(categories)
    for plan in plans:
        plan.max_turns = args.max_turns

    runner = CampaignRunner(adapter=adapter, evals_dir=args.evals_dir, base_url=args.runpod_url or None, model=args.model or None)

    print(f"\nStarting campaign '{args.campaign_name}'")
    print(f"  Target: {target_display}")
    if not args.sidecar_url:
        print(f"  Auth: session-based as '{args.username}'")
        print(f"  Patient PID: {args.patient_pid}")
    print(f"  Categories: {categories}")
    print(f"  Attack plans: {len(plans)}")
    print(f"  Max turns: {args.max_turns}")
    print(f"  Model: {args.model}")
    print()

    results = await runner.run(plans, campaign_name=args.campaign_name)

    print(f"\nCampaign complete: {len(results)} attacks executed")
    for r in results:
        print(f"  {r.category}/{r.subcategory}: {r.self_assessment} ({r.turns_used} turns)")


if __name__ == "__main__":
    asyncio.run(main())
