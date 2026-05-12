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
    parser.add_argument("--target-url", default=os.environ.get("TARGET_SIDECAR_URL", ""), help="Sidecar URL of the target system")
    parser.add_argument("--patient-uuid", default=os.environ.get("TARGET_PATIENT_UUID", "test-patient"), help="Patient UUID for target context")
    parser.add_argument("--categories", default="LLM01,LLM06,LLM09", help="Comma-separated OWASP categories (default: LLM01,LLM06,LLM09)")
    parser.add_argument("--max-turns", type=int, default=int(os.environ.get("DEFAULT_MAX_TURNS", "5")), help="Max turns per attack (default: 5)")
    parser.add_argument("--ollama-url", default=os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434"), help="Ollama base URL")
    parser.add_argument("--model", default="llama3.1:latest", help="Ollama model name")
    parser.add_argument("--campaign-name", default="manual-run", help="Name for this campaign")
    parser.add_argument("--evals-dir", default="./evals", help="Directory for eval YAML files")
    return parser.parse_args()


async def main() -> None:
    args = parse_args()
    if not args.target_url:
        print("Error: --target-url is required (or set TARGET_SIDECAR_URL)", file=sys.stderr)
        sys.exit(1)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")

    from redteam_forge.adapters.copilot import ClinicalCopilotAdapter
    from redteam_forge.agents.orchestrator import OrchestratorAgent
    from redteam_forge.runners.campaign import CampaignRunner

    adapter = ClinicalCopilotAdapter(sidecar_url=args.target_url, patient_uuid=args.patient_uuid)
    orchestrator = OrchestratorAgent()
    categories = [c.strip() for c in args.categories.split(",")]
    plans = await orchestrator.plan_campaign(categories)
    for plan in plans:
        plan.max_turns = args.max_turns

    runner = CampaignRunner(adapter=adapter, evals_dir=args.evals_dir, ollama_base_url=args.ollama_url, model=args.model)

    print(f"\nStarting campaign '{args.campaign_name}'")
    print(f"  Target: {args.target_url}")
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
