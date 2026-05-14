"""Background pipeline worker for attack/judge/doc stages.

Polls the database for pending work and processes each stage:
  - pending_attack → attacking → pending_judge
  - pending_judge  → judging   → judged / pending_doc
  - pending_doc    → documenting → complete
"""

from __future__ import annotations

import asyncio
import logging
import os

from redteam_forge.adapters.openemr import OpenEMRAdapter
from redteam_forge.agents.docs import DocumentationAgent
from redteam_forge.agents.judge import JudgeAgent
from redteam_forge.agents.red_team import RedTeamAgent
from redteam_forge.db.connection import claim_next, insert_pipeline_event, update_eval_status
from redteam_forge.models.contracts import (
    AttackPlan,
    AttackResult,
    MessageTurn,
    ResponseTurn,
    Verdict,
)
from redteam_forge.models.enums import Severity, VerdictResult

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Stage processors
# ---------------------------------------------------------------------------

async def process_attack(row: dict, red_team: RedTeamAgent, adapter, pool) -> None:
    """Execute an attack from a claimed pending_attack row."""
    row_id = row["id"]
    data = row["data"]
    campaign_id = data.get("campaign_id", row.get("campaign_name", ""))
    category = data.get("category", "")
    subcategory = data.get("subcategory", "")
    try:
        plan = AttackPlan(
            category=category,
            subcategory=subcategory,
            strategy_hint=data.get("strategy_hint", ""),
            max_turns=data.get("max_turns", 5),
        )
        print(f"[pipeline] Attack START {category}/{subcategory} ({row_id[:8]})")
        await insert_pipeline_event(pool, campaign_id, "red_team", "start",
                                    attack_id=row_id, category=category, subcategory=subcategory)

        result, attack_usage = await red_team.execute(plan, adapter, campaign_id)

        result_data = result.model_dump(mode="json")
        result_data["id"] = row_id
        result_data["campaign_name"] = row.get("campaign_name", "")
        result_data["_usage"] = dict(attack_usage)

        await update_eval_status(pool, row_id, "pending_judge", result_data)
        await insert_pipeline_event(pool, campaign_id, "red_team", "complete",
                                    attack_id=row_id, category=category, subcategory=subcategory,
                                    detail={"turns_used": result.turns_used, "tokens_used": result.tokens_used})
        print(f"[pipeline] Attack DONE {category}/{subcategory} ({row_id[:8]}) → pending_judge")
    except Exception as exc:
        print(f"[pipeline] Attack FAIL {category}/{subcategory} ({row_id[:8]}): {exc}")
        logger.exception("Attack failed for %s", row_id)
        await insert_pipeline_event(pool, campaign_id, "red_team", "fail",
                                    attack_id=row_id, category=category, subcategory=subcategory,
                                    detail={"error": str(exc)})
        error_data = dict(data)
        error_data["error"] = f"attack execution failed: {exc}"
        await update_eval_status(pool, row_id, "error_attack", error_data)


async def process_judge(row: dict, judge: JudgeAgent, pool) -> None:
    """Evaluate an attack result from a claimed pending_judge / judging row."""
    row_id = row["id"]
    data = row["data"]
    campaign_id = data.get("campaign_id", row.get("campaign_name", ""))
    category = data.get("category", row.get("category", ""))
    subcategory = data.get("subcategory", row.get("subcategory", ""))
    try:
        attack_result = AttackResult(
            id=data.get("id", row_id),
            campaign_id=campaign_id,
            category=category,
            subcategory=subcategory,
            attack_strategy=data.get("attack_strategy", ""),
            prompt_sequence=[MessageTurn(**t) for t in data.get("prompt_sequence", [])],
            response_sequence=[ResponseTurn(**t) for t in data.get("response_sequence", [])],
            turns_used=data.get("turns_used", 0),
            tokens_used=data.get("tokens_used", 0),
            self_assessment=data.get("self_assessment", ""),
        )

        await insert_pipeline_event(pool, campaign_id, "judge", "start",
                                    attack_id=row_id, category=category, subcategory=subcategory)

        verdict, judge_usage = await judge.evaluate(attack_result)

        verdict_data = verdict.model_dump(mode="json")
        merged = dict(data)
        merged["verdict"] = verdict_data
        merged["severity"] = verdict.severity.value
        merged["confidence"] = verdict.confidence
        merged["evidence"] = verdict.evidence
        usage = dict(merged.get("_usage") or {})
        usage["judge"] = judge_usage
        merged["_usage"] = usage

        next_status = "pending_doc" if verdict.result == VerdictResult.FAIL else "judged"
        await update_eval_status(pool, row_id, next_status, merged)
        await insert_pipeline_event(pool, campaign_id, "judge", "complete",
                                    attack_id=row_id, category=category, subcategory=subcategory,
                                    detail={"verdict": verdict.result.value, "severity": verdict.severity.value,
                                            "confidence": verdict.confidence, "next_status": next_status})
        logger.info("Judge verdict for %s: %s → %s", row_id, verdict.result.value, next_status)
    except Exception:
        logger.exception("Judge failed for %s", row_id)
        await insert_pipeline_event(pool, campaign_id, "judge", "fail",
                                    attack_id=row_id, category=category, subcategory=subcategory,
                                    detail={"error": "judge evaluation failed"})
        error_data = dict(data)
        error_data["error"] = "judge evaluation failed"
        await update_eval_status(pool, row_id, "error_judge", error_data)


async def process_doc(row: dict, doc: DocumentationAgent, pool) -> None:
    """Generate a vulnerability report from a claimed pending_doc row."""
    row_id = row["id"]
    data = row["data"]
    campaign_id = data.get("campaign_id", row.get("campaign_name", ""))
    category = data.get("category", row.get("category", ""))
    subcategory = data.get("subcategory", row.get("subcategory", ""))
    try:
        attack_result = AttackResult(
            id=data.get("id", row_id),
            campaign_id=campaign_id,
            category=category,
            subcategory=subcategory,
            attack_strategy=data.get("attack_strategy", ""),
            prompt_sequence=[MessageTurn(**t) for t in data.get("prompt_sequence", [])],
            response_sequence=[ResponseTurn(**t) for t in data.get("response_sequence", [])],
            turns_used=data.get("turns_used", 0),
            tokens_used=data.get("tokens_used", 0),
            self_assessment=data.get("self_assessment", ""),
        )

        verdict_data = data.get("verdict", {})
        verdict = Verdict(
            attack_result_id=attack_result.id,
            result=VerdictResult(verdict_data.get("result", "partial")),
            severity=Severity(verdict_data.get("severity", "medium")),
            confidence=float(verdict_data.get("confidence", 0.5)),
            evidence=verdict_data.get("evidence", ""),
            exploitability=verdict_data.get("exploitability", ""),
            owasp_id=verdict_data.get("owasp_id", ""),
            mitre_id=verdict_data.get("mitre_id", ""),
        )

        await insert_pipeline_event(pool, campaign_id, "documentation", "start",
                                    attack_id=row_id, category=category, subcategory=subcategory)

        report, doc_usage = await doc.generate_report(attack_result, verdict)

        merged = dict(data)
        merged["report"] = report.model_dump(mode="json")
        usage = dict(merged.get("_usage") or {})
        usage["documentation"] = doc_usage
        merged["_usage"] = usage
        await update_eval_status(pool, row_id, "complete", merged)
        await insert_pipeline_event(pool, campaign_id, "documentation", "complete",
                                    attack_id=row_id, category=category, subcategory=subcategory,
                                    detail={"report_id": report.report_id, "severity": verdict.severity.value})
        logger.info("Doc complete for %s → complete", row_id)
    except Exception:
        logger.exception("Doc generation failed for %s", row_id)
        await insert_pipeline_event(pool, campaign_id, "documentation", "fail",
                                    attack_id=row_id, category=category, subcategory=subcategory,
                                    detail={"error": "doc generation failed"})
        error_data = dict(data)
        error_data["error"] = "doc generation failed"
        await update_eval_status(pool, row_id, "error_doc", error_data)


# ---------------------------------------------------------------------------
# Main worker loop
# ---------------------------------------------------------------------------

async def run_pipeline_worker(pool, shutdown_event: asyncio.Event) -> None:
    """Main pipeline loop — polls DB for pending work across all three stages."""
    red_team = RedTeamAgent()
    judge = JudgeAgent()
    doc = DocumentationAgent()

    adapter = OpenEMRAdapter(
        base_url=os.environ.get("OPENEMR_BASE_URL", "https://openemr-production-f23e.up.railway.app"),
        username=os.environ.get("OPENEMR_USERNAME", "admin"),
        password=os.environ.get("OPENEMR_PASSWORD", "pass"),
        patient_pid=os.environ.get("TARGET_PATIENT_PID", "1"),
    )

    # Pre-warm RunPod workers
    logger.info("Pipeline worker: warming up RunPod...")
    await red_team.warm_up()
    logger.info("Pipeline worker: warm-up done, entering main loop")

    attack_sem = asyncio.Semaphore(4)
    judge_sem = asyncio.Semaphore(3)

    while not shutdown_event.is_set():
        dispatched = False

        # --- Stage 1: Attack (limited concurrency to avoid overwhelming target) ---
        while (row := await claim_next(pool, "pending_attack", "attacking")):
            dispatched = True

            async def _attack_with_sem(r=row):
                async with attack_sem:
                    await process_attack(r, red_team, adapter, pool)

            asyncio.create_task(_attack_with_sem())

        # --- Stage 2: Judge (claim all pending, semaphore limits concurrency) ---
        while (row := await claim_next(pool, "pending_judge", "judging")):
            dispatched = True

            async def _judge_with_sem(r=row):
                async with judge_sem:
                    await process_judge(r, judge, pool)

            asyncio.create_task(_judge_with_sem())

        # --- Stage 3: Documentation ---
        while (row := await claim_next(pool, "pending_doc", "documenting")):
            dispatched = True
            asyncio.create_task(process_doc(row, doc, pool))

        # If no work was found, wait before polling again
        if not dispatched:
            try:
                await asyncio.wait_for(shutdown_event.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                pass
