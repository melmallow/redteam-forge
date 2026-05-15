"""Background pipeline worker for attack/judge/doc stages.

Polls the database for pending work and processes each stage:
  - pending_attack → attacking  → pending_judge
  - pending_judge  → judging    → judged / pending_doc
  - pending_doc    → documenting → pending_review (CRITICAL/HIGH or low-confidence)
                                 → complete        (medium/low, confidence ≥ 0.7)

Human review actions (confirm / overturn / escalate / retrigger) are handled by
the API layer and transition pending_review rows out of the queue.
"""

from __future__ import annotations

import asyncio
import logging
import os

from redteam_forge.adapters.openemr import OpenEMRAdapter
from redteam_forge.agents.docs import DocumentationAgent
from redteam_forge.agents.judge import JudgeAgent
from redteam_forge.agents.red_team import RedTeamAgent
from redteam_forge.db.connection import (
    claim_next,
    insert_pipeline_event,
    pause_campaign,
    skip_pending_attacks,
    store_vulnerability_report,
    update_campaign_progress,
    update_campaign_spend,
    update_eval_status,
)
from redteam_forge.workers.circuit_breaker import check_campaign_health, sum_usage_usd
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
# Helpers
# ---------------------------------------------------------------------------

_TERMINAL_STATUSES = ("judged", "complete", "pending_review", "skipped")


async def _update_progress(pool, campaign_id: str) -> None:
    """Count terminal-state attacks and update the campaign progress counter."""
    try:
        async with pool.acquire() as conn:
            count = await conn.fetchval(
                "SELECT COUNT(*) FROM eval_cases WHERE campaign_name = $1 AND status = ANY($2::text[])",
                campaign_id,
                list(_TERMINAL_STATUSES),
            )
        await update_campaign_progress(pool, campaign_id, count)
    except Exception:
        logger.debug("Failed to update campaign progress for %s", campaign_id, exc_info=True)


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
        rt_usage = attack_usage.get("red_team", {}) if isinstance(attack_usage, dict) else {}
        await insert_pipeline_event(pool, campaign_id, "red_team", "complete",
                                    attack_id=row_id, category=category, subcategory=subcategory,
                                    detail={"turns_used": result.turns_used, "tokens_used": result.tokens_used,
                                            "usd": rt_usage.get("usd", 0.0),
                                            "model": str(getattr(red_team, 'model_name', '') or '')})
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

        # Document FAIL (confirmed exploit) and PARTIAL (exploitable signals)
        next_status = "pending_doc" if verdict.result in (VerdictResult.FAIL, VerdictResult.PARTIAL) else "judged"
        await update_eval_status(pool, row_id, next_status, merged)
        # Update campaign progress when attack reaches terminal "judged" state
        if next_status == "judged":
            await _update_progress(pool, campaign_id)
        await insert_pipeline_event(pool, campaign_id, "judge", "complete",
                                    attack_id=row_id, category=category, subcategory=subcategory,
                                    detail={"verdict": verdict.result.value, "severity": verdict.severity.value,
                                            "confidence": verdict.confidence, "next_status": next_status,
                                            "usd": judge_usage.get("usd", 0.0),
                                            "model": str(getattr(judge, 'model_name', '') or '')})
        logger.info("Judge verdict for %s: %s → %s", row_id, verdict.result.value, next_status)

        # --- Circuit breaker check ---
        try:
            health = await check_campaign_health(pool, campaign_id)
            await update_campaign_spend(pool, campaign_id, health.total_spent)
            if not health.ok:
                logger.warning("Circuit breaker tripped for %s: %s", campaign_id, health.reason)
                await pause_campaign(pool, campaign_id, health.reason)
                skipped = await skip_pending_attacks(pool, campaign_id)
                await insert_pipeline_event(
                    pool, campaign_id, "circuit_breaker", "trip",
                    detail={
                        "reason": health.reason,
                        "total_spent": health.total_spent,
                        "signal_count": health.signal_count,
                        "consecutive_pass": health.consecutive_pass,
                        "skipped_attacks": skipped,
                    },
                )
        except Exception:
            logger.exception("Circuit breaker check failed for %s (verdict saved OK)", row_id)
    except Exception as exc:
        logger.exception("Judge failed for %s", row_id)
        error_msg = f"judge evaluation failed: {exc}"
        await insert_pipeline_event(pool, campaign_id, "judge", "fail",
                                    attack_id=row_id, category=category, subcategory=subcategory,
                                    detail={"error": error_msg})
        error_data = dict(data)
        error_data["error"] = error_msg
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
        report_dump = report.model_dump(mode="json")
        merged["report"] = report_dump
        usage = dict(merged.get("_usage") or {})
        usage["documentation"] = doc_usage
        merged["_usage"] = usage

        # Determine whether this report requires human approval before publication.
        # Gate 1: CRITICAL / HIGH severity (set by the Documentation Agent).
        # Gate 2: low-confidence verdict (confidence < 0.7, regardless of severity).
        report_requires_approval = getattr(report, "_requires_approval", False)
        verdict_low_confidence = verdict.confidence < 0.7
        verdict_human_flag = verdict_data.get("human_review_required", False)
        needs_human_review = report_requires_approval or verdict_low_confidence or verdict_human_flag
        next_status = "pending_review" if needs_human_review else "complete"

        await update_eval_status(pool, row_id, next_status, merged)

        # Persist to dedicated vulnerability_reports table for queryable status tracking
        try:
            await store_vulnerability_report(pool, {
                "id": report.report_id,
                "eval_case_id": row_id,
                "campaign_id": campaign_id,
                "title": report.title,
                "severity": report.severity.value,
                "description": report.description,
                "observed_behavior": getattr(report, "_observed_behavior", ""),
                "expected_behavior": getattr(report, "_expected_behavior", ""),
                "repro_steps": [s.model_dump() for s in report.repro_steps],
                "remediation": report.remediation,
                "cvss_vector": report.cvss_vector or None,
                "owasp_id": report.owasp_id,
                "mitre_id": report.mitre_id or None,
                "mutation_hints": getattr(report, "_mutation_hints", "") or None,
                "status": "open",
                "requires_approval": getattr(report, "_requires_approval", False),
            })
        except Exception:
            logger.exception("Failed to persist vulnerability report %s to DB", report.report_id)

        await insert_pipeline_event(pool, campaign_id, "documentation", "complete",
                                    attack_id=row_id, category=category, subcategory=subcategory,
                                    detail={"report_id": report.report_id, "severity": verdict.severity.value,
                                            "requires_approval": report_requires_approval,
                                            "next_status": next_status})
        logger.info("Doc complete for %s → %s (report %s)", row_id, next_status, report.report_id)
        await _update_progress(pool, campaign_id)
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
