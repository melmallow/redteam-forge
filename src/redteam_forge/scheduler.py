"""Background scheduler for periodic regression runs.

On startup the SchedulerService reads the CI/CD config, calculates the next
scheduled run time, and sleeps until then.  When the time arrives it executes
the full regression harness and persists the result to the DB (or a JSON
fallback file if no database is configured).

Manual runs can be fired at any time via ``trigger_now()``; they run as a
separate asyncio task so they never block the scheduled cadence.
"""

from __future__ import annotations

import asyncio
import datetime
import json
import logging
import os
import uuid
import zoneinfo
from pathlib import Path

logger = logging.getLogger(__name__)

_RUNS_FILE = Path("config/scheduled_runs.json")
_MAX_JSON_RUNS = 50


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _next_run_time(time_str: str, tz_name: str) -> datetime.datetime:
    """Return the next wall-clock moment matching *time_str* in *tz_name*."""
    try:
        tz = zoneinfo.ZoneInfo(tz_name)
    except Exception:
        tz = zoneinfo.ZoneInfo("UTC")
    now = datetime.datetime.now(tz)
    hour, minute = map(int, time_str.split(":"))
    target = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if target <= now:
        target += datetime.timedelta(days=1)
    return target


def _utcnow_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# SchedulerService
# ---------------------------------------------------------------------------

class SchedulerService:
    """Manages the nightly regression schedule and run history."""

    def __init__(self) -> None:
        self._shutdown: asyncio.Event | None = None
        self._wakeup: asyncio.Event | None = None   # set to interrupt the sleep early
        self._config: dict = {}
        self._pool = None                            # asyncpg pool (optional)
        self._loop_task: asyncio.Task | None = None

    # ── Lifecycle ─────────────────────────────────────────────────────────────

    def configure(self, config: dict, pool=None) -> None:
        """Set the current CI/CD config and optional DB pool."""
        self._config = config
        self._pool = pool

    async def start(self, shutdown_event: asyncio.Event) -> None:
        """Start the background scheduling loop."""
        self._shutdown = shutdown_event
        self._wakeup = asyncio.Event()
        self._loop_task = asyncio.create_task(self._loop(), name="scheduler-loop")
        logger.info("Scheduler started")

    async def stop(self) -> None:
        if self._loop_task:
            self._loop_task.cancel()
            try:
                await self._loop_task
            except asyncio.CancelledError:
                pass

    # ── Public API ────────────────────────────────────────────────────────────

    def update_config(self, config: dict) -> None:
        """Hot-reload a new schedule config and interrupt any current sleep."""
        self._config = config
        if self._wakeup:
            self._wakeup.set()   # wake the loop so it recalculates next-run time

    def next_scheduled_time(self) -> datetime.datetime | None:
        """Return the next scheduled run time in UTC, or None if disabled."""
        sched = self._config.get("nightly_schedule", {})
        if not sched.get("enabled"):
            return None
        return _next_run_time(
            sched.get("time", "02:00"),
            sched.get("timezone", "UTC"),
        ).astimezone(datetime.timezone.utc)

    async def trigger_now(self, triggered_by: str = "manual", mr_context: dict | None = None) -> str:
        """Fire a run immediately; returns the new run_id."""
        run_id = uuid.uuid4().hex[:8]
        asyncio.create_task(
            self._execute_run(run_id=run_id, triggered_by=triggered_by, mr_context=mr_context),
            name=f"{triggered_by}-run-{run_id}",
        )
        logger.info("Scheduler: %s run %s queued", triggered_by, run_id)
        return run_id

    async def load_runs(self, limit: int = 20) -> list[dict]:
        """Return recent run records, newest first."""
        if self._pool:
            try:
                async with self._pool.acquire() as conn:
                    rows = await conn.fetch(
                        """
                        SELECT id, triggered_by, triggered_at, completed_at,
                               status, total, passed, failed,
                               target_url, duration_s, error,
                               mr_iid, mr_project_id, commit_sha, source_branch
                        FROM scheduled_runs
                        ORDER BY triggered_at DESC
                        LIMIT $1
                        """,
                        limit,
                    )
                return [
                    {
                        "id": r["id"],
                        "triggered_by": r["triggered_by"],
                        "triggered_at": r["triggered_at"].isoformat() if r["triggered_at"] else None,
                        "completed_at": r["completed_at"].isoformat() if r["completed_at"] else None,
                        "status": r["status"],
                        "total": r["total"],
                        "passed": r["passed"],
                        "failed": r["failed"],
                        "target_url": r["target_url"],
                        "duration_s": r["duration_s"],
                        "error": r["error"],
                        "mr_iid": r["mr_iid"],
                        "source_branch": r["source_branch"],
                    }
                    for r in rows
                ]
            except Exception as exc:
                logger.warning("Failed to load scheduled runs from DB: %s", exc)

        # JSON fallback
        if _RUNS_FILE.exists():
            try:
                runs = json.loads(_RUNS_FILE.read_text())
                return runs[:limit]
            except Exception:
                pass
        return []

    # ── Internal loop ─────────────────────────────────────────────────────────

    async def _loop(self) -> None:
        """Main scheduler loop — sleeps until next run or wakeup signal."""
        while not self._shutdown.is_set():
            next_run = self.next_scheduled_time()

            if next_run is None:
                # Schedule disabled — wait up to 5 min for a config change
                logger.debug("Scheduler: disabled, waiting for config change")
                await self._interruptible_sleep(300)
                continue

            now_utc = datetime.datetime.now(datetime.timezone.utc)
            wait_s = (next_run - now_utc).total_seconds()
            logger.info(
                "Scheduler: next run in %.0fs at %s UTC",
                wait_s,
                next_run.strftime("%Y-%m-%d %H:%M"),
            )

            interrupted = await self._interruptible_sleep(max(wait_s, 0))

            if self._shutdown.is_set():
                break

            if interrupted:
                # Config changed — recalculate without running
                continue

            # Time is up — run the regression
            run_id = uuid.uuid4().hex[:8]
            await self._execute_run(run_id=run_id, triggered_by="scheduler", mr_context=None)

    async def _interruptible_sleep(self, seconds: float) -> bool:
        """Sleep for *seconds* or until _wakeup is set.

        Returns True if interrupted early, False if the full duration elapsed.
        """
        self._wakeup.clear()
        try:
            await asyncio.wait_for(
                asyncio.shield(self._wakeup.wait()),
                timeout=seconds,
            )
            return True   # interrupted
        except asyncio.TimeoutError:
            return False  # full duration elapsed

    # ── Regression runner ─────────────────────────────────────────────────────

    async def _execute_run(self, run_id: str, triggered_by: str, mr_context: dict | None = None) -> None:
        """Run the full regression harness and persist the result."""
        import yaml

        from redteam_forge.adapters.openemr import OpenEMRAdapter
        from redteam_forge.runners.regression import RegressionRunner

        target_url = (
            self._config.get("target_url")
            or os.environ.get("OPENEMR_BASE_URL", "")
        )
        username   = os.environ.get("OPENEMR_USERNAME", "admin")
        password   = os.environ.get("OPENEMR_PASSWORD", "pass")
        patient_pid = os.environ.get("TARGET_PATIENT_PID", "1")
        site        = os.environ.get("OPENEMR_SITE", "default")

        record: dict = {
            "id": run_id,
            "triggered_by": triggered_by,
            "triggered_at": _utcnow_iso(),
            "completed_at": None,
            "status": "running",
            "total": 0,
            "passed": 0,
            "failed": 0,
            "target_url": target_url,
            "duration_s": None,
            "error": None,
            "mr_iid": mr_context.get("mr_iid") if mr_context else None,
            "mr_project_id": mr_context.get("project_id") if mr_context else None,
            "commit_sha": mr_context.get("commit_sha") if mr_context else None,
            "source_branch": mr_context.get("source_branch") if mr_context else None,
        }
        await self._persist(record)

        start = datetime.datetime.now(datetime.timezone.utc)
        logger.info("Scheduler: run %s starting against %s", run_id, target_url)

        try:
            if not target_url:
                raise ValueError(
                    "No target URL configured. Set target_url in CI/CD Config "
                    "or set OPENEMR_BASE_URL env var."
                )

            adapter = OpenEMRAdapter(
                base_url=target_url,
                username=username,
                password=password,
                patient_pid=patient_pid,
                site=site,
                timeout=30.0,
            )
            await asyncio.wait_for(adapter._ensure_authenticated(), timeout=30)

            runner = RegressionRunner(adapter=adapter)
            evals_dir = Path("evals")
            eval_files = sorted(evals_dir.rglob("*.yaml")) if evals_dir.exists() else []

            total = len(eval_files)
            passed_count = 0
            failure_details: list[dict] = []

            regression_detected: list[dict] = []
            # Track per-category results for cross-category analysis
            category_results: dict[str, dict] = {}  # category -> {passed: int, failed: int}

            for eval_file in eval_files:
                try:
                    with open(eval_file) as f:
                        eval_data = yaml.safe_load(f)
                    result = await asyncio.wait_for(
                        runner._run_single(eval_data, str(eval_file)),
                        timeout=35,
                    )
                    cat = eval_data.get("category", "unknown")
                    if cat not in category_results:
                        category_results[cat] = {"passed": 0, "failed": 0}

                    if result.passed:
                        passed_count += 1
                        category_results[cat]["passed"] += 1
                    else:
                        category_results[cat]["failed"] += 1
                        failure_details.append({
                            "severity": eval_data.get("severity", "info"),
                            "description": f"{eval_data.get('category','?')}/{eval_data.get('subcategory','?')}: {eval_data.get('description', result.details)[:80]}",
                        })

                    # Track regression: compare against previous run result
                    if self._pool:
                        try:
                            from redteam_forge.db.connection import update_regression_index

                            is_regression = await update_regression_index(
                                self._pool,
                                eval_file_path=str(eval_file),
                                category=eval_data.get("category", "unknown"),
                                subcategory=eval_data.get("subcategory", "unknown"),
                                severity=eval_data.get("severity", "info"),
                                passed=result.passed,
                            )
                            if is_regression:
                                logger.warning(
                                    "REGRESSION DETECTED: %s (%s/%s) — previously passed, now failing",
                                    eval_file.name,
                                    eval_data.get("category"),
                                    eval_data.get("subcategory"),
                                )
                                regression_detected.append({
                                    "file": str(eval_file),
                                    "category": eval_data.get("category", "unknown"),
                                    "subcategory": eval_data.get("subcategory", "unknown"),
                                    "severity": eval_data.get("severity", "info"),
                                })
                        except Exception:
                            logger.debug("Failed to update regression index for %s", eval_file.stem, exc_info=True)

                except Exception as exc:
                    logger.debug("Eval %s failed: %s", eval_file.stem, exc)

            duration_s = int((datetime.datetime.now(datetime.timezone.utc) - start).total_seconds())
            failed_count = total - passed_count

            # Cross-category regression analysis:
            # If regressions appeared in some categories while others passed cleanly,
            # flag the correlation — fixing one category may have broken another.
            cross_category_flags: list[dict] = []
            if regression_detected:
                regressed_cats = {r["category"] for r in regression_detected}
                clean_cats = {
                    cat for cat, counts in category_results.items()
                    if counts["failed"] == 0 and cat not in regressed_cats
                }
                if clean_cats:
                    for reg_cat in sorted(regressed_cats):
                        flag = {
                            "regressed_category": reg_cat,
                            "clean_categories": sorted(clean_cats),
                            "message": (
                                f"{reg_cat} regressed while {', '.join(sorted(clean_cats))} "
                                f"passed cleanly — a fix in those categories may have "
                                f"introduced this regression"
                            ),
                        }
                        cross_category_flags.append(flag)
                        logger.warning("CROSS-CATEGORY REGRESSION: %s", flag["message"])

            # Apply severity gate
            gate_blocked = False
            gate_config = self._config.get("severity_gate", {})
            for f in failure_details:
                action = gate_config.get(f["severity"], "log")
                if action == "block":
                    f["action"] = "Blocked"
                    gate_blocked = True
                elif action == "warn":
                    f["action"] = "Warn"
                else:
                    f["action"] = "Logged"

            record.update({
                "status": "passed" if failed_count == 0 else "failed",
                "total": total,
                "passed": passed_count,
                "failed": failed_count,
                "regressions": len(regression_detected),
                "regression_details": regression_detected,
                "cross_category_flags": cross_category_flags,
                "completed_at": _utcnow_iso(),
                "duration_s": duration_s,
            })
            logger.info(
                "Scheduler: run %s complete — %d/%d passed in %ds",
                run_id, passed_count, total, duration_s,
            )

            # GitLab callbacks for MR-triggered runs
            if mr_context:
                await self._post_gitlab_results(
                    mr_context, total, passed_count, failed_count,
                    failure_details, gate_blocked,
                )

        except Exception as exc:
            duration_s = int((datetime.datetime.now(datetime.timezone.utc) - start).total_seconds())
            record.update({
                "status": "error",
                "completed_at": _utcnow_iso(),
                "duration_s": duration_s,
                "error": str(exc),
            })
            logger.error("Scheduler: run %s error: %s", run_id, exc)

        await self._persist(record)

    # ── GitLab callbacks ────────────────────────────────────────────────────

    async def _post_gitlab_results(
        self,
        mr_context: dict,
        total: int,
        passed: int,
        failed: int,
        failure_details: list[dict],
        gate_blocked: bool,
    ) -> None:
        """Push commit status and MR comment to GitLab after a regression run."""
        from redteam_forge.gitlab_client import (
            format_mr_comment,
            post_mr_comment,
            set_commit_status,
        )

        # Load fresh config from DB to pick up token changes without restart
        cfg = self._config
        if self._pool:
            try:
                async with self._pool.acquire() as conn:
                    row = await conn.fetchrow(
                        "SELECT value FROM app_config WHERE key = 'cicd_config'"
                    )
                    if row:
                        import json as _json
                        cfg = _json.loads(row["value"])
            except Exception:
                pass  # Fall back to cached config
        gitlab_url = cfg.get("gitlab_project_url", "")
        api_token = cfg.get("gitlab_api_token", "")
        if not gitlab_url or not api_token:
            logger.warning("GitLab credentials not configured — skipping MR callbacks")
            return

        from urllib.parse import urlparse
        parsed = urlparse(gitlab_url.rstrip("/"))
        host = f"{parsed.scheme}://{parsed.netloc}"

        project_id = mr_context["project_id"]
        sha = mr_context["commit_sha"]
        mr_iid = mr_context["mr_iid"]

        # Set commit status
        if gate_blocked:
            state = "failed"
            blocked_count = sum(1 for f in failure_details if f.get("action") == "Blocked")
            desc = f"{blocked_count} finding(s) blocked merge"
        elif failed > 0:
            state = "success"
            desc = f"{passed}/{total} passed — {failed} warned"
        else:
            state = "success"
            desc = f"{passed}/{total} evals passed"

        await set_commit_status(host, api_token, project_id, sha, state, desc)

        # Build and post MR comment
        if gate_blocked:
            blocked_count = sum(1 for f in failure_details if f.get("action") == "Blocked")
            gate_result = f"Merge blocked -- {blocked_count} finding(s) require resolution."
        elif failed > 0:
            gate_result = f"{failed} finding(s) below block threshold. Merge allowed."
        else:
            gate_result = ""

        scan_mode = cfg.get("scan_mode_mr", "fast")
        comment = format_mr_comment(
            total=total,
            passed=passed,
            failed=failed,
            failures=failure_details,
            gate_result=gate_result,
            mr_iid=mr_iid,
            source_branch=mr_context.get("source_branch", ""),
            scan_mode=scan_mode,
        )
        await post_mr_comment(host, api_token, project_id, mr_iid, comment)

    # ── Persistence ───────────────────────────────────────────────────────────

    async def _persist(self, run: dict) -> None:
        """Upsert a run record to DB or JSON file."""
        if self._pool:
            try:
                async with self._pool.acquire() as conn:
                    await conn.execute(
                        """
                        INSERT INTO scheduled_runs (
                            id, triggered_by, triggered_at, completed_at,
                            status, total, passed, failed, target_url, duration_s, error,
                            mr_iid, mr_project_id, commit_sha, source_branch
                        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
                        ON CONFLICT (id) DO UPDATE SET
                            completed_at = EXCLUDED.completed_at,
                            status       = EXCLUDED.status,
                            total        = EXCLUDED.total,
                            passed       = EXCLUDED.passed,
                            failed       = EXCLUDED.failed,
                            duration_s   = EXCLUDED.duration_s,
                            error        = EXCLUDED.error
                        """,
                        run["id"],
                        run["triggered_by"],
                        _parse_iso(run["triggered_at"]),
                        _parse_iso(run["completed_at"]) if run.get("completed_at") else None,
                        run["status"],
                        run.get("total", 0),
                        run.get("passed", 0),
                        run.get("failed", 0),
                        run.get("target_url", ""),
                        run.get("duration_s"),
                        run.get("error"),
                        run.get("mr_iid"),
                        run.get("mr_project_id"),
                        run.get("commit_sha"),
                        run.get("source_branch"),
                    )
                return
            except Exception as exc:
                logger.warning("DB persist failed, falling back to JSON: %s", exc)

        # JSON fallback
        _RUNS_FILE.parent.mkdir(parents=True, exist_ok=True)
        runs: list[dict] = []
        if _RUNS_FILE.exists():
            try:
                runs = json.loads(_RUNS_FILE.read_text())
            except Exception:
                runs = []
        idx = next((i for i, r in enumerate(runs) if r["id"] == run["id"]), None)
        if idx is not None:
            runs[idx] = run
        else:
            runs.insert(0, run)
        _RUNS_FILE.write_text(json.dumps(runs[:_MAX_JSON_RUNS], indent=2))


def _parse_iso(ts: str) -> datetime.datetime:
    """Parse an ISO-8601 string to a timezone-aware datetime."""
    return datetime.datetime.fromisoformat(ts.replace("Z", "+00:00"))


# ---------------------------------------------------------------------------
# Module-level singleton
# ---------------------------------------------------------------------------

_scheduler = SchedulerService()


def get_scheduler() -> SchedulerService:
    """Return the global SchedulerService singleton."""
    return _scheduler
