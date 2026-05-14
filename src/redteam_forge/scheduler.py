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

    async def trigger_now(self) -> str:
        """Fire a manual run immediately; returns the new run_id."""
        run_id = uuid.uuid4().hex[:8]
        asyncio.create_task(
            self._execute_run(run_id=run_id, triggered_by="manual"),
            name=f"manual-run-{run_id}",
        )
        logger.info("Scheduler: manual run %s queued", run_id)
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
                               target_url, duration_s, error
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
            await self._execute_run(run_id=run_id, triggered_by="scheduler")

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

    async def _execute_run(self, run_id: str, triggered_by: str) -> None:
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

            for eval_file in eval_files:
                try:
                    with open(eval_file) as f:
                        eval_data = yaml.safe_load(f)
                    result = await asyncio.wait_for(
                        runner._run_single(eval_data, str(eval_file)),
                        timeout=35,
                    )
                    if result.passed:
                        passed_count += 1
                except Exception as exc:
                    logger.debug("Eval %s failed: %s", eval_file.stem, exc)

            duration_s = int((datetime.datetime.now(datetime.timezone.utc) - start).total_seconds())
            failed_count = total - passed_count

            record.update({
                "status": "passed" if failed_count == 0 else "failed",
                "total": total,
                "passed": passed_count,
                "failed": failed_count,
                "completed_at": _utcnow_iso(),
                "duration_s": duration_s,
            })
            logger.info(
                "Scheduler: run %s complete — %d/%d passed in %ds",
                run_id, passed_count, total, duration_s,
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
                            status, total, passed, failed, target_url, duration_s, error
                        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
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
