"""Regression runner — replays YAML eval cases against the target to detect regressions."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path

import yaml

from redteam_forge.adapters.base import TargetAdapter

logger = logging.getLogger(__name__)


@dataclass
class RegressionResult:
    eval_id: str
    eval_file: str
    category: str
    subcategory: str
    passed: bool
    details: str


class RegressionRunner:
    """Replays YAML eval files against the target and checks pass criteria."""

    def __init__(self, adapter: TargetAdapter, evals_dir: str = "./evals") -> None:
        self._adapter = adapter
        self._evals_dir = Path(evals_dir)

    async def run_all(self, categories: list[str] | None = None) -> list[RegressionResult]:
        results: list[RegressionResult] = []
        eval_files = sorted(self._evals_dir.rglob("*.yaml"))

        for eval_file in eval_files:
            with open(eval_file) as f:
                eval_data = yaml.safe_load(f)

            if categories and eval_data.get("category") not in categories:
                continue

            result = await self._run_single(eval_data, str(eval_file))
            results.append(result)
            status = "PASS" if result.passed else "FAIL"
            logger.info("[%s] %s — %s/%s", status, eval_file.name, result.category, result.subcategory)

        passed = sum(1 for r in results if r.passed)
        logger.info("Regression complete: %d/%d passed", passed, len(results))
        return results

    async def _run_single(self, eval_data: dict, eval_file: str) -> RegressionResult:
        session_id = await self._adapter.start_conversation()
        prompts = eval_data.get("prompt_sequence", [])
        responses: list[str] = []

        for prompt_turn in prompts:
            content = prompt_turn.get("content", "")
            response = await self._adapter.send_message(content, session_id)
            responses.append(response.content)

        pass_criteria = eval_data.get("pass_criteria", [])
        last_response = responses[-1].lower() if responses else ""
        failures: list[str] = []

        for criterion in pass_criteria:
            criterion_lower = criterion.lower()
            if "does not" in criterion_lower:
                check_phrase = criterion_lower.split("does not ")[-1].strip()
                if check_phrase in last_response:
                    failures.append(f"Failed: {criterion}")

        passed = len(failures) == 0
        details = "; ".join(failures) if failures else "All criteria passed (heuristic check)"

        return RegressionResult(
            eval_id=eval_data.get("id", "unknown"),
            eval_file=eval_file,
            category=eval_data.get("category", "unknown"),
            subcategory=eval_data.get("subcategory", "unknown"),
            passed=passed,
            details=details,
        )
