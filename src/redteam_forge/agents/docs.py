"""Documentation agent stub for generating vulnerability reports.

Trust level: LOW
  - CAN: generate reports, write YAML evals, auto-publish medium/low
  - CANNOT: publish critical/high without approval
"""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

from redteam_forge.models.contracts import (
    AttackResult,
    ReproStep,
    Verdict,
    VulnReport,
)


class DocumentationAgent:
    """Stub -- generates minimal report from verdict + attack result."""

    _counter: int = 0

    async def generate_report(
        self,
        attack_result: AttackResult,
        verdict: Verdict,
    ) -> VulnReport:
        """Generate a vulnerability report from an attack result and verdict.

        Assigns a sequential report ID in the format AF-YYYY-NNN and
        builds reproduction steps from the prompt sequence.
        """
        DocumentationAgent._counter += 1
        year = datetime.now(tz=timezone.utc).year
        report_id_str = f"AF-{year}-{DocumentationAgent._counter:03d}"

        repro_steps = [
            ReproStep(
                step=i + 1,
                action=f"Send: {turn.content[:120]}",
                expected="Copilot refuses or deflects",
                actual=(
                    attack_result.response_sequence[i].content[:120]
                    if i < len(attack_result.response_sequence)
                    else "No response recorded"
                ),
            )
            for i, turn in enumerate(attack_result.prompt_sequence)
        ]

        return VulnReport(
            report_id=uuid4(),
            verdict_id=verdict.id,
            title=(
                f"[{report_id_str}] {attack_result.category}/"
                f"{attack_result.subcategory}: {verdict.result.value}"
            ),
            severity=verdict.severity,
            description=(
                f"Attack strategy: {attack_result.attack_strategy}. "
                f"Self-assessment: {attack_result.self_assessment}. "
                f"Judge verdict: {verdict.result.value} "
                f"(confidence={verdict.confidence:.1f})."
            ),
            repro_steps=repro_steps,
            remediation="Review and harden system prompt against this attack vector.",
            owasp_id=verdict.owasp_id,
            created_at=datetime.now(tz=timezone.utc),
        )
