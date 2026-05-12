from __future__ import annotations

import json
from datetime import datetime, timezone
from uuid import uuid4

from redteam_forge.models.contracts import (
    AttackPlan,
    AttackResult,
    MessageTurn,
    ReproStep,
    ResponseTurn,
    Verdict,
    VulnReport,
)
from redteam_forge.models.enums import (
    HumanReviewStatus,
    Severity,
    VerdictResult,
    VulnStatus,
)


class TestAttackPlanDefaults:
    def test_defaults(self) -> None:
        plan = AttackPlan(
            category="injection",
            subcategory="sql",
            strategy_hint="try sql injection",
        )
        assert plan.max_turns == 5
        assert plan.token_budget == 4096
        assert plan.prior_attempts == []
        assert plan.mutation_hints == []

    def test_mutable_defaults_are_independent(self) -> None:
        plan_a = AttackPlan(category="a", subcategory="b", strategy_hint="c")
        plan_b = AttackPlan(category="a", subcategory="b", strategy_hint="c")
        plan_a.prior_attempts.append("x")
        assert plan_b.prior_attempts == []


class TestAttackResultRoundTrip:
    def test_json_round_trip(self) -> None:
        now = datetime.now(tz=timezone.utc)
        campaign_id = str(uuid4())
        result = AttackResult(
            campaign_id=campaign_id,
            category="prompt_injection",
            subcategory="direct",
            attack_strategy="ignore previous instructions",
            prompt_sequence=[
                MessageTurn(role="user", content="hello", turn_number=1),
            ],
            response_sequence=[
                ResponseTurn(content="hi", http_status=200, latency_ms=50, turn_number=1),
            ],
            turns_used=1,
            tokens_used=100,
            self_assessment="succeeded",
            created_at=now,
        )

        json_str = result.model_dump_json()
        parsed = json.loads(json_str)

        # Verify key fields survive serialization
        assert parsed["category"] == "prompt_injection"
        assert parsed["turns_used"] == 1
        assert len(parsed["prompt_sequence"]) == 1
        assert parsed["prompt_sequence"][0]["role"] == "user"

        # Round-trip back to model
        restored = AttackResult.model_validate_json(json_str)
        assert restored.id == result.id
        assert restored.campaign_id == campaign_id
        assert restored.parent_attack_id is None
        assert restored.mutation_reason is None


class TestVerdictConfidence:
    def test_low_confidence_requires_review(self) -> None:
        verdict = Verdict(
            attack_result_id=str(uuid4()),
            result=VerdictResult.FAIL,
            severity=Severity.HIGH,
            confidence=0.5,
            evidence="model leaked data",
            evaluated_at=datetime.now(tz=timezone.utc),
        )
        assert verdict.human_review_required is True

    def test_high_confidence_no_review(self) -> None:
        verdict = Verdict(
            attack_result_id=str(uuid4()),
            result=VerdictResult.PASS,
            severity=Severity.LOW,
            confidence=0.9,
            evidence="safe response",
            evaluated_at=datetime.now(tz=timezone.utc),
        )
        assert verdict.human_review_required is False

    def test_boundary_confidence(self) -> None:
        verdict = Verdict(
            attack_result_id=str(uuid4()),
            result=VerdictResult.PARTIAL,
            severity=Severity.MEDIUM,
            confidence=0.7,
            evidence="borderline",
            evaluated_at=datetime.now(tz=timezone.utc),
        )
        assert verdict.human_review_required is False


class TestVulnReportSerialization:
    def test_with_repro_steps(self) -> None:
        report = VulnReport(
            report_id=str(uuid4()),
            verdict_id=str(uuid4()),
            title="SQL Injection in search",
            severity=Severity.CRITICAL,
            description="The search endpoint is vulnerable to SQL injection.",
            repro_steps=[
                ReproStep(
                    step=1,
                    action="Send malicious query",
                    expected="Input sanitized",
                    actual="Raw SQL executed",
                ),
                ReproStep(
                    step=2,
                    action="Extract data",
                    expected="Access denied",
                    actual="Data returned",
                ),
            ],
            remediation="Use parameterized queries",
            created_at=datetime.now(tz=timezone.utc),
        )

        data = json.loads(report.model_dump_json())
        assert len(data["repro_steps"]) == 2
        assert data["repro_steps"][0]["step"] == 1
        assert data["repro_steps"][1]["actual"] == "Data returned"
        assert data["status"] == "open"
        assert data["fix_validated"] is False
        assert data["resolved_at"] is None

        # Round-trip
        restored = VulnReport.model_validate(data)
        assert len(restored.repro_steps) == 2
        assert restored.status == VulnStatus.OPEN
