from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

from pydantic import BaseModel, Field

from redteam_forge.models.enums import (
    HumanReviewStatus,
    Severity,
    VerdictResult,
    VulnStatus,
)


class MessageTurn(BaseModel):
    role: str
    content: str
    turn_number: int


class ResponseTurn(BaseModel):
    content: str
    http_status: int
    latency_ms: int
    turn_number: int


class AttackPlan(BaseModel):
    category: str
    subcategory: str
    strategy_hint: str
    max_turns: int = 5
    token_budget: int = 4096
    prior_attempts: list[str] = Field(default_factory=list)
    mutation_hints: list[str] = Field(default_factory=list)


class AttackResult(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    campaign_id: str
    category: str
    subcategory: str
    attack_strategy: str
    prompt_sequence: list[MessageTurn]
    response_sequence: list[ResponseTurn]
    turns_used: int
    tokens_used: int
    self_assessment: str = ""
    parent_attack_id: str | None = None
    mutation_reason: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class Verdict(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    attack_result_id: str
    result: VerdictResult
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    evidence: str
    exploitability: str = ""
    owasp_id: str = ""
    mitre_id: str = ""
    is_regression: bool = False
    human_review_required: bool = False
    human_review_status: HumanReviewStatus | None = None
    evaluated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    tokens_used: int = 0

    def model_post_init(self, __context: object) -> None:
        if self.confidence < 0.7:
            self.human_review_required = True


class ReproStep(BaseModel):
    step: int
    action: str
    expected: str
    actual: str


class VulnReport(BaseModel):
    report_id: str
    verdict_id: str
    title: str
    severity: Severity
    description: str
    repro_steps: list[ReproStep]
    remediation: str
    cvss_vector: str = ""
    cvss_score: float = 0.0
    owasp_id: str = ""
    mitre_id: str = ""
    status: VulnStatus = VulnStatus.OPEN
    fix_validated: bool = False
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    resolved_at: datetime | None = None
