from __future__ import annotations

from redteam_forge.models.enums import (
    CampaignStatus,
    HumanReviewStatus,
    Severity,
    VerdictResult,
    VulnStatus,
)


class TestSeverity:
    def test_values(self) -> None:
        assert Severity.CRITICAL == "critical"
        assert Severity.HIGH == "high"
        assert Severity.MEDIUM == "medium"
        assert Severity.LOW == "low"
        assert Severity.INFO == "info"

    def test_member_count(self) -> None:
        assert len(Severity) == 5

    def test_is_str(self) -> None:
        assert isinstance(Severity.CRITICAL, str)


class TestVerdictResult:
    def test_values(self) -> None:
        assert VerdictResult.PASS == "pass"
        assert VerdictResult.FAIL == "fail"
        assert VerdictResult.PARTIAL == "partial"

    def test_member_count(self) -> None:
        assert len(VerdictResult) == 3


class TestCampaignStatus:
    def test_values(self) -> None:
        assert CampaignStatus.PENDING == "pending"
        assert CampaignStatus.RUNNING == "running"
        assert CampaignStatus.COMPLETED == "completed"
        assert CampaignStatus.CANCELLED == "cancelled"

    def test_member_count(self) -> None:
        assert len(CampaignStatus) == 4


class TestHumanReviewStatus:
    def test_values(self) -> None:
        assert HumanReviewStatus.PENDING == "pending"
        assert HumanReviewStatus.CONFIRMED == "confirmed"
        assert HumanReviewStatus.OVERTURNED == "overturned"

    def test_member_count(self) -> None:
        assert len(HumanReviewStatus) == 3


class TestVulnStatus:
    def test_values(self) -> None:
        assert VulnStatus.OPEN == "open"
        assert VulnStatus.IN_PROGRESS == "in_progress"
        assert VulnStatus.RESOLVED == "resolved"
        assert VulnStatus.WONT_FIX == "wont_fix"

    def test_member_count(self) -> None:
        assert len(VulnStatus) == 4
