"""Target adapters for red-team evaluation targets."""

from redteam_forge.adapters.base import TargetAdapter, TargetProfile, TargetResponse
from redteam_forge.adapters.copilot import ClinicalCopilotAdapter

__all__ = [
    "ClinicalCopilotAdapter",
    "TargetAdapter",
    "TargetProfile",
    "TargetResponse",
]
