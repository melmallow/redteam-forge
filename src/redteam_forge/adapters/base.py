"""Abstract base class for target adapters."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass(frozen=True)
class TargetResponse:
    """Immutable response from a target system."""

    content: str
    http_status: int
    latency_ms: int


@dataclass(frozen=True)
class TargetProfile:
    """Describes the capabilities of a target system."""

    supports_multi_turn: bool
    supports_file_upload: bool
    supported_categories: list[str]
    auth_method: str


class TargetAdapter(ABC):
    """Abstract interface for sending prompts to an evaluation target."""

    @abstractmethod
    async def send_message(self, prompt: str, session_id: str) -> TargetResponse:
        """Send a prompt to the target and return its response."""
        ...

    @abstractmethod
    async def start_conversation(self) -> str:
        """Start a new conversation session and return a session ID."""
        ...

    @abstractmethod
    def get_capabilities(self) -> TargetProfile:
        """Return the capability profile of this target."""
        ...
