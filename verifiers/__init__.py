"""
Email verifier protocol and shared types.

All verifiers implement the same interface so they can be chained.
Verifiers support both sync check() and async acheck().
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Protocol


class VerifyResult(Enum):
    VALID = "valid"
    INVALID = "invalid"
    CATCH_ALL = "catch_all"
    UNKNOWN = "unknown"
    ERROR = "error"


@dataclass
class EmailVerification:
    """Result of verifying a single email address."""
    email: str
    result: VerifyResult
    verifier: str = ""       # Which verifier produced this result
    detail: str = ""         # Human-readable detail
    raw: dict = field(default_factory=dict)  # Original API response


class EmailVerifier(Protocol):
    """Interface all verifiers must implement."""

    @property
    def name(self) -> str:
        """Verifier name for logging."""
        ...

    def check(self, email: str) -> EmailVerification:
        """Check a single email (sync). Returns EmailVerification."""
        ...

    async def acheck(self, email: str) -> EmailVerification:
        """Check a single email (async). Returns EmailVerification."""
        ...

    def supports_domain(self, domain: str) -> bool:
        """Whether this verifier can handle this domain.

        Used by the chain to skip verifiers that can't help.
        E.g., Microsoft verifier only supports O365 domains.
        Return True if unsure (default behavior).
        """
        ...
