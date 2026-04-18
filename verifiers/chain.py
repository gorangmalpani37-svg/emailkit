"""
Chain verifier — tries multiple verifiers in order.

Default chain: Pattern DB -> Microsoft -> Google -> SMTP -> MillionVerifier
Stops on first definitive result. Falls through to next on UNKNOWN.
"""

from verifiers import EmailVerification, VerifyResult

_DEFINITIVE = (VerifyResult.VALID, VerifyResult.INVALID, VerifyResult.CATCH_ALL)


class ChainVerifier:
    """Try verifiers in order until one gives a definitive answer."""

    def __init__(self, verifiers: list, pattern_db=None):
        """
        Args:
            verifiers: Ordered list of EmailVerifier instances.
            pattern_db: Optional PatternDB for pattern learning.
        """
        self.verifiers = verifiers
        self.pattern_db = pattern_db

    @property
    def name(self) -> str:
        return "chain"

    def supports_domain(self, domain: str) -> bool:
        return True

    def check(self, email: str) -> EmailVerification:
        """Check email through the verification chain (sync).

        Tries each verifier in order. Stops when a verifier returns
        a definitive result (VALID, INVALID, CATCH_ALL).
        Falls through to the next verifier on UNKNOWN or ERROR.
        """
        domain = email.split("@")[1] if "@" in email else ""
        last_result = None

        for verifier in self.verifiers:
            if not verifier.supports_domain(domain):
                continue

            result = verifier.check(email)
            last_result = result

            if result.result in _DEFINITIVE:
                return result

        if last_result:
            return last_result

        return EmailVerification(
            email=email, result=VerifyResult.UNKNOWN,
            verifier="chain", detail="No verifiers available for this domain",
        )

    async def acheck(self, email: str) -> EmailVerification:
        """Check email through the verification chain (async).

        Same logic as check() but calls acheck() on each verifier.
        """
        domain = email.split("@")[1] if "@" in email else ""
        last_result = None

        for verifier in self.verifiers:
            if not verifier.supports_domain(domain):
                continue

            result = await verifier.acheck(email)
            last_result = result

            if result.result in _DEFINITIVE:
                return result

        if last_result:
            return last_result

        return EmailVerification(
            email=email, result=VerifyResult.UNKNOWN,
            verifier="chain", detail="No verifiers available for this domain",
        )

    async def aclose(self):
        """Close all async verifier clients."""
        for v in self.verifiers:
            if hasattr(v, "aclose"):
                await v.aclose()

    def close(self):
        """Close all sync verifier clients."""
        for v in self.verifiers:
            if hasattr(v, "close"):
                v.close()
