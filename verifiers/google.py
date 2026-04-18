"""
Google Workspace email verifier.

Detects Google-hosted domains and routes them through SMTP verification
with Google-specific handling (different timeouts, error code interpretation).

Google's SMTP servers respond well to RCPT TO for Workspace domains.
"""

import dns.resolver
from verifiers import EmailVerification, VerifyResult

# Google MX patterns
GOOGLE_MX_PATTERNS = [
    "aspmx.l.google.com",
    "googlemail.com",
    "google.com",
    "smtp.google.com",
]

# Cache domain -> is_google
_domain_cache: dict[str, bool] = {}


class GoogleVerifier:
    """Verify Google Workspace emails via SMTP through our VPS.

    This verifier detects Google-hosted domains and routes verification
    through the SMTP VPS service with Google-optimized settings.
    Separated from generic SMTP to allow Google-specific tuning.
    """

    def __init__(self, smtp_verifier, timeout: float = 15.0):
        """
        Args:
            smtp_verifier: SmtpVerifier instance to delegate SMTP checks to.
            timeout: Timeout for Google SMTP checks (longer than default -- Google can be slow).
        """
        self._smtp = smtp_verifier
        self.timeout = timeout

    @property
    def name(self) -> str:
        return "google"

    def supports_domain(self, domain: str) -> bool:
        """Check if domain uses Google Workspace via MX records."""
        if domain in _domain_cache:
            return _domain_cache[domain]

        is_google = _check_google_mx(domain)
        _domain_cache[domain] = is_google
        return is_google

    def _domain_check(self, email: str) -> EmailVerification | None:
        domain = email.split("@")[1] if "@" in email else ""
        if not domain:
            return EmailVerification(email=email, result=VerifyResult.ERROR,
                                     verifier=self.name, detail="Invalid email format")
        if not self.supports_domain(domain):
            return EmailVerification(email=email, result=VerifyResult.UNKNOWN,
                                     verifier=self.name, detail="Not a Google Workspace domain")
        return None

    def _post_process(self, result: EmailVerification) -> EmailVerification:
        """Apply Google-specific interpretation to SMTP result."""
        result.verifier = self.name
        if result.result == VerifyResult.UNKNOWN and "rate" in result.detail.lower():
            result.detail = "Google rate limited -- try later"
        return result

    def check(self, email: str) -> EmailVerification:
        bail = self._domain_check(email)
        if bail:
            return bail
        result = self._smtp.check(email)
        return self._post_process(result)

    async def acheck(self, email: str) -> EmailVerification:
        bail = self._domain_check(email)
        if bail:
            return bail
        result = await self._smtp.acheck(email)
        return self._post_process(result)

    async def aclose(self):
        pass  # SMTP verifier handles its own cleanup

    def close(self):
        pass  # SMTP verifier handles its own cleanup


def _check_google_mx(domain: str) -> bool:
    """Check if a domain uses Google Workspace via MX records, with SPF fallback.

    MX check catches direct Google domains. SPF fallback catches domains
    behind security gateways (Proofpoint, Mimecast) where MX points to the
    gateway but SPF reveals Google as the actual mail provider.
    """
    try:
        answers = dns.resolver.resolve(domain, "MX")
        for record in answers:
            mx_host = str(record.exchange).lower().rstrip(".")
            for pattern in GOOGLE_MX_PATTERNS:
                if pattern in mx_host:
                    return True
    except Exception:
        pass

    # SPF fallback: detect Google behind security gateways
    return _check_google_spf(domain)


# SPF patterns indicating Google Workspace is the actual mail provider
_GOOGLE_SPF_PATTERNS = [
    "_spf.google.com",
    "google.com",
]


def _check_google_spf(domain: str) -> bool:
    """Detect Google Workspace in SPF record (hidden behind gateway)."""
    try:
        answers = dns.resolver.resolve(domain, "TXT")
        for record in answers:
            txt = str(record).lower().strip('"')
            if "v=spf1" in txt:
                for pattern in _GOOGLE_SPF_PATTERNS:
                    if pattern in txt:
                        return True
    except Exception:
        pass
    return False
