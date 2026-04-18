"""
Microsoft O365 email verifier.

Uses Microsoft's GetCredentialType API to check if an email exists
in Office 365 / Microsoft Entra ID. Free, instant, no port 25 needed.

Works for ~40% of B2B domains that use Office 365 for email.
"""

import httpx
import dns.resolver
from verifiers import EmailVerification, VerifyResult

# Microsoft MX record patterns that indicate O365
O365_MX_PATTERNS = [
    "mail.protection.outlook.com",
    "olc.protection.outlook.com",
]

# Cache of domain -> is_o365 (bool)
_domain_cache: dict[str, bool] = {}

MS_API_URL = "https://login.microsoftonline.com/common/GetCredentialType"


class MicrosoftVerifier:
    """Check email existence via Microsoft's GetCredentialType API."""

    def __init__(self, timeout: float = 10.0):
        self.timeout = timeout
        self._client = httpx.Client(timeout=timeout)
        self._async_client: httpx.AsyncClient | None = None

    def _get_async_client(self) -> httpx.AsyncClient:
        if self._async_client is None:
            self._async_client = httpx.AsyncClient(timeout=self.timeout)
        return self._async_client

    @property
    def name(self) -> str:
        return "microsoft"

    def supports_domain(self, domain: str) -> bool:
        """Check if domain uses Office 365 via MX records."""
        if domain in _domain_cache:
            return _domain_cache[domain]

        is_o365 = _check_o365_mx(domain)
        _domain_cache[domain] = is_o365
        return is_o365

    def _parse_response(self, email: str, data: dict) -> EmailVerification:
        """Parse GetCredentialType response into EmailVerification."""
        if_exists = data.get("IfExistsResult")

        if if_exists == 0:
            return EmailVerification(email=email, result=VerifyResult.VALID,
                                     verifier=self.name, detail="O365 account exists", raw=data)
        elif if_exists == 1:
            return EmailVerification(email=email, result=VerifyResult.INVALID,
                                     verifier=self.name, detail="O365 account not found", raw=data)
        elif if_exists == 5:
            return EmailVerification(email=email, result=VerifyResult.VALID,
                                     verifier=self.name, detail="O365 federated account", raw=data)
        elif if_exists == 6:
            return EmailVerification(email=email, result=VerifyResult.UNKNOWN,
                                     verifier=self.name, detail="Federated domain, can't confirm", raw=data)
        else:
            return EmailVerification(email=email, result=VerifyResult.UNKNOWN,
                                     verifier=self.name, detail=f"IfExistsResult={if_exists}", raw=data)

    def _domain_check(self, email: str) -> EmailVerification | None:
        """Pre-check: validate format and domain. Returns error/unknown or None to proceed."""
        domain = email.split("@")[1] if "@" in email else ""
        if not domain:
            return EmailVerification(email=email, result=VerifyResult.ERROR,
                                     verifier=self.name, detail="Invalid email format")
        if not self.supports_domain(domain):
            return EmailVerification(email=email, result=VerifyResult.UNKNOWN,
                                     verifier=self.name, detail="Not an O365 domain")
        return None

    def check(self, email: str) -> EmailVerification:
        bail = self._domain_check(email)
        if bail:
            return bail

        try:
            resp = self._client.post(MS_API_URL, json={"username": email})
            if resp.status_code == 200:
                return self._parse_response(email, resp.json())
            return EmailVerification(email=email, result=VerifyResult.UNKNOWN,
                                     verifier=self.name, detail=f"HTTP {resp.status_code}")
        except httpx.RequestError as e:
            return EmailVerification(email=email, result=VerifyResult.ERROR,
                                     verifier=self.name, detail=f"Request error: {e}")

    async def acheck(self, email: str) -> EmailVerification:
        bail = self._domain_check(email)
        if bail:
            return bail

        try:
            client = self._get_async_client()
            resp = await client.post(MS_API_URL, json={"username": email})
            if resp.status_code == 200:
                return self._parse_response(email, resp.json())
            return EmailVerification(email=email, result=VerifyResult.UNKNOWN,
                                     verifier=self.name, detail=f"HTTP {resp.status_code}")
        except httpx.RequestError as e:
            return EmailVerification(email=email, result=VerifyResult.ERROR,
                                     verifier=self.name, detail=f"Request error: {e}")

    async def aclose(self):
        if self._async_client:
            await self._async_client.aclose()

    def close(self):
        self._client.close()


def _check_o365_mx(domain: str) -> bool:
    """Check if a domain uses Office 365 via MX records, with SPF fallback.

    MX check catches direct O365 domains. SPF fallback catches domains
    behind security gateways (Proofpoint, Mimecast) where MX points to the
    gateway but SPF reveals O365 as the actual mail provider.
    """
    try:
        answers = dns.resolver.resolve(domain, "MX")
        for record in answers:
            mx_host = str(record.exchange).lower().rstrip(".")
            for pattern in O365_MX_PATTERNS:
                if pattern in mx_host:
                    return True
    except Exception:
        pass

    # SPF fallback: detect O365 behind security gateways
    return _check_o365_spf(domain)


# SPF patterns indicating O365 is the actual mail provider
_O365_SPF_PATTERNS = [
    "spf.protection.outlook.com",
    "protection.outlook.com",
]


def _check_o365_spf(domain: str) -> bool:
    """Detect O365 in SPF record (hidden behind Proofpoint/Mimecast/etc)."""
    try:
        answers = dns.resolver.resolve(domain, "TXT")
        for record in answers:
            txt = str(record).lower().strip('"')
            if "v=spf1" in txt:
                for pattern in _O365_SPF_PATTERNS:
                    if pattern in txt:
                        return True
    except Exception:
        pass
    return False
