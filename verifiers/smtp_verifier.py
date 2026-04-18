"""
SMTP verifier client — calls our self-hosted VPS verification service.
"""

import httpx
from verifiers import EmailVerification, VerifyResult


class SmtpVerifier:
    """Client that calls our SMTP verification REST API on the VPS."""

    def __init__(self, base_url: str, auth_secret: str = "", timeout: float = 8.0):
        self.base_url = base_url.rstrip("/")
        self.auth_secret = auth_secret
        self.timeout = timeout
        self._client = httpx.Client(timeout=timeout)
        self._async_client: httpx.AsyncClient | None = None
        # Domains where SMTP is unreachable — populated on first UNKNOWN/ERROR result.
        # Once a domain is in here, supports_domain() returns False and the chain
        # skips SMTP entirely for that domain on all subsequent permutations.
        self._skip_domains: set = set()

    def _get_async_client(self) -> httpx.AsyncClient:
        if self._async_client is None:
            self._async_client = httpx.AsyncClient(timeout=self.timeout)
        return self._async_client

    def _headers(self) -> dict:
        headers = {}
        if self.auth_secret:
            headers["x-auth-secret"] = self.auth_secret
        return headers

    @property
    def name(self) -> str:
        return "smtp"

    def supports_domain(self, domain: str) -> bool:
        return domain not in self._skip_domains

    def check(self, email: str) -> EmailVerification:
        domain = email.split("@")[1] if "@" in email else ""
        try:
            resp = self._client.post(
                f"{self.base_url}/verify",
                json={"email": email, "timeout": self.timeout - 3},
                headers=self._headers(),
            )
            if resp.status_code == 200:
                data = resp.json()
                result = _map_result(data.get("result", "unknown"))
                if result in (VerifyResult.UNKNOWN, VerifyResult.ERROR) and domain:
                    self._skip_domains.add(domain)
                return EmailVerification(
                    email=email, result=result,
                    verifier=self.name, detail=data.get("detail", ""), raw=data,
                )
            if domain:
                self._skip_domains.add(domain)
            return EmailVerification(
                email=email, result=VerifyResult.ERROR,
                verifier=self.name, detail=f"HTTP {resp.status_code}",
            )
        except httpx.RequestError as e:
            if domain:
                self._skip_domains.add(domain)
            return EmailVerification(
                email=email, result=VerifyResult.ERROR,
                verifier=self.name, detail=f"Connection error: {e}",
            )

    async def acheck(self, email: str) -> EmailVerification:
        domain = email.split("@")[1] if "@" in email else ""
        try:
            client = self._get_async_client()
            resp = await client.post(
                f"{self.base_url}/verify",
                json={"email": email, "timeout": self.timeout - 3},
                headers=self._headers(),
            )
            if resp.status_code == 200:
                data = resp.json()
                result = _map_result(data.get("result", "unknown"))
                if result in (VerifyResult.UNKNOWN, VerifyResult.ERROR) and domain:
                    self._skip_domains.add(domain)
                return EmailVerification(
                    email=email, result=result,
                    verifier=self.name, detail=data.get("detail", ""), raw=data,
                )
            if domain:
                self._skip_domains.add(domain)
            return EmailVerification(
                email=email, result=VerifyResult.ERROR,
                verifier=self.name, detail=f"HTTP {resp.status_code}",
            )
        except httpx.RequestError as e:
            if domain:
                self._skip_domains.add(domain)
            return EmailVerification(
                email=email, result=VerifyResult.ERROR,
                verifier=self.name, detail=f"Connection error: {e}",
            )

    def check_catch_all(self, domain: str) -> bool:
        """Check if domain is catch-all via dedicated endpoint."""
        try:
            resp = self._client.post(
                f"{self.base_url}/catch-all",
                json={"domain": domain},
                headers=self._headers(),
            )
            if resp.status_code == 200:
                return resp.json().get("catch_all", False)
        except httpx.RequestError:
            pass
        return False

    async def aclose(self):
        if self._async_client:
            await self._async_client.aclose()

    def close(self):
        self._client.close()


def _map_result(result_str: str) -> VerifyResult:
    mapping = {
        "valid": VerifyResult.VALID,
        "invalid": VerifyResult.INVALID,
        "catch_all": VerifyResult.CATCH_ALL,
        "unknown": VerifyResult.UNKNOWN,
        "error": VerifyResult.ERROR,
    }
    return mapping.get(result_str, VerifyResult.UNKNOWN)
