"""
MillionVerifier email verifier — paid fallback.

Extracted from the original enrichment.py. Used as the last resort
in the verification chain for emails that other verifiers return UNKNOWN.
"""

import httpx
from verifiers import EmailVerification, VerifyResult

MV_API_URL = "https://api.millionverifier.com/api/v3/"

# MV resultcode -> VerifyResult mapping
_RESULTCODE_MAP = {
    1: VerifyResult.VALID,       # MV_VALID
    2: VerifyResult.CATCH_ALL,   # MV_CATCHALL
    3: VerifyResult.UNKNOWN,     # MV_UNKNOWN
    4: VerifyResult.ERROR,       # MV_ERROR
    5: VerifyResult.INVALID,     # MV_DISPOSABLE
    6: VerifyResult.INVALID,     # MV_INVALID
}


class MillionVerifierVerifier:
    """MillionVerifier API client wrapped in the verifier protocol."""

    def __init__(self, api_key: str, timeout: float = 15.0):
        self.api_key = api_key
        self.timeout = timeout
        self._client = httpx.Client(timeout=timeout)
        self._async_client: httpx.AsyncClient | None = None

    def _get_async_client(self) -> httpx.AsyncClient:
        if self._async_client is None:
            self._async_client = httpx.AsyncClient(timeout=self.timeout)
        return self._async_client

    @property
    def name(self) -> str:
        return "millionverifier"

    def supports_domain(self, domain: str) -> bool:
        return True  # MV can check any domain

    def _parse_response(self, email: str, data: dict) -> EmailVerification:
        resultcode = data.get("resultcode", 4)
        result = _RESULTCODE_MAP.get(resultcode, VerifyResult.UNKNOWN)
        return EmailVerification(
            email=email, result=result, verifier=self.name,
            detail=data.get("result", ""), raw=data,
        )

    def _no_key_error(self, email: str) -> EmailVerification | None:
        if not self.api_key:
            return EmailVerification(
                email=email, result=VerifyResult.ERROR,
                verifier=self.name, detail="No API key configured",
            )
        return None

    def check(self, email: str) -> EmailVerification:
        bail = self._no_key_error(email)
        if bail:
            return bail

        try:
            resp = self._client.get(
                MV_API_URL,
                params={"api": self.api_key, "email": email, "timeout": 10},
            )
            if resp.status_code == 200:
                return self._parse_response(email, resp.json())
            return EmailVerification(
                email=email, result=VerifyResult.ERROR,
                verifier=self.name, detail=f"HTTP {resp.status_code}",
            )
        except httpx.RequestError as e:
            return EmailVerification(
                email=email, result=VerifyResult.ERROR,
                verifier=self.name, detail=f"Request error: {e}",
            )

    async def acheck(self, email: str) -> EmailVerification:
        bail = self._no_key_error(email)
        if bail:
            return bail

        try:
            client = self._get_async_client()
            resp = await client.get(
                MV_API_URL,
                params={"api": self.api_key, "email": email, "timeout": 10},
            )
            if resp.status_code == 200:
                return self._parse_response(email, resp.json())
            return EmailVerification(
                email=email, result=VerifyResult.ERROR,
                verifier=self.name, detail=f"HTTP {resp.status_code}",
            )
        except httpx.RequestError as e:
            return EmailVerification(
                email=email, result=VerifyResult.ERROR,
                verifier=self.name, detail=f"Request error: {e}",
            )

    def check_credits(self) -> int | None:
        """Check remaining MillionVerifier credits."""
        try:
            resp = httpx.get(
                "https://api.millionverifier.com/api/v3/credits",
                params={"api": self.api_key},
                timeout=10.0,
            )
            if resp.status_code == 200:
                return resp.json().get("credits")
        except Exception:
            pass
        return None

    async def aclose(self):
        if self._async_client:
            await self._async_client.aclose()

    def close(self):
        self._client.close()
