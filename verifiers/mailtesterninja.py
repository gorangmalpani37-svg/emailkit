"""
MailTesterNinja email verifier — flat-rate replacement for MillionVerifier.

Replaces MV (steps c) and SMTP VPS (step d) in the verification chain.
Flat $16.99/mo vs MV's $0.0005/call. Break-even at 34K verifications/month.

API: GET https://happy.mailtester.ninja/ninja?email=X&key=Y
Codes: ok=VALID, ko=INVALID, catch_all=CATCH_ALL, mb=CATCH_ALL or UNKNOWN, unknown=UNKNOWN
"""

import httpx
from verifiers import EmailVerification, VerifyResult

MTN_API_URL = "https://happy.mailtester.ninja/ninja"

_CODE_MAP = {
    "ok":        VerifyResult.VALID,
    "ko":        VerifyResult.INVALID,
    "catch_all": VerifyResult.CATCH_ALL,
    "unknown":   VerifyResult.UNKNOWN,
}


def _parse_code(code: str, message: str) -> VerifyResult:
    """Map MTN response code to VerifyResult.

    Special case: 'mb' (maybe) is used for catch-all domains and MX errors.
    Distinguish by checking the message field.
    """
    if code == "mb":
        msg_lower = message.lower()
        if "catch" in msg_lower:
            return VerifyResult.CATCH_ALL
        return VerifyResult.UNKNOWN
    return _CODE_MAP.get(code, VerifyResult.UNKNOWN)


class MailTesterNinjaVerifier:
    """MailTesterNinja API client wrapped in the verifier protocol."""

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
        return "mailtesterninja"

    def supports_domain(self, domain: str) -> bool:
        return True

    def _parse_response(self, email: str, data: dict) -> EmailVerification:
        code = data.get("code", "unknown")
        message = data.get("message", "")
        result = _parse_code(code, message)
        return EmailVerification(
            email=email, result=result, verifier=self.name,
            detail=message, raw=data,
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
                MTN_API_URL,
                params={"email": email, "key": self.api_key},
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
                MTN_API_URL,
                params={"email": email, "key": self.api_key},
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

    async def aclose(self):
        if self._async_client:
            await self._async_client.aclose()

    def close(self):
        self._client.close()
