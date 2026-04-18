"""
Gravatar email existence check.

Hashes email with SHA256, checks if gravatar.com returns a profile.
Free, no rate limit, instant. Useful as a confidence signal on catch-all
domains where SMTP can't distinguish real from fake.

Not a definitive verifier: absence of Gravatar doesn't mean invalid.
Only a positive hit (200) is meaningful.
"""

import hashlib
import httpx
from verifiers import EmailVerification, VerifyResult

GRAVATAR_URL = "https://gravatar.com/avatar/{hash}?d=404"


def _hash_email(email: str) -> str:
    return hashlib.sha256(email.strip().lower().encode()).hexdigest()


class GravatarChecker:
    """Check if an email has a Gravatar profile."""

    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout
        self._client = httpx.Client(timeout=timeout)
        self._async_client: httpx.AsyncClient | None = None

    def _get_async_client(self) -> httpx.AsyncClient:
        if self._async_client is None:
            self._async_client = httpx.AsyncClient(timeout=self.timeout)
        return self._async_client

    def has_gravatar(self, email: str) -> bool:
        """Sync check. Returns True if email has a Gravatar profile."""
        h = _hash_email(email)
        try:
            resp = self._client.head(GRAVATAR_URL.format(hash=h), follow_redirects=True)
            return resp.status_code == 200
        except Exception:
            return False

    async def ahas_gravatar(self, email: str) -> bool:
        """Async check. Returns True if email has a Gravatar profile."""
        h = _hash_email(email)
        try:
            client = self._get_async_client()
            resp = await client.head(GRAVATAR_URL.format(hash=h), follow_redirects=True)
            return resp.status_code == 200
        except Exception:
            return False

    async def afind_best(self, permutations: list[str]) -> str | None:
        """Check a list of email permutations against Gravatar.

        Returns the first email that has a Gravatar profile, or None.
        Checks all in parallel for speed.
        """
        if not permutations:
            return None

        import asyncio
        results = await asyncio.gather(
            *[self.ahas_gravatar(email) for email in permutations]
        )
        for email, has in zip(permutations, results):
            if has:
                return email
        return None

    async def aclose(self):
        if self._async_client:
            await self._async_client.aclose()

    def close(self):
        self._client.close()
