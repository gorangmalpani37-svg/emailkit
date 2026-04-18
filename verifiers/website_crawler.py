"""
Domain website crawler for email pattern discovery.

Fetches company website pages looking for email addresses that reveal
the email format pattern the company uses (e.g., john.doe@ tells us
the pattern is "first.last").

Used as a pre-step in enrichment to hint at the correct permutation
before running the full verification chain. Fires once per domain per
run — subsequent contacts at the same domain get the cached result.
"""

import asyncio
import re
import httpx
from verifiers.pattern_db import _identify_pattern

# Generic aliases that don't reveal personal email format
GENERIC_PREFIXES = {
    "info", "contact", "support", "hello", "sales", "admin", "team",
    "help", "billing", "noreply", "no-reply", "enquiries", "enquiry",
    "office", "mail", "email", "webmaster", "postmaster", "press",
    "media", "legal", "privacy", "abuse", "security", "careers",
    "jobs", "hr", "recruit", "marketing", "newsletter", "notifications",
    "donotreply", "do-not-reply", "reply", "bounce", "alerts",
}

# Pages to try in order — stop as soon as we find a usable email pattern.
# Worst case: 4 pages x 2s timeout = 8s overhead per NEW domain (cached after first hit).
PAGES_TO_TRY = ["", "/contact", "/about", "/team", "/people"]


class WebsiteCrawler:
    """Crawls company websites to discover the email format pattern.

    Results cached per instance (one per enrichment run), so each domain
    is crawled at most once regardless of how many contacts are at that company.
    """

    def __init__(self, timeout: float = 2.0):
        self.timeout = timeout
        self._async_client: httpx.AsyncClient | None = None
        # domain → pattern name ("first.last", "f.last", "first_last") or None
        self._cache: dict[str, str | None] = {}
        # per-domain lock: ensures only one crawl runs per domain at a time
        self._domain_locks: dict[str, asyncio.Lock] = {}

    async def get_pattern_hint(self, domain: str) -> str | None:
        """Return the email format pattern for a domain, or None if not found.

        First call per domain crawls the website and caches the result.
        Subsequent calls return the cached result instantly. Per-domain lock
        ensures only one crawl fires per domain even with 10 concurrent workers.
        """
        if domain in self._cache:
            return self._cache[domain]

        if domain not in self._domain_locks:
            self._domain_locks[domain] = asyncio.Lock()

        async with self._domain_locks[domain]:
            # Re-check after acquiring lock — another worker may have finished
            if domain in self._cache:
                return self._cache[domain]
            pattern = await self._crawl(domain)
            self._cache[domain] = pattern

        return self._cache[domain]

    async def _crawl(self, domain: str) -> str | None:
        """Crawl website pages looking for a personal email format signal."""
        client = self._get_async_client()
        # Match raw email addresses AND mailto: href links in HTML
        email_re = re.compile(
            r'(?:mailto:|\b)([a-zA-Z0-9][a-zA-Z0-9._%+\-]*@' + re.escape(domain) + r')\b',
            re.IGNORECASE,
        )

        for path in PAGES_TO_TRY:
            for prefix in [f"https://{domain}", f"https://www.{domain}"]:
                url = f"{prefix}{path}"
                try:
                    resp = await client.get(url)
                    if resp.status_code != 200:
                        continue

                    found_emails = email_re.findall(resp.text)
                    for email in found_emails:
                        local = email.split("@")[0].lower()
                        if local in GENERIC_PREFIXES:
                            continue
                        pattern = _identify_pattern(email, domain)
                        if pattern:
                            return pattern

                    # Found a good page but no personal email — don't also try www.
                    break

                except Exception:
                    # Network error, SSL error, redirect loop, timeout — try next
                    continue

        return None

    def _get_async_client(self) -> httpx.AsyncClient:
        if self._async_client is None:
            self._async_client = httpx.AsyncClient(
                timeout=self.timeout,
                follow_redirects=True,
                headers={
                    # Chrome UA — Googlebot gets blocked by many modern sites
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
                    "Accept": "text/html,application/xhtml+xml,*/*;q=0.9",
                    "Accept-Language": "en-US,en;q=0.9",
                },
            )
        return self._async_client

    async def aclose(self):
        if self._async_client:
            await self._async_client.aclose()
            self._async_client = None

    @property
    def cache_size(self) -> int:
        return len(self._cache)

    @property
    def hints_found(self) -> int:
        return sum(1 for v in self._cache.values() if v is not None)
