"""
BounceBan catch-all email verifier.

Used as a post-enrichment pass to verify emails on catch-all domains.
BounceBan specializes in catch-all verification with 97%+ accuracy.

API: GET https://api.bounceban.com/v1/verify/single?email=X
Auth: Authorization header with API key
"""

import asyncio
import time
import httpx

BB_API_URL = "https://api.bounceban.com"


async def _verify_single(client: httpx.AsyncClient, email: str, api_key: str,
                          mode: str = "deepverify", max_polls: int = 12) -> dict:
    """Verify a single email via BounceBan API. Handles async polling."""
    try:
        resp = await client.get(
            f"{BB_API_URL}/v1/verify/single",
            params={"email": email, "mode": mode},
            headers={"Authorization": api_key},
        )
        data = resp.json()

        # If result is immediate
        if data.get("status") == "success":
            return {
                "email": email,
                "result": data.get("result", "unknown"),
                "score": data.get("score", 0),
                "is_accept_all": data.get("is_accept_all", False),
            }

        # If still verifying, poll status endpoint
        verify_id = data.get("id")
        if verify_id and data.get("status") in ("verifying", "queue"):
            for _ in range(max_polls):
                await asyncio.sleep(5)
                poll_resp = await client.get(
                    f"{BB_API_URL}/v1/verify/single/status",
                    params={"id": verify_id},
                    headers={"Authorization": api_key},
                )
                poll_data = poll_resp.json()
                if poll_data.get("status") == "success":
                    return {
                        "email": email,
                        "result": poll_data.get("result", "unknown"),
                        "score": poll_data.get("score", 0),
                        "is_accept_all": poll_data.get("is_accept_all", False),
                    }

        return {"email": email, "result": "unknown", "score": 0, "is_accept_all": True}

    except Exception as e:
        return {"email": email, "result": "unknown", "score": 0, "is_accept_all": True,
                "error": str(e)}


async def _bounceban_verify_async(contacts: list[dict], api_key: str,
                                   mode: str = "deepverify",
                                   concurrency: int = 20,
                                   on_progress=None):
    """Verify catch-all contacts through BounceBan API."""
    sem = asyncio.Semaphore(concurrency)
    counters = {"processed": 0, "valid": 0, "invalid": 0}

    async with httpx.AsyncClient(timeout=30.0) as client:
        async def process(contact):
            async with sem:
                email = contact["email"]
                result = await _verify_single(client, email, api_key, mode=mode)

                bb_result = result.get("result", "unknown")
                if bb_result == "deliverable":
                    contact["email_confidence"] = "valid"
                    contact["email_source"] = "bounceban"
                    counters["valid"] += 1
                elif bb_result == "undeliverable":
                    contact["email"] = ""
                    contact["email_confidence"] = "invalid"
                    contact["email_source"] = "bounceban"
                    counters["invalid"] += 1
                elif bb_result == "risky":
                    # Keep as catch_all but note BB checked it
                    contact["email_source"] = "bounceban"
                # unknown — leave as catch_all

                counters["processed"] += 1
                if on_progress:
                    on_progress(counters["processed"], counters["valid"], counters["invalid"])

        tasks = [process(c) for c in contacts]
        await asyncio.gather(*tasks)


def bounceban_verify_contacts(contacts: list[dict], api_key: str,
                               mode: str = "deepverify",
                               concurrency: int = 20,
                               on_progress=None):
    """Sync wrapper for BounceBan catch-all verification."""
    asyncio.run(_bounceban_verify_async(
        contacts, api_key, mode=mode,
        concurrency=concurrency, on_progress=on_progress,
    ))
