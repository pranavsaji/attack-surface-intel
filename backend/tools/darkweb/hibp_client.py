"""
HaveIBeenPwned Enterprise API client.
Checks whether the target email domain appears in known breach databases.
"""
import logging
from typing import List, Dict
import httpx
from tenacity import retry, stop_after_attempt, wait_exponential
from config import settings

logger = logging.getLogger(__name__)
HIBP_BASE = "https://haveibeenpwned.com/api/v3"


@retry(wait=wait_exponential(min=2, max=30), stop=stop_after_attempt(3))
async def check_domain_breaches(domain: str) -> List[Dict]:
    """Return all breaches containing accounts from the given email domain."""
    if not settings.hibp_api_key:
        logger.warning("HIBP_API_KEY not configured — skipping HIBP scan")
        return []
    headers = {"hibp-api-key": settings.hibp_api_key, "user-agent": "EASM-CTI-Platform/1.0"}
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.get(f"{HIBP_BASE}/breacheddomain/{domain}", headers=headers)
        if resp.status_code == 404:
            return []
        if resp.status_code == 401:
            logger.error("HIBP API key invalid")
            return []
        resp.raise_for_status()
        return resp.json()


@retry(wait=wait_exponential(min=2, max=30), stop=stop_after_attempt(3))
async def get_all_breaches() -> List[Dict]:
    """Fetch full breach catalog (no API key required)."""
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.get(
            f"{HIBP_BASE}/breaches",
            headers={"user-agent": "EASM-CTI-Platform/1.0"},
        )
        resp.raise_for_status()
        return resp.json()
