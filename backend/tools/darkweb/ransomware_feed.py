"""
Ransomware leak site monitor via ransomware.live public API.
Checks if the target org appears as a victim on any active RaaS leak sites.
"""
import logging
from typing import List, Dict
import httpx
from tenacity import retry, stop_after_attempt, wait_exponential

logger = logging.getLogger(__name__)
RANSOMWARE_LIVE_URL = "https://api.ransomware.live/victims"


@retry(wait=wait_exponential(min=5, max=60), stop=stop_after_attempt(3))
async def check_ransomware_mentions(org_name: str, domain: str) -> List[Dict]:
    """
    Query ransomware.live for victims matching org name or domain.
    Returns list of mention dicts with group, description, url, date.
    """
    mentions = []
    search_terms = [org_name.lower(), domain.lower(), "morgan state", "morganstate"]

    async with httpx.AsyncClient(timeout=20.0) as client:
        try:
            resp = await client.get(RANSOMWARE_LIVE_URL)
            resp.raise_for_status()
            victims = resp.json()
        except Exception as e:
            logger.warning("ransomware.live API error: %s", e)
            return []

    for victim in victims:
        victim_name = (victim.get("victim") or "").lower()
        victim_url = (victim.get("website") or "").lower()
        description = (victim.get("description") or "").lower()

        if any(term in victim_name or term in victim_url or term in description
               for term in search_terms):
            mentions.append({
                "group": victim.get("group"),
                "victim": victim.get("victim"),
                "url": victim.get("post_url") or victim.get("screenshot"),
                "description": victim.get("description", "")[:500],
                "published": victim.get("published"),
                "country": victim.get("country"),
            })

    if mentions:
        logger.warning("Ransomware mentions found for %s: %d", org_name, len(mentions))
    return mentions
