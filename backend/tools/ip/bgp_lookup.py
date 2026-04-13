"""
BGPView API client for discovering all IP prefixes announced by an ASN.
Used to enumerate the complete routable IP space attributed to the University.
"""
import logging
from typing import List, Dict
import httpx
from tenacity import retry, stop_after_attempt, wait_exponential

logger = logging.getLogger(__name__)
BGPVIEW_BASE = "https://api.bgpview.io"


@retry(wait=wait_exponential(min=2, max=20), stop=stop_after_attempt(3))
async def get_asn_prefixes(asn: int) -> List[Dict]:
    """Return all IPv4 prefixes announced by the given ASN."""
    url = f"{BGPVIEW_BASE}/asn/{asn}/prefixes"
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.get(url)
        resp.raise_for_status()
        data = resp.json()
    prefixes = []
    for p in data.get("data", {}).get("ipv4_prefixes", []):
        prefixes.append({
            "prefix": p.get("prefix"),
            "name": p.get("name"),
            "description": p.get("description"),
            "country": p.get("country_code"),
        })
    logger.info("BGPView ASN %d: %d prefixes found", asn, len(prefixes))
    return prefixes


@retry(wait=wait_exponential(min=2, max=20), stop=stop_after_attempt(3))
async def search_asn_by_org(org_name: str) -> List[Dict]:
    """Find ASNs associated with an organization name."""
    url = f"{BGPVIEW_BASE}/search"
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.get(url, params={"query_term": org_name})
        resp.raise_for_status()
        data = resp.json()
    return [
        {"asn": a.get("asn"), "name": a.get("name"), "description": a.get("description")}
        for a in data.get("data", {}).get("asns", [])
    ]
