"""
Censys API client for passive host and certificate intelligence.
"""
import logging
from typing import List, Dict
import httpx
from tenacity import retry, stop_after_attempt, wait_exponential
from config import settings

logger = logging.getLogger(__name__)
CENSYS_HOSTS_URL = "https://search.censys.io/api/v2/hosts/search"
CENSYS_CERTS_URL = "https://search.censys.io/api/v2/certificates/search"


@retry(wait=wait_exponential(min=2, max=30), stop=stop_after_attempt(3))
async def search_hosts(domain: str) -> List[Dict]:
    if not settings.censys_api_id:
        logger.warning("Censys credentials not configured — skipping")
        return []
    auth = (settings.censys_api_id, settings.censys_api_secret)
    payload = {"q": f"dns.names: {domain}", "per_page": 100}
    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.post(CENSYS_HOSTS_URL, json=payload, auth=auth)
        if resp.status_code in (401, 403):
            logger.error("Censys auth failed")
            return []
        resp.raise_for_status()
        data = resp.json()
    results = []
    for hit in data.get("result", {}).get("hits", []):
        results.append({
            "ip": hit.get("ip"),
            "hostname": hit.get("reverse_dns", {}).get("reverse_dns_names", [None])[0],
            "ports": [{"port": s["port"]} for s in hit.get("services", [])],
            "tech_stack": {s.get("service_name", "unknown"): s.get("software", [{}])[0].get("version") for s in hit.get("services", []) if s.get("service_name")},
        })
    logger.info("Censys found %d hosts for %s", len(results), domain)
    return results
