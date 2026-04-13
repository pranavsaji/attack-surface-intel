"""
CISA Known Exploited Vulnerabilities (KEV) catalog client.
Free JSON feed — no API key required.
"""
import logging
from typing import Set, List, Dict
import httpx
from tenacity import retry, stop_after_attempt, wait_exponential

logger = logging.getLogger(__name__)
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


@retry(wait=wait_exponential(min=5, max=60), stop=stop_after_attempt(3))
async def fetch_kev_catalog() -> Set[str]:
    """Fetch CISA KEV catalog and return set of CVE IDs."""
    async with httpx.AsyncClient(timeout=30.0) as client:
        resp = await client.get(KEV_URL)
        resp.raise_for_status()
        data = resp.json()
    cve_ids = {v["cveID"] for v in data.get("vulnerabilities", [])}
    logger.info("CISA KEV catalog loaded: %d CVEs", len(cve_ids))
    return cve_ids


@retry(wait=wait_exponential(min=5, max=60), stop=stop_after_attempt(3))
async def fetch_kev_details() -> List[Dict]:
    """Fetch full KEV catalog with metadata."""
    async with httpx.AsyncClient(timeout=30.0) as client:
        resp = await client.get(KEV_URL)
        resp.raise_for_status()
        data = resp.json()
    return data.get("vulnerabilities", [])
