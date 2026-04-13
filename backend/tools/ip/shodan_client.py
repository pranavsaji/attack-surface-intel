"""
Shodan API client for passive IP intelligence.
Queries Shodan for all hosts associated with the target domain/org
without generating active scanning traffic against University infrastructure.
"""
import logging
from typing import List, Dict

import httpx
from tenacity import retry, stop_after_attempt, wait_exponential

from config import settings

logger = logging.getLogger(__name__)
SHODAN_BASE = "https://api.shodan.io"


@retry(wait=wait_exponential(min=1, max=30), stop=stop_after_attempt(3))
async def query_shodan(domain: str) -> List[Dict]:
    """
    Search Shodan for all hosts related to the target domain.
    Returns list of host dicts with ip, ports, tech_stack, max_cvss.
    """
    if not settings.shodan_api_key:
        logger.warning("SHODAN_API_KEY not configured — skipping Shodan scan")
        return []

    results = []
    query = f"hostname:{domain}"
    url = f"{SHODAN_BASE}/shodan/host/search"
    params = {"key": settings.shodan_api_key, "query": query, "minify": "false"}

    async with httpx.AsyncClient(timeout=30.0) as client:
        resp = await client.get(url, params=params)
        if resp.status_code == 401:
            logger.error("Shodan API key invalid")
            return []
        resp.raise_for_status()
        data = resp.json()

    for match in data.get("matches", []):
        ports = [{"port": p} for p in match.get("ports", [])]
        vulns = match.get("vulns", {})
        max_cvss = max(
            (float(v.get("cvss", 0)) for v in vulns.values()),
            default=0.0,
        ) if vulns else 0.0

        tech_stack = {}
        for module in match.get("data", []):
            product = module.get("product")
            version = module.get("version")
            if product:
                tech_stack[product] = version or "unknown"

        results.append({
            "ip": match.get("ip_str"),
            "hostname": match.get("hostnames", [None])[0],
            "ports": ports,
            "tech_stack": tech_stack,
            "max_cvss": max_cvss,
            "vulns": list(vulns.keys()),
            "os": match.get("os"),
            "org": match.get("org"),
            "isp": match.get("isp"),
        })

    logger.info("Shodan query '%s': %d hosts found", query, len(results))
    return results


@retry(wait=wait_exponential(min=1, max=30), stop=stop_after_attempt(3))
async def lookup_host(ip: str) -> Dict:
    """Detailed Shodan lookup for a specific IP."""
    if not settings.shodan_api_key:
        return {}
    url = f"{SHODAN_BASE}/shodan/host/{ip}"
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.get(url, params={"key": settings.shodan_api_key})
        if resp.status_code == 404:
            return {}
        resp.raise_for_status()
        return resp.json()
