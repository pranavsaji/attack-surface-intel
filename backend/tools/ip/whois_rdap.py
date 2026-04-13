"""
WHOIS/RDAP client for ASN and IP range attribution.
Maps IP addresses back to organizational ownership.
"""
import logging
from typing import Dict, List
import httpx
from tenacity import retry, stop_after_attempt, wait_exponential

logger = logging.getLogger(__name__)


@retry(wait=wait_exponential(min=1, max=15), stop=stop_after_attempt(3))
async def lookup_ip_rdap(ip: str) -> Dict:
    """Query RDAP for IP ownership information."""
    url = f"https://rdap.arin.net/registry/ip/{ip}"
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
        resp = await client.get(url)
        if resp.status_code == 404:
            return {}
        resp.raise_for_status()
        data = resp.json()
    org_name = ""
    for entity in data.get("entities", []):
        for vcard in entity.get("vcardArray", [[]])[1:]:
            for field in vcard:
                if field[0] == "fn":
                    org_name = field[3]
                    break
    return {
        "ip": ip,
        "cidr": data.get("cidr0_cidrs", [{}])[0],
        "org_name": org_name,
        "country": data.get("country"),
        "handle": data.get("handle"),
    }


@retry(wait=wait_exponential(min=1, max=15), stop=stop_after_attempt(3))
async def lookup_domain_rdap(domain: str) -> Dict:
    """Query RDAP for domain registration info."""
    url = f"https://rdap.org/domain/{domain}"
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
        resp = await client.get(url)
        if resp.status_code == 404:
            return {}
        resp.raise_for_status()
        return resp.json()
