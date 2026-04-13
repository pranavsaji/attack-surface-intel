"""
Certificate Transparency log monitor.
Queries crt.sh for SSL/TLS certificates issued to any subdomain of the target domain.
Reveals previously undiscovered subdomains within minutes of cert issuance.
"""
import logging
from typing import Set

import httpx
from tenacity import retry, stop_after_attempt, wait_exponential

logger = logging.getLogger(__name__)

CRT_SH_URL = "https://crt.sh/?q={domain}&output=json"


@retry(wait=wait_exponential(min=2, max=30), stop=stop_after_attempt(3))
async def fetch_ct_subdomains(domain: str) -> Set[str]:
    """
    Query crt.sh Certificate Transparency logs for all certificates
    issued to *.domain and domain itself. Returns a set of unique hostnames.
    """
    url = CRT_SH_URL.format(domain=f"%.{domain}")
    subdomains: Set[str] = set()

    async with httpx.AsyncClient(timeout=30.0, follow_redirects=True) as client:
        resp = await client.get(url)
        resp.raise_for_status()
        entries = resp.json()

    for entry in entries:
        name_value = entry.get("name_value", "")
        # name_value may contain newline-separated SANs
        for name in name_value.splitlines():
            name = name.strip().lower().lstrip("*.")
            if name.endswith(domain) and name not in ("", domain):
                subdomains.add(name)

    logger.info("CT log scan for %s: %d unique subdomains found", domain, len(subdomains))
    return subdomains
