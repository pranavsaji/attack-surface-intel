"""
DNS enumeration tool.
Performs recursive DNS lookups and integrates with SecurityTrails passive DNS API
to map subdomains to IPs and identify hosting infrastructure.
"""
import asyncio
import logging
from typing import List, Dict

import dns.asyncresolver
import dns.exception
import httpx
from tenacity import retry, stop_after_attempt, wait_exponential

from config import settings

logger = logging.getLogger(__name__)

RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT"]


async def enumerate_dns(domain: str) -> List[Dict]:
    """
    Resolve all standard DNS record types for a domain and its known subdomains.
    Returns a list of record dicts with type, value, ip, domain fields.
    """
    results = []
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 10

    # Resolve the root domain
    results.extend(await _resolve_domain(resolver, domain))

    # Pull subdomains from SecurityTrails if key configured
    if settings.securitytrails_api_key:
        subdomains = await _fetch_securitytrails_subdomains(domain)
        tasks = [_resolve_domain(resolver, sub) for sub in subdomains]
        sub_results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in sub_results:
            if isinstance(r, list):
                results.extend(r)

    logger.info("DNS enum for %s: %d records found", domain, len(results))
    return results


async def _resolve_domain(resolver: dns.asyncresolver.Resolver, domain: str) -> List[Dict]:
    records = []
    for rtype in ["A", "CNAME"]:
        try:
            answers = await resolver.resolve(domain, rtype)
            for rdata in answers:
                val = str(rdata).rstrip(".")
                records.append({
                    "type": "subdomain" if "." in domain.replace(settings.target_domain, "") else "domain",
                    "value": domain,
                    "domain": domain,
                    "ip": val if rtype == "A" else None,
                    "record_type": rtype,
                })
        except (dns.exception.DNSException, Exception):
            pass
    return records


@retry(wait=wait_exponential(min=2, max=20), stop=stop_after_attempt(3))
async def _fetch_securitytrails_subdomains(domain: str) -> List[str]:
    url = f"https://api.securitytrails.com/v1/domain/{domain}/subdomains"
    headers = {"APIKEY": settings.securitytrails_api_key}
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.get(url, headers=headers)
        resp.raise_for_status()
        data = resp.json()
        return [f"{sub}.{domain}" for sub in data.get("subdomains", [])]
