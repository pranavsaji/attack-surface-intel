"""
NVD CVE API v2.0 client.
Searches for CVEs matching a product/version and retrieves full CVE details.
"""
import asyncio
import logging
from typing import List, Dict
import httpx
from tenacity import retry, stop_after_attempt, wait_exponential

logger = logging.getLogger(__name__)
NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# NVD free tier: 5 requests per 30 seconds (no API key)
# With API key: 50 requests per 30 seconds
_SEMAPHORE = asyncio.Semaphore(3)


@retry(wait=wait_exponential(min=6, max=60), stop=stop_after_attempt(3))
async def search_cves_for_product(product: str, version: str = None) -> List[Dict]:
    """Search NVD for CVEs affecting a given product and optional version."""
    params = {"keywordSearch": product, "resultsPerPage": 20}
    if version and version != "unknown" and version != "detected":
        params["keywordSearch"] = f"{product} {version}"

    async with _SEMAPHORE:
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.get(NVD_BASE, params=params)
            if resp.status_code == 403:
                logger.warning("NVD rate limit — backing off")
                await asyncio.sleep(32)
                resp = await client.get(NVD_BASE, params=params)
            resp.raise_for_status()
            data = resp.json()

    results = []
    for vuln in data.get("vulnerabilities", []):
        cve = vuln.get("cve", {})
        cve_id = cve.get("id", "")
        metrics = cve.get("metrics", {})

        # Extract CVSS v3.1 score preferentially
        cvss_score = 0.0
        cvss_vector = None
        for metric_key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
            if metric_key in metrics and metrics[metric_key]:
                cvss_data = metrics[metric_key][0].get("cvssData", {})
                cvss_score = float(cvss_data.get("baseScore", 0))
                cvss_vector = cvss_data.get("vectorString")
                break

        description = next(
            (d.get("value") for d in cve.get("descriptions", []) if d.get("lang") == "en"),
            "",
        )

        results.append({
            "cve_id": cve_id,
            "cvss_score": cvss_score,
            "cvss_vector": cvss_vector,
            "description": description[:1000],
            "published": cve.get("published"),
            "last_modified": cve.get("lastModified"),
            "in_kev": False,  # Will be updated by cisa_kev_client
            "has_exploit": False,  # Will be updated by exploitdb_client
        })

    return results


@retry(wait=wait_exponential(min=6, max=60), stop=stop_after_attempt(3))
async def get_cve_by_id(cve_id: str) -> Dict:
    """Fetch full CVE record by ID."""
    async with _SEMAPHORE:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.get(NVD_BASE, params={"cveId": cve_id})
            resp.raise_for_status()
            data = resp.json()
    vulns = data.get("vulnerabilities", [])
    return vulns[0].get("cve", {}) if vulns else {}
