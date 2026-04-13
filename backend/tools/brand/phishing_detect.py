"""
Phishing URL detection via PhishTank and VirusTotal.
"""
import logging
from typing import List, Dict
import httpx
from tenacity import retry, stop_after_attempt, wait_exponential
from config import settings

logger = logging.getLogger(__name__)
VT_BASE = "https://www.virustotal.com/api/v3"
PHISHTANK_URL = "https://data.phishtank.com/data/online-valid.json"


@retry(wait=wait_exponential(min=15, max=60), stop=stop_after_attempt(3))
async def check_phishing(domain: str) -> List[Dict]:
    """Check VirusTotal and PhishTank for phishing URLs targeting the domain."""
    findings = []

    # VirusTotal domain report
    if settings.virustotal_api_key:
        async with httpx.AsyncClient(timeout=15.0) as client:
            try:
                resp = await client.get(
                    f"{VT_BASE}/domains/{domain}",
                    headers={"x-apikey": settings.virustotal_api_key},
                )
                if resp.status_code == 200:
                    data = resp.json()
                    stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                    malicious = stats.get("malicious", 0)
                    if malicious > 0:
                        findings.append({
                            "source": "virustotal",
                            "url": f"https://{domain}",
                            "malicious_count": malicious,
                            "total_engines": sum(stats.values()),
                            "threat_type": "domain_reputation",
                        })
            except Exception as e:
                logger.debug("VirusTotal check error: %s", e)

    # PhishTank search (uses public data feed)
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.get(
                PHISHTANK_URL,
                headers={"User-Agent": "phishtank/EASM-CTI-1.0"},
            )
            if resp.status_code == 200:
                entries = resp.json()
                for entry in entries:
                    url = entry.get("url", "")
                    if domain.lower() in url.lower():
                        findings.append({
                            "source": "phishtank",
                            "url": url,
                            "target": entry.get("target"),
                            "verified": entry.get("verified") == "yes",
                            "submission_time": entry.get("submission_time"),
                        })
    except Exception as e:
        logger.debug("PhishTank check error: %s", e)

    return findings
