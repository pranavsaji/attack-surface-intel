"""
Paste site monitor.
Scrapes Pastebin and other paste services for credential dumps
and sensitive data matching University keywords.
"""
import hashlib
import logging
import re
from typing import List, Dict
import httpx
from tenacity import retry, stop_after_attempt, wait_exponential

logger = logging.getLogger(__name__)

PASTE_SOURCES = [
    {"name": "pastebin", "url": "https://pastebin.com/api/scraping.php?limit=100", "type": "api"},
    {"name": "ghostbin", "url": "https://ghostbin.com/pastes/recent", "type": "scrape"},
]

CREDENTIAL_PATTERNS = [
    re.compile(r"[\w.+-]+@morgan\.edu", re.IGNORECASE),
    re.compile(r"password[:\s]+\S+", re.IGNORECASE),
    re.compile(r"passwd[:\s]+\S+", re.IGNORECASE),
]


@retry(wait=wait_exponential(min=5, max=60), stop=stop_after_attempt(2))
async def scan_paste_sites(keywords: List[str]) -> List[Dict]:
    """
    Scan paste services for content matching keywords.
    Returns list of findings with source, url, snippet, has_credentials flag.
    """
    findings = []
    async with httpx.AsyncClient(timeout=20.0, follow_redirects=True) as client:
        # Pastebin scraping API (requires pro account for production)
        try:
            resp = await client.get("https://scrape.pastebin.com/api_scraping.php?limit=100")
            if resp.status_code == 200:
                pastes = resp.json()
                for paste in pastes:
                    full_url = paste.get("full_url", "")
                    paste_key = paste.get("key", "")
                    # Fetch content
                    try:
                        content_resp = await client.get(
                            f"https://scrape.pastebin.com/api_scrape_item.php?i={paste_key}",
                            timeout=10.0,
                        )
                        content = content_resp.text
                    except Exception:
                        continue

                    matched_keywords = [kw for kw in keywords if kw.lower() in content.lower()]
                    if matched_keywords:
                        has_creds = any(p.search(content) for p in CREDENTIAL_PATTERNS)
                        findings.append({
                            "source": "pastebin",
                            "url": full_url,
                            "snippet": content[:500],
                            "has_credentials": has_creds,
                            "matched_keywords": matched_keywords,
                            "content_hash": hashlib.sha256(content.encode()).hexdigest(),
                        })
        except Exception as e:
            logger.debug("Pastebin scan error: %s", e)

    logger.info("Paste site scan: %d findings for keywords %s", len(findings), keywords)
    return findings
