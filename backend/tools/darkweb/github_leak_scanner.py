"""
GitHub leak scanner.
Searches GitHub public repos for accidentally committed credentials,
API keys, and sensitive data referencing the target domain.
"""
import logging
from typing import List, Dict
import httpx
from tenacity import retry, stop_after_attempt, wait_exponential
from config import settings

logger = logging.getLogger(__name__)
GITHUB_SEARCH_URL = "https://api.github.com/search/code"

LEAK_QUERIES = [
    '"{domain}" password',
    '"{domain}" api_key',
    '"{domain}" secret',
    '"{domain}" token',
    '"{domain}" credentials',
    '"@{domain}"',
]


@retry(wait=wait_exponential(min=10, max=60), stop=stop_after_attempt(3))
async def scan_github_leaks(domain: str) -> List[Dict]:
    """
    Search GitHub code for leaks referencing the target domain.
    Requires GITHUB_TOKEN for higher rate limits (10 req/min authenticated).
    """
    if not settings.github_token:
        logger.warning("GITHUB_TOKEN not set — GitHub leak scan skipped")
        return []

    headers = {
        "Authorization": f"Bearer {settings.github_token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    findings = []

    async with httpx.AsyncClient(timeout=20.0) as client:
        for query_template in LEAK_QUERIES[:3]:  # Limit to 3 queries to respect rate limits
            query = query_template.format(domain=domain)
            try:
                resp = await client.get(
                    GITHUB_SEARCH_URL,
                    headers=headers,
                    params={"q": query, "per_page": 10},
                )
                if resp.status_code == 403:
                    logger.warning("GitHub rate limit hit")
                    break
                resp.raise_for_status()
                data = resp.json()

                for item in data.get("items", []):
                    findings.append({
                        "repo": item.get("repository", {}).get("full_name"),
                        "url": item.get("html_url"),
                        "path": item.get("path"),
                        "snippet": str(item.get("text_matches", [{}])[0].get("fragment", ""))[:300],
                    })
            except Exception as e:
                logger.debug("GitHub search error for query '%s': %s", query, e)

    logger.info("GitHub leak scan for %s: %d potential leaks", domain, len(findings))
    return findings
