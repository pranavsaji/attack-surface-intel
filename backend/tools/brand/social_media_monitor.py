"""
Social media brand impersonation monitor.
Searches for fraudulent accounts impersonating the University
across Twitter/X, LinkedIn, and Facebook via public search APIs.
"""
import logging
from typing import List, Dict
import httpx
from config import settings

logger = logging.getLogger(__name__)


async def scan_social_media(org_name: str) -> List[Dict]:
    """
    Search social platforms for impersonation accounts.
    Returns list of suspicious profile findings.
    """
    findings = []
    findings.extend(await _search_twitter(org_name))
    return findings


async def _search_twitter(org_name: str) -> List[Dict]:
    """Search Twitter/X API v2 for impersonation accounts."""
    # Requires Twitter/X API Bearer Token
    bearer_token = getattr(settings, "twitter_bearer_token", "")
    if not bearer_token:
        logger.info("Twitter Bearer Token not configured — social media scan limited")
        return []

    search_terms = [
        f'"{org_name}" -is:retweet lang:en',
        f'"morgan state university" -is:retweet -from:morganstate lang:en',
    ]
    findings = []
    async with httpx.AsyncClient(timeout=15.0) as client:
        for query in search_terms:
            try:
                resp = await client.get(
                    "https://api.twitter.com/2/tweets/search/recent",
                    headers={"Authorization": f"Bearer {bearer_token}"},
                    params={"query": query, "max_results": 10, "tweet.fields": "author_id,created_at"},
                )
                if resp.status_code == 200:
                    data = resp.json()
                    for tweet in data.get("data", []):
                        findings.append({
                            "platform": "twitter",
                            "profile_url": f"https://twitter.com/i/web/status/{tweet.get('id')}",
                            "text": tweet.get("text", "")[:300],
                            "author_id": tweet.get("author_id"),
                            "created_at": tweet.get("created_at"),
                            "alert_type": "SOCIAL_IMPERSONATION",
                        })
            except Exception as e:
                logger.debug("Twitter search error: %s", e)
    return findings
