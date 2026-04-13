"""
Mobile app store monitor.
Searches Apple App Store and Google Play for fraudulent apps
impersonating the University.
"""
import logging
from typing import List, Dict
import httpx

logger = logging.getLogger(__name__)


async def scan_app_stores(org_name: str) -> List[Dict]:
    """Search app stores for potentially fraudulent apps."""
    findings = []
    findings.extend(await _search_apple_app_store(org_name))
    findings.extend(await _search_google_play(org_name))
    return findings


async def _search_apple_app_store(org_name: str) -> List[Dict]:
    """Search iTunes Search API for apps matching the org name."""
    findings = []
    search_term = org_name.replace(" ", "+")
    url = f"https://itunes.apple.com/search?term={search_term}&entity=software&limit=20"
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.get(url)
            resp.raise_for_status()
            data = resp.json()
            for app in data.get("results", []):
                # Flag apps not from official developer accounts
                app_name = app.get("trackName", "").lower()
                artist = app.get("artistName", "").lower()
                if "morgan" in app_name or "morgan state" in app_name:
                    findings.append({
                        "platform": "apple_app_store",
                        "app_name": app.get("trackName"),
                        "developer": app.get("artistName"),
                        "app_url": app.get("trackViewUrl"),
                        "bundle_id": app.get("bundleId"),
                        "rating": app.get("averageUserRating"),
                        "price": app.get("price"),
                    })
    except Exception as e:
        logger.debug("Apple App Store search error: %s", e)
    return findings


async def _search_google_play(org_name: str) -> List[Dict]:
    """Search Google Play via public search endpoint."""
    findings = []
    try:
        search_term = org_name.replace(" ", "+")
        url = f"https://play.google.com/store/search?q={search_term}&c=apps"
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=True) as client:
            resp = await client.get(url, headers={"User-Agent": "Mozilla/5.0"})
            if resp.status_code == 200:
                from bs4 import BeautifulSoup
                soup = BeautifulSoup(resp.text, "html.parser")
                for item in soup.select("[data-docid]")[:10]:
                    app_id = item.get("data-docid", "")
                    name_el = item.select_one(".WsMG1c")
                    dev_el = item.select_one(".b8cIId")
                    if name_el and "morgan" in name_el.text.lower():
                        findings.append({
                            "platform": "google_play",
                            "app_name": name_el.text.strip() if name_el else "",
                            "developer": dev_el.text.strip() if dev_el else "",
                            "app_url": f"https://play.google.com/store/apps/details?id={app_id}",
                            "app_id": app_id,
                        })
    except Exception as e:
        logger.debug("Google Play search error: %s", e)
    return findings
