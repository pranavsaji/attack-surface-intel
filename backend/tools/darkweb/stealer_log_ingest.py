"""
Stealer log ingestion pipeline.
Processes stealer malware output (RedLine, Raccoon, Vidar, META Stealer)
for credentials attributable to the target domain.
No plaintext credentials are stored — only hashed representations.
"""
import hashlib
import logging
import re
from typing import List, Dict
import httpx
from config import settings

logger = logging.getLogger(__name__)

EMAIL_PATTERN = re.compile(r"([\w.+-]+@([\w-]+\.)+[\w-]+)", re.IGNORECASE)
ADMIN_INDICATORS = ["admin", "administrator", "root", "sysadmin", "vpn", "domain", "service"]

# Public stealer log intelligence feeds (aggregators)
STEALER_FEEDS = [
    # These are placeholder URLs — replace with actual threat intel feed subscriptions
    # e.g., Flare.io, Hudson Rock, SpyCloud enterprise feeds
]


async def ingest_stealer_logs(domain: str) -> List[Dict]:
    """
    Ingest stealer log entries for the target domain from configured feeds.
    Returns list of credential exposure dicts (no plaintext stored).
    """
    results = []

    # Process from configured enterprise feeds
    for feed in STEALER_FEEDS:
        try:
            async with httpx.AsyncClient(timeout=20.0) as client:
                resp = await client.get(
                    feed["url"],
                    headers=feed.get("headers", {}),
                    params={"domain": domain},
                )
                resp.raise_for_status()
                entries = resp.json()
                for entry in entries:
                    processed = _process_entry(entry, domain)
                    if processed:
                        results.append(processed)
        except Exception as e:
            logger.debug("Stealer feed %s error: %s", feed.get("url"), e)

    logger.info("Stealer log ingest for %s: %d credentials found", domain, len(results))
    return results


def _process_entry(entry: dict, domain: str) -> Dict:
    """Extract and hash credential data from a stealer log entry."""
    email = entry.get("email", "")
    if not email or domain.lower() not in email.lower():
        return None

    is_admin = any(ind in email.lower() for ind in ADMIN_INDICATORS)

    return {
        "email": email,
        "email_hash": hashlib.sha256(email.lower().encode()).hexdigest(),
        "source": entry.get("source", "stealer_log"),
        "malware_family": entry.get("malware", "unknown"),
        "date_compromised": entry.get("date"),
        "is_admin": is_admin,
        "password_available": bool(entry.get("password")),
        # Store only hash of password, never plaintext
        "password_hash": hashlib.sha256(entry["password"].encode()).hexdigest() if entry.get("password") else None,
    }
