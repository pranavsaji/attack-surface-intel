"""
Domain lookalike / typosquatting detection.
Generates typosquatting variations of the target domain and checks
which ones are registered/resolving (potential phishing infrastructure).
"""
import asyncio
import logging
import re
from typing import List, Dict
import httpx
import dns.asyncresolver
import dns.exception
from tools.ip.whois_rdap import lookup_domain_rdap

logger = logging.getLogger(__name__)


def generate_variations(domain: str) -> List[str]:
    """Generate typosquatting, homograph, and brand-impersonation variations."""
    name, tld = domain.rsplit(".", 1) if "." in domain else (domain, "edu")
    variations = set()

    # Character substitutions
    char_subs = {"o": ["0"], "i": ["1", "l"], "e": ["3"], "a": ["@"], "s": ["5"]}
    for i, c in enumerate(name):
        if c in char_subs:
            for sub in char_subs[c]:
                variations.add(f"{name[:i]}{sub}{name[i+1:]}.{tld}")

    # Adjacent key typos
    qwerty = {"q": "wa", "w": "qes", "e": "wrd", "r": "etf", "t": "ryg",
              "y": "tuh", "u": "yij", "i": "uok", "o": "ipl", "p": "o"}
    for i, c in enumerate(name):
        if c in qwerty:
            for adj in qwerty[c]:
                variations.add(f"{name[:i]}{adj}{name[i+1:]}.{tld}")

    # Additions / prefix / suffix
    additions = ["secure", "portal", "login", "sso", "webmail", "student", "my", "go"]
    for add in additions:
        variations.add(f"{add}{name}.{tld}")
        variations.add(f"{name}{add}.{tld}")
        variations.add(f"{name}-{add}.{tld}")

    # TLD swapping
    for alt_tld in ["com", "org", "net", "us", "info"]:
        if alt_tld != tld:
            variations.add(f"{name}.{alt_tld}")

    # Homoglyphs (basic)
    homoglyphs = {"o": "ο", "a": "а", "e": "е"}  # Cyrillic lookalikes
    for i, c in enumerate(name):
        if c in homoglyphs:
            variations.add(f"{name[:i]}{homoglyphs[c]}{name[i+1:]}.{tld}")

    return list(variations - {domain})


async def find_lookalike_domains(domain: str) -> List[Dict]:
    """
    Generate variations and check which are registered/resolving.
    Returns confirmed lookalike domains with registration metadata.
    """
    variations = generate_variations(domain)
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5

    async def check(candidate: str) -> Dict | None:
        try:
            answers = await resolver.resolve(candidate, "A")
            ip = str(answers[0])
            # Fetch RDAP for registrar info
            try:
                rdap = await lookup_domain_rdap(candidate)
                events = rdap.get("events", [])
                reg_date = next(
                    (e.get("eventDate") for e in events if e.get("eventAction") == "registration"),
                    None,
                )
                registrar = next(
                    (e.get("vcardArray", [[]])[1][0][3] if e.get("vcardArray") else None
                     for e in rdap.get("entities", [])),
                    None,
                )
            except Exception:
                reg_date, registrar = None, None

            return {
                "domain": candidate,
                "ip": ip,
                "resolves": True,
                "registrar": registrar,
                "registered_date": reg_date,
            }
        except Exception:
            return None

    batch_size = 50
    results = []
    for i in range(0, len(variations), batch_size):
        batch = variations[i:i + batch_size]
        batch_results = await asyncio.gather(*[check(v) for v in batch], return_exceptions=True)
        results.extend(r for r in batch_results if isinstance(r, dict))

    logger.info("Lookalike domain scan for %s: %d/%d variations resolve", domain, len(results), len(variations))
    return results
