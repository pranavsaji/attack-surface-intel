"""
DNS brute-force subdomain discovery.
Uses a wordlist of common subdomain prefixes to discover unlisted assets.
Runs async DNS resolution in batches for speed.
"""
import asyncio
import logging
import os
from pathlib import Path
from typing import Set

import dns.asyncresolver
import dns.exception

logger = logging.getLogger(__name__)

# Built-in starter wordlist — replace with 10M wordlist file in production
BUILTIN_WORDLIST = [
    "www", "mail", "smtp", "pop", "imap", "ftp", "vpn", "remote", "portal",
    "api", "dev", "staging", "test", "uat", "prod", "app", "apps", "admin",
    "webmail", "autodiscover", "exchange", "owa", "lync", "sip", "voip",
    "wiki", "confluence", "jira", "gitlab", "github", "git", "svn", "jenkins",
    "ci", "cd", "build", "deploy", "monitor", "metrics", "grafana", "kibana",
    "elastic", "search", "db", "database", "mysql", "postgres", "sql", "redis",
    "cache", "cdn", "static", "assets", "media", "files", "upload", "storage",
    "backup", "archive", "logs", "logging", "syslog", "splunk",
    # Higher-ed specific
    "banner", "sis", "erp", "lms", "blackboard", "canvas", "moodle",
    "library", "catalog", "eresources", "research", "grants", "hrms",
    "payroll", "finance", "banner9", "student", "alumni", "admissions",
    "registrar", "financial-aid", "housing", "dining", "athletics",
    "webex", "zoom", "sharepoint", "teams", "onedrive", "office365",
    "azure", "aws", "gcp", "cloud",
]

WORDLIST_PATH = Path(__file__).parent / "wordlist.txt"
BATCH_SIZE = 100


async def brute_force_subdomains(domain: str, wordlist_path: str = None) -> Set[str]:
    """
    Resolve wordlist prefixes against domain concurrently.
    Returns set of confirmed live subdomains.
    """
    words = _load_wordlist(wordlist_path)
    candidates = [f"{word}.{domain}" for word in words]

    found: Set[str] = set()
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5

    for i in range(0, len(candidates), BATCH_SIZE):
        batch = candidates[i:i + BATCH_SIZE]
        results = await asyncio.gather(
            *[_check_subdomain(resolver, sub) for sub in batch],
            return_exceptions=True,
        )
        for sub, result in zip(batch, results):
            if result is True:
                found.add(sub)

    logger.info("DNS brute-force for %s: %d/%d resolved", domain, len(found), len(candidates))
    return found


async def _check_subdomain(resolver: dns.asyncresolver.Resolver, subdomain: str) -> bool:
    try:
        await resolver.resolve(subdomain, "A")
        return True
    except Exception:
        return False


def _load_wordlist(path: str = None) -> list:
    if path and os.path.exists(path):
        with open(path) as f:
            return [line.strip() for line in f if line.strip()]
    if WORDLIST_PATH.exists():
        with open(WORDLIST_PATH) as f:
            return [line.strip() for line in f if line.strip()]
    return BUILTIN_WORDLIST
