"""
Web application and service fingerprinting.
Identifies technology stacks via HTTP header analysis, favicon hashing,
JS library detection, and response body patterns.
"""
import hashlib
import logging
import re
from typing import Dict, Optional

import httpx

logger = logging.getLogger(__name__)

# Signatures: pattern → (technology, version_group_index_or_None)
HEADER_SIGNATURES = {
    "X-Powered-By": {
        r"PHP/(\S+)": ("PHP", 1),
        r"ASP\.NET": ("ASP.NET", None),
        r"Express": ("Express.js", None),
    },
    "Server": {
        r"Apache/(\S+)": ("Apache", 1),
        r"nginx/(\S+)": ("nginx", 1),
        r"Microsoft-IIS/(\S+)": ("IIS", 1),
        r"Tomcat/(\S+)": ("Tomcat", 1),
    },
    "X-Generator": {
        r"Drupal (\S+)": ("Drupal", 1),
        r"WordPress (\S+)": ("WordPress", 1),
    },
}

BODY_SIGNATURES = [
    (r"wp-content|wp-includes", "WordPress", None),
    (r'<meta name="generator" content="Drupal (\S+)"', "Drupal", 1),
    (r"Blackboard Learn", "Blackboard", None),
    (r"Banner by Ellucian|BannerXE", "Banner/Ellucian", None),
    (r"PeopleSoft", "PeopleSoft", None),
    (r"Anthology|Blackboard Anthology", "Anthology", None),
    (r"jquery[/-](\d+\.\d+\.\d+)", "jQuery", 1),
    (r"bootstrap[/-](\d+\.\d+)", "Bootstrap", 1),
    (r"react(?:\.production\.min)?\.js", "React", None),
    (r"angular(?:\.min)?\.js", "Angular", None),
    (r"phpMyAdmin", "phpMyAdmin", None),
    (r"cPanel", "cPanel", None),
    (r"Webmin", "Webmin", None),
]

TIMEOUT = httpx.Timeout(10.0, connect=5.0)


async def fingerprint_assets(hostname: str) -> Optional[Dict]:
    """
    Attempt HTTP/HTTPS connection to hostname and extract technology fingerprints.
    Returns dict with tech_stack and open_ports, or None if unreachable.
    """
    tech_stack = {}
    open_ports = []

    for scheme, port in [("https", 443), ("http", 80)]:
        url = f"{scheme}://{hostname}"
        try:
            async with httpx.AsyncClient(
                timeout=TIMEOUT,
                verify=False,
                follow_redirects=True,
            ) as client:
                resp = await client.get(url)

            open_ports.append({"port": port, "service": scheme.upper()})

            # Header-based fingerprinting
            for header, patterns in HEADER_SIGNATURES.items():
                value = resp.headers.get(header, "")
                if value:
                    for pattern, (tech, group) in patterns.items():
                        m = re.search(pattern, value, re.IGNORECASE)
                        if m:
                            version = m.group(group) if group else "detected"
                            tech_stack[tech] = version

            # Body-based fingerprinting
            body = resp.text[:50000]
            for pattern, tech, group in BODY_SIGNATURES:
                m = re.search(pattern, body, re.IGNORECASE)
                if m:
                    version = m.group(group) if group and m.lastindex else "detected"
                    tech_stack.setdefault(tech, version)

            break  # Successfully connected on this scheme
        except Exception:
            continue

    if not open_ports:
        return None

    return {"tech_stack": tech_stack, "open_ports": open_ports}
