"""
Exposed administrative panel detection.
Checks well-known admin panel paths on discovered assets.
"""
import logging
from typing import List, Dict
import httpx

logger = logging.getLogger(__name__)

ADMIN_PATHS = [
    ("/phpmyadmin", "phpMyAdmin"),
    ("/pma", "phpMyAdmin"),
    ("/phpMyAdmin", "phpMyAdmin"),
    ("/cpanel", "cPanel"),
    ("/whm", "WHM"),
    ("/webmin", "Webmin"),
    ("/admin", "Generic Admin"),
    ("/administrator", "Joomla Admin"),
    ("/wp-admin", "WordPress Admin"),
    ("/wp-login.php", "WordPress Login"),
    ("/user/login", "Drupal Login"),
    ("/_admin", "Generic Admin"),
    ("/console", "Admin Console"),
    ("/manager/html", "Tomcat Manager"),
    ("/solr/admin", "Solr Admin"),
    ("/kibana", "Kibana"),
    ("/grafana", "Grafana"),
    ("/jenkins", "Jenkins"),
    ("/.env", "Exposed .env"),
    ("/server-status", "Apache Status"),
]

TIMEOUT = httpx.Timeout(8.0, connect=4.0)


async def detect_admin_panels(hostname: str) -> List[Dict]:
    """Check for exposed admin panels on HTTP/HTTPS. Returns confirmed findings."""
    findings = []
    for scheme in ("https", "http"):
        base = f"{scheme}://{hostname}"
        async with httpx.AsyncClient(timeout=TIMEOUT, verify=False, follow_redirects=False) as client:
            for path, panel_name in ADMIN_PATHS:
                try:
                    resp = await client.get(f"{base}{path}")
                    if resp.status_code in (200, 401, 403):
                        findings.append({
                            "url": f"{base}{path}",
                            "panel": panel_name,
                            "status_code": resp.status_code,
                            "accessible": resp.status_code == 200,
                        })
                except Exception:
                    continue
        if findings:
            break
    return findings
