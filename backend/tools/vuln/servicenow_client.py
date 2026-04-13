"""
ServiceNow ITSM integration.
Creates remediation tickets for vulnerabilities via the ServiceNow REST API.
"""
import logging
from typing import Dict
import httpx
from tenacity import retry, stop_after_attempt, wait_exponential
from config import settings

logger = logging.getLogger(__name__)


def _snow_url(path: str) -> str:
    return f"https://{settings.servicenow_instance}.service-now.com/api/now/table/{path}"


@retry(wait=wait_exponential(min=2, max=30), stop=stop_after_attempt(3))
async def create_incident(
    short_description: str,
    description: str,
    urgency: int = 2,
    impact: int = 2,
    category: str = "Security",
    assignment_group: str = "Information Security",
) -> Dict:
    """
    Create a ServiceNow incident ticket.
    urgency/impact: 1=High, 2=Medium, 3=Low
    Returns the created ticket sys_id and number.
    """
    if not settings.servicenow_instance:
        logger.warning("ServiceNow not configured — ticket creation skipped")
        return {"sys_id": None, "number": None, "skipped": True}

    payload = {
        "short_description": short_description[:160],
        "description": description[:4000],
        "urgency": str(urgency),
        "impact": str(impact),
        "category": category,
        "assignment_group": assignment_group,
        "caller_id": "EASM-CTI-Platform",
    }
    auth = (settings.servicenow_username, settings.servicenow_password)
    headers = {"Content-Type": "application/json", "Accept": "application/json"}

    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.post(
            _snow_url("incident"),
            json=payload,
            auth=auth,
            headers=headers,
        )
        resp.raise_for_status()
        result = resp.json().get("result", {})

    logger.info("ServiceNow ticket created: %s", result.get("number"))
    return {"sys_id": result.get("sys_id"), "number": result.get("number")}


def cvss_to_urgency(cvss: float) -> int:
    """Map CVSS score to ServiceNow urgency (1=High, 2=Medium, 3=Low)."""
    if cvss >= 9.0:
        return 1
    elif cvss >= 7.0:
        return 2
    return 3
