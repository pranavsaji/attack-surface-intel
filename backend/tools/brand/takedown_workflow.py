"""
Takedown workflow tool.
Automates evidence collection and abuse report generation for
lookalike domains, phishing sites, and fraudulent social accounts.
"""
import logging
from datetime import datetime, timezone
from typing import Dict
from database import AsyncSessionLocal
from models import BrandAlert, TakedownStatus

logger = logging.getLogger(__name__)

ABUSE_REPORT_TEMPLATE = """
Subject: Phishing/Brand Abuse Report — {domain}

Dear Abuse Team,

We are writing to report a domain/resource that is impersonating {org_name},
a legitimate higher education institution.

INFRINGING RESOURCE: {infringing_url}
LEGITIMATE DOMAIN: {legitimate_domain}
TYPE OF ABUSE: {abuse_type}
DATE DISCOVERED: {discovery_date}
EVIDENCE: {evidence_summary}

This resource is being used to deceive students, faculty, and staff of {org_name}.
We request immediate suspension/takedown of this resource.

Contact: security@{contact_domain}
"""


async def initiate_takedown(alert_id: int) -> Dict:
    """
    Build abuse report for a brand alert and mark as submitted.
    Returns the generated report details.
    """
    from sqlalchemy import select
    async with AsyncSessionLocal() as db:
        result = await db.execute(select(BrandAlert).where(BrandAlert.id == alert_id))
        alert = result.scalar_one_or_none()
        if not alert:
            return {"error": "Alert not found"}

        from config import settings
        report = ABUSE_REPORT_TEMPLATE.format(
            domain=alert.lookalike_domain or "unknown",
            org_name=settings.target_org_name,
            infringing_url=alert.lookalike_domain or alert.evidence.get("url", "unknown") if alert.evidence else "unknown",
            legitimate_domain=settings.target_domain,
            abuse_type=alert.alert_type,
            discovery_date=alert.created_at.strftime("%Y-%m-%d") if alert.created_at else "unknown",
            evidence_summary=str(alert.evidence or {})[:300],
            contact_domain=settings.target_domain,
        )

        alert.takedown_status = TakedownStatus.SUBMITTED
        alert.abuse_report_sent = True
        alert.abuse_report_sent_at = datetime.now(timezone.utc)

        # Store report in evidence
        if not alert.evidence:
            alert.evidence = {}
        alert.evidence["abuse_report"] = report
        alert.evidence["submitted_at"] = datetime.now(timezone.utc).isoformat()

        await db.commit()
        logger.info("Takedown initiated for alert %d: %s", alert_id, alert.lookalike_domain)

    return {
        "alert_id": alert_id,
        "domain": alert.lookalike_domain,
        "status": TakedownStatus.SUBMITTED.value,
        "report": report,
    }
