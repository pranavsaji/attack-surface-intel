import logging
from datetime import datetime, timezone

from agents.base_agent import BaseAgent
from config import settings
from database import AsyncSessionLocal
from models import BrandAlert, AlertSeverity, TakedownStatus
from services.alert_service import dispatch_alert

logger = logging.getLogger(__name__)


class BrandAgent(BaseAgent):
    """
    Orchestrates brand/fraud monitoring following brand_monitoring.md:
    dnstwist → RDAP lookup → VirusTotal scan → social search →
    app store search → alert generation → takedown trigger if Critical
    """

    async def run_cycle(self):
        logger.info("Starting brand monitoring cycle")
        for step_name, coro in [
            ("lookalike_domains", self._check_lookalike_domains()),
            ("phishing_urls",     self._check_phishing_urls()),
            ("social_media",      self._check_social_media()),
            ("app_stores",        self._check_app_stores()),
        ]:
            try:
                await coro
            except Exception as e:
                logger.error("Brand step '%s' failed: %s", step_name, e)

    async def _check_lookalike_domains(self):
        from tools.brand.domain_lookalike import find_lookalike_domains
        domains = await find_lookalike_domains(settings.target_domain)
        for d in domains:
            severity = AlertSeverity.CRITICAL if d.get("resolves") else AlertSeverity.MEDIUM
            await self._record_brand_alert(
                alert_type="LOOKALIKE_DOMAIN",
                lookalike_domain=d["domain"],
                registrar=d.get("registrar"),
                registered_date=d.get("registered_date"),
                ip_address=d.get("ip"),
                evidence=d,
                severity=severity,
            )

    async def _check_phishing_urls(self):
        from tools.brand.phishing_detect import check_phishing
        findings = await check_phishing(settings.target_domain)
        for f in findings:
            await self._record_brand_alert(
                alert_type="PHISHING_SITE",
                lookalike_domain=f.get("url"),
                evidence=f,
                severity=AlertSeverity.CRITICAL,
            )

    async def _check_social_media(self):
        from tools.brand.social_media_monitor import scan_social_media
        findings = await scan_social_media(settings.target_org_name)
        for f in findings:
            await self._record_brand_alert(
                alert_type="SOCIAL_IMPERSONATION",
                lookalike_domain=f.get("profile_url"),
                evidence=f,
                severity=AlertSeverity.HIGH,
            )

    async def _check_app_stores(self):
        from tools.brand.app_store_monitor import scan_app_stores
        findings = await scan_app_stores(settings.target_org_name)
        for f in findings:
            await self._record_brand_alert(
                alert_type="FRAUDULENT_APP",
                lookalike_domain=f.get("app_url"),
                evidence=f,
                severity=AlertSeverity.HIGH,
            )

    async def _record_brand_alert(
        self,
        alert_type: str,
        severity: AlertSeverity,
        lookalike_domain: str = None,
        registrar: str = None,
        registered_date=None,
        ip_address: str = None,
        evidence: dict = None,
    ):
        async with AsyncSessionLocal() as db:
            from sqlalchemy import select
            # Dedup on alert_type + lookalike_domain
            if lookalike_domain:
                existing = await db.execute(
                    select(BrandAlert).where(
                        BrandAlert.alert_type == alert_type,
                        BrandAlert.lookalike_domain == lookalike_domain,
                        BrandAlert.resolved_at.is_(None),
                    )
                )
                if existing.scalar_one_or_none():
                    return

            alert = BrandAlert(
                alert_type=alert_type,
                lookalike_domain=lookalike_domain,
                registrar=registrar,
                registered_date=registered_date,
                ip_address=ip_address,
                evidence=evidence,
                severity=severity,
                takedown_status=TakedownStatus.PENDING,
            )
            db.add(alert)
            await db.commit()
            await db.refresh(alert)

        if severity == AlertSeverity.CRITICAL:
            await dispatch_alert(
                event_type="brand_critical",
                data={
                    "alert_id": alert.id,
                    "type": alert_type,
                    "domain": lookalike_domain,
                    "severity": severity.value,
                },
                severity="CRITICAL",
            )
