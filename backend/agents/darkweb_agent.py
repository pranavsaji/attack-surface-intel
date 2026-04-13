import hashlib
import logging
from datetime import datetime, timezone

from agents.base_agent import BaseAgent
from config import settings
from database import AsyncSessionLocal
from models import DarkwebAlert, CredentialExposure, AlertSeverity
from services.alert_service import dispatch_alert

logger = logging.getLogger(__name__)

# Categories that require immediate (<15 min) multi-channel alerting
CRITICAL_CATEGORIES = {
    "ADMIN_CREDENTIAL_LEAK",
    "RANSOMWARE_TARGET",
    "IAB_ACCESS_SALE",
    "SENSITIVE_DATA_SALE",
    "EXECUTIVE_TARGETING",
}


class DarkwebAgent(BaseAgent):
    """
    Orchestrates the dark web surveillance cycle following darkweb_surveillance.md:
    paste scrape → ransomware feed → stealer log ingest → Telegram scan →
    GitHub leak scan → keyword match → credential hash compare → alert dispatch
    """

    async def run_cycle(self):
        logger.info("Starting dark web surveillance cycle")
        errors = []

        for step_name, coro in [
            ("paste_sites",    self._check_paste_sites()),
            ("ransomware_feed", self._check_ransomware_feed()),
            ("stealer_logs",   self._check_stealer_logs()),
            ("github_leaks",   self._check_github_leaks()),
            ("hibp",           self._check_hibp()),
        ]:
            try:
                await coro
            except Exception as e:
                logger.error("Dark web step '%s' failed: %s", step_name, e)
                errors.append({"step": step_name, "error": str(e)})

        if errors:
            logger.warning("Dark web cycle completed with %d errors", len(errors))

    async def _check_paste_sites(self):
        from tools.darkweb.paste_monitor import scan_paste_sites
        findings = await scan_paste_sites(keywords=[settings.target_domain, "@morgan.edu"])
        for finding in findings:
            await self._record_alert(
                category="CREDENTIAL_DUMP" if finding.get("has_credentials") else "DATA_EXPOSURE",
                source=finding["source"],
                matched_value=finding.get("url"),
                severity=AlertSeverity.HIGH if finding.get("has_credentials") else AlertSeverity.MEDIUM,
                context=finding.get("snippet"),
                is_credential=finding.get("has_credentials", False),
            )

    async def _check_ransomware_feed(self):
        from tools.darkweb.ransomware_feed import check_ransomware_mentions
        mentions = await check_ransomware_mentions(settings.target_org_name, settings.target_domain)
        for mention in mentions:
            await self._record_alert(
                category="RANSOMWARE_TARGET",
                source=mention["group"],
                matched_value=mention.get("url"),
                severity=AlertSeverity.CRITICAL,
                context=mention.get("description"),
                is_credential=False,
            )

    async def _check_stealer_logs(self):
        from tools.darkweb.stealer_log_ingest import ingest_stealer_logs
        from services.credential_service import process_credential_exposure
        creds = await ingest_stealer_logs(domain=settings.target_domain)
        async with AsyncSessionLocal() as db:
            for cred in creds:
                await process_credential_exposure(db, cred)
                await self._record_alert(
                    category="ADMIN_CREDENTIAL_LEAK" if cred.get("is_admin") else "CREDENTIAL_DUMP",
                    source=cred.get("source", "STEALER_LOG"),
                    matched_value=cred.get("email"),
                    severity=AlertSeverity.CRITICAL if cred.get("is_admin") else AlertSeverity.HIGH,
                    context=f"Credential exposed via {cred.get('malware_family', 'unknown')} stealer",
                    is_credential=True,
                )
            await db.commit()

    async def _check_github_leaks(self):
        from tools.darkweb.github_leak_scanner import scan_github_leaks
        leaks = await scan_github_leaks(domain=settings.target_domain)
        for leak in leaks:
            await self._record_alert(
                category="CREDENTIAL_DUMP",
                source=f"GitHub:{leak.get('repo')}",
                matched_value=leak.get("url"),
                severity=AlertSeverity.HIGH,
                context=leak.get("snippet"),
                is_credential=True,
            )

    async def _check_hibp(self):
        from tools.darkweb.hibp_client import check_domain_breaches
        breaches = await check_domain_breaches(settings.target_domain)
        for breach in breaches:
            await self._record_alert(
                category="BREACH_COMPILATION",
                source=f"HIBP:{breach['Name']}",
                matched_value=settings.target_domain,
                severity=AlertSeverity.HIGH,
                context=f"Domain found in breach '{breach['Name']}' ({breach.get('BreachDate', 'unknown date')})",
                is_credential=True,
            )

    async def _record_alert(
        self,
        category: str,
        source: str,
        matched_value: str,
        severity: AlertSeverity,
        context: str = None,
        is_credential: bool = False,
    ):
        # Dedup by hash of category+source+value
        raw = f"{category}:{source}:{matched_value}"
        content_hash = hashlib.sha256(raw.encode()).hexdigest()

        async with AsyncSessionLocal() as db:
            from sqlalchemy import select
            existing = await db.execute(
                select(DarkwebAlert).where(DarkwebAlert.raw_content_hash == content_hash)
            )
            if existing.scalar_one_or_none():
                return  # Already recorded

            alert = DarkwebAlert(
                category=category,
                source=source,
                raw_content_hash=content_hash,
                matched_entity=settings.target_org_name,
                matched_value=matched_value,
                severity=severity,
                is_credential=is_credential,
                context_snippet=context,
            )
            db.add(alert)
            await db.commit()
            await db.refresh(alert)

        # Dispatch real-time alert for critical categories
        if category in CRITICAL_CATEGORIES or severity == AlertSeverity.CRITICAL:
            await dispatch_alert(
                event_type="darkweb_critical",
                data={
                    "alert_id": alert.id,
                    "category": category,
                    "source": source,
                    "severity": severity.value,
                    "context": context,
                },
                severity="CRITICAL",
            )
            logger.warning("CRITICAL dark web alert: %s from %s", category, source)
