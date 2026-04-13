import logging
from datetime import datetime, timezone

from agents.base_agent import BaseAgent
from config import settings
from database import AsyncSessionLocal
from models import Asset, Vulnerability, VulnStatus, AlertSeverity
from services.alert_service import dispatch_alert

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are a cybersecurity expert specializing in vulnerability remediation for higher education institutions.
Given a CVE and the affected system context, produce a concise, actionable remediation playbook.
Structure your response with: Summary, Affected Versions, Remediation Steps (numbered), Verification, and References.
Tailor advice to the university IT environment (Banner/Ellucian, PeopleSoft, Blackboard, Windows AD, Linux).
Be specific — avoid generic advice."""


class VulnAgent(BaseAgent):
    """
    Correlates discovered asset tech stacks against NVD/KEV feeds and
    generates AI-powered remediation playbooks via Claude.
    Follows vuln_intelligence.md workflow.
    """

    async def refresh_feeds(self):
        """Pull latest CVE/KEV data and correlate against all assets."""
        logger.info("Refreshing vulnerability feeds")
        try:
            await self._update_cisa_kev()
        except Exception as e:
            logger.error("CISA KEV update failed: %s", e)

        try:
            await self._correlate_assets()
        except Exception as e:
            logger.error("Asset CVE correlation failed: %s", e)

    async def _update_cisa_kev(self):
        from tools.vuln.cisa_kev_client import fetch_kev_catalog
        kev_ids = await fetch_kev_catalog()
        async with AsyncSessionLocal() as db:
            from sqlalchemy import select
            for cve_id in kev_ids:
                result = await db.execute(
                    select(Vulnerability).where(Vulnerability.cve_id == cve_id)
                )
                for vuln in result.scalars().all():
                    vuln.in_cisa_kev = True
            await db.commit()
        logger.info("Updated CISA KEV status for %d CVEs", len(kev_ids))

    async def _correlate_assets(self):
        from tools.vuln.nvd_client import search_cves_for_product
        from sqlalchemy import select

        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(Asset).where(Asset.tech_stack.isnot(None))
            )
            assets = result.scalars().all()

        for asset in assets:
            if not asset.tech_stack:
                continue
            for product, version in asset.tech_stack.items():
                try:
                    cves = await search_cves_for_product(product, str(version))
                    for cve in cves:
                        await self._record_vuln(asset.id, cve)
                except Exception as e:
                    logger.debug("CVE lookup failed for %s %s: %s", product, version, e)

    async def _record_vuln(self, asset_id: int, cve: dict):
        async with AsyncSessionLocal() as db:
            from sqlalchemy import select
            existing = await db.execute(
                select(Vulnerability).where(
                    Vulnerability.asset_id == asset_id,
                    Vulnerability.cve_id == cve["cve_id"],
                )
            )
            if existing.scalar_one_or_none():
                return

            cvss = cve.get("cvss_score", 0.0)
            severity = self._cvss_to_severity(cvss)

            vuln = Vulnerability(
                asset_id=asset_id,
                cve_id=cve["cve_id"],
                cvss_score=cvss,
                cvss_vector=cve.get("cvss_vector"),
                severity=severity,
                description=cve.get("description"),
                in_cisa_kev=cve.get("in_kev", False),
                exploit_available=cve.get("has_exploit", False),
            )
            db.add(vuln)
            await db.commit()
            await db.refresh(vuln)

        # Generate AI remediation for High/Critical
        if cvss >= 7.0:
            await self.generate_remediation(vuln.id)

        if cvss >= 9.0 or cve.get("in_kev"):
            await dispatch_alert(
                event_type="vuln_critical",
                data={"cve_id": cve["cve_id"], "cvss": cvss, "asset_id": asset_id},
                severity="CRITICAL",
            )

    async def generate_remediation(self, vuln_id: int) -> str:
        """Generate and persist AI remediation playbook for a vulnerability."""
        from sqlalchemy import select
        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(Vulnerability).where(Vulnerability.id == vuln_id)
            )
            vuln = result.scalar_one_or_none()
            if not vuln:
                return ""

            # Get asset context
            asset_result = await db.execute(
                select(Asset).where(Asset.id == vuln.asset_id)
            )
            asset = asset_result.scalar_one_or_none()
            asset_context = f"Asset: {asset.value}, Tech stack: {asset.tech_stack}" if asset else "Unknown asset"

            prompt = (
                f"CVE ID: {vuln.cve_id}\n"
                f"CVSS Score: {vuln.cvss_score} ({vuln.severity})\n"
                f"CVSS Vector: {vuln.cvss_vector or 'N/A'}\n"
                f"Description: {vuln.description or 'No description available'}\n"
                f"In CISA KEV: {vuln.in_cisa_kev}\n"
                f"Exploit Available: {vuln.exploit_available}\n"
                f"{asset_context}\n\n"
                f"Organization: {settings.target_org_name}\n"
                "Generate a remediation playbook for this vulnerability."
            )

            try:
                remediation = await self.ask_claude(system=SYSTEM_PROMPT, user_message=prompt)
                vuln.ai_remediation = remediation
                await db.commit()

                # Index in ChromaDB for RAG
                self.index_document(
                    collection_name="vulnerabilities",
                    doc_id=f"vuln_{vuln_id}",
                    content=f"{vuln.cve_id}: {vuln.description}\nRemediation: {remediation}",
                    metadata={"cve_id": vuln.cve_id, "cvss": str(vuln.cvss_score)},
                )
                return remediation
            except Exception as e:
                logger.error("AI remediation generation failed for %s: %s", vuln.cve_id, e)
                return ""

    @staticmethod
    def _cvss_to_severity(cvss: float) -> AlertSeverity:
        if cvss >= 9.0:
            return AlertSeverity.CRITICAL
        elif cvss >= 7.0:
            return AlertSeverity.HIGH
        elif cvss >= 4.0:
            return AlertSeverity.MEDIUM
        return AlertSeverity.LOW
