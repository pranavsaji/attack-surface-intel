import logging
from datetime import datetime, timedelta, timezone

from agents.base_agent import BaseAgent
from config import settings
from database import AsyncSessionLocal
from models import Report, ReportType, Asset, Vulnerability, DarkwebAlert, BrandAlert, RiskTier, AlertSeverity

logger = logging.getLogger(__name__)

EXECUTIVE_SYSTEM = """You are a Chief Information Security Officer writing an executive security briefing for a university president and board of regents.
Use clear, non-technical language. Lead with risk and business impact. Be concise — executives read these in under 5 minutes.
Structure: Executive Summary (3 bullets), Key Risks This Period, Positive Actions Taken, Recommended Decisions Needed.
Do not use jargon. Translate technical findings into institutional risk terms."""

ANALYST_SYSTEM = """You are a senior security analyst writing a detailed threat intelligence digest for the security operations team.
Be precise and technical. Include CVE IDs, CVSS scores, affected systems, and specific remediation steps.
Structure: Threat Summary, New Critical/High Assets, Vulnerability Highlights, Dark Web Activity, Brand Threats, Action Items."""


class ReportAgent(BaseAgent):
    """
    Generates weekly digests, monthly executive briefs, and 90-day Shadow IT reports.
    Uses Claude for narrative generation and WeasyPrint for PDF rendering.
    Follows report_generation.md workflow.
    """

    async def weekly_digest(self):
        logger.info("Generating weekly security digest")
        now = datetime.now(timezone.utc)
        period_start = now - timedelta(days=7)
        data = await self._collect_period_data(period_start, now)
        await self._generate_report(ReportType.WEEKLY, data, period_start, now, ANALYST_SYSTEM)

    async def monthly_brief(self):
        logger.info("Generating monthly executive brief")
        now = datetime.now(timezone.utc)
        period_start = now - timedelta(days=30)
        data = await self._collect_period_data(period_start, now)
        await self._generate_report(ReportType.MONTHLY, data, period_start, now, EXECUTIVE_SYSTEM)

    async def generate_on_demand(self, report_type: ReportType, period_days: int = 30) -> int:
        now = datetime.now(timezone.utc)
        period_start = now - timedelta(days=period_days)
        data = await self._collect_period_data(period_start, now)
        system = EXECUTIVE_SYSTEM if report_type == ReportType.MONTHLY else ANALYST_SYSTEM
        return await self._generate_report(report_type, data, period_start, now, system)

    async def _collect_period_data(self, period_start: datetime, period_end: datetime) -> dict:
        from sqlalchemy import select, func
        async with AsyncSessionLocal() as db:
            # Asset counts by tier
            asset_counts = {}
            for tier in RiskTier:
                r = await db.execute(
                    select(func.count(Asset.id)).where(Asset.risk_tier == tier)
                )
                asset_counts[tier.value] = r.scalar()

            # Shadow IT stats
            shadow_total = (await db.execute(
                select(func.count(Asset.id)).where(Asset.is_shadow_it == True)
            )).scalar()
            shadow_remediated = (await db.execute(
                select(func.count(Asset.id)).where(
                    Asset.is_shadow_it == True,
                    Asset.cmdb_status == "AUTHORIZED",
                )
            )).scalar()

            # New dark web alerts this period
            dw_critical = (await db.execute(
                select(func.count(DarkwebAlert.id)).where(
                    DarkwebAlert.created_at >= period_start,
                    DarkwebAlert.severity == AlertSeverity.CRITICAL,
                )
            )).scalar()
            dw_total = (await db.execute(
                select(func.count(DarkwebAlert.id)).where(
                    DarkwebAlert.created_at >= period_start
                )
            )).scalar()

            # Credential exposures
            from models import CredentialExposure
            cred_count = (await db.execute(
                select(func.count(CredentialExposure.id)).where(
                    CredentialExposure.created_at >= period_start
                )
            )).scalar()

            # Top CVEs
            top_vulns = (await db.execute(
                select(Vulnerability).where(
                    Vulnerability.detected_at >= period_start,
                    Vulnerability.cvss_score >= 7.0,
                ).order_by(Vulnerability.cvss_score.desc()).limit(10)
            )).scalars().all()

            # Brand alerts
            brand_count = (await db.execute(
                select(func.count(BrandAlert.id)).where(
                    BrandAlert.created_at >= period_start
                )
            )).scalar()

            shadow_rate = (shadow_remediated / shadow_total * 100) if shadow_total else 0

        return {
            "period_start": period_start.isoformat(),
            "period_end": period_end.isoformat(),
            "asset_counts": asset_counts,
            "total_assets": sum(asset_counts.values()),
            "shadow_it_total": shadow_total,
            "shadow_it_remediated": shadow_remediated,
            "shadow_it_rate": round(shadow_rate, 1),
            "darkweb_alerts_total": dw_total,
            "darkweb_alerts_critical": dw_critical,
            "credential_exposures": cred_count,
            "brand_alerts": brand_count,
            "top_vulns": [
                {
                    "cve_id": v.cve_id,
                    "cvss": v.cvss_score,
                    "in_kev": v.in_cisa_kev,
                    "status": v.status.value,
                }
                for v in top_vulns
            ],
        }

    async def _generate_report(
        self,
        report_type: ReportType,
        data: dict,
        period_start: datetime,
        period_end: datetime,
        system_prompt: str,
    ) -> int:
        from tools.reporting.pdf_generator import generate_pdf
        from tools.reporting.email_sender import send_report_email

        # Build Claude prompt from data
        prompt = (
            f"Organization: {settings.target_org_name}\n"
            f"Report Period: {data['period_start']} to {data['period_end']}\n\n"
            f"KEY METRICS:\n"
            f"- Total assets monitored: {data['total_assets']}\n"
            f"- Critical risk assets: {data['asset_counts'].get('CRITICAL', 0)}\n"
            f"- High risk assets: {data['asset_counts'].get('HIGH', 0)}\n"
            f"- Shadow IT identified: {data['shadow_it_total']} ({data['shadow_it_rate']}% remediated)\n"
            f"- Dark web alerts (total/critical): {data['darkweb_alerts_total']}/{data['darkweb_alerts_critical']}\n"
            f"- Credential exposures: {data['credential_exposures']}\n"
            f"- Brand/fraud alerts: {data['brand_alerts']}\n"
            f"- High/Critical CVEs detected: {len(data['top_vulns'])}\n\n"
            f"TOP VULNERABILITIES:\n"
            + "\n".join(
                f"  - {v['cve_id']} (CVSS {v['cvss']}, KEV: {v['in_kev']}, Status: {v['status']})"
                for v in data["top_vulns"]
            )
            + "\n\nGenerate the security report."
        )

        narrative = await self.ask_claude(system=system_prompt, user_message=prompt)

        # Build PDF
        title = f"{settings.target_org_name} — {report_type.value.title()} Security Report"
        pdf_path = await generate_pdf(
            title=title,
            narrative=narrative,
            data=data,
            report_type=report_type.value,
        )

        # Persist report record
        async with AsyncSessionLocal() as db:
            report = Report(
                report_type=report_type,
                title=title,
                period_start=period_start,
                period_end=period_end,
                generated_by="scheduler",
                pdf_path=pdf_path,
                shadow_it_remediation_rate=data["shadow_it_rate"],
                summary_data=data,
            )
            db.add(report)
            await db.commit()
            await db.refresh(report)

        # Email to recipients
        await send_report_email(
            subject=title,
            body=narrative[:2000] + "\n\n[Full PDF attached]",
            pdf_path=pdf_path,
        )

        logger.info("Report generated: %s → %s", report_type.value, pdf_path)
        return report.id
