import logging
from datetime import datetime, timezone

from agents.base_agent import BaseAgent
from agents.risk_agent import RiskAgent, RiskFactors
from config import settings
from database import AsyncSessionLocal
from models import Asset, AssetType, CmdbStatus, ScanJob, ScanStatus, ScanType, RiskTier
from services.asset_service import upsert_asset
from services.alert_service import dispatch_alert

logger = logging.getLogger(__name__)
risk_agent = RiskAgent()


class EasmAgent(BaseAgent):
    """
    Orchestrates the full EASM discovery cycle following easm_discovery.md workflow:
    CT log poll → DNS enum → IP attribution → Shodan/Censys →
    cloud enum → web fingerprint → SSL analysis → risk scoring → alert dispatch
    """

    async def run_full_scan(self):
        """Full nightly sweep — all discovery vectors."""
        logger.info("Starting EASM full scan for %s", settings.target_domain)
        async with AsyncSessionLocal() as db:
            job = ScanJob(
                scan_type=ScanType.FULL,
                status=ScanStatus.RUNNING,
                started_at=datetime.now(timezone.utc),
                triggered_by="scheduler",
            )
            db.add(job)
            await db.commit()
            await db.refresh(job)

        assets_found = 0
        errors = []

        try:
            # 1. Certificate Transparency logs
            assets_found += await self._run_ct_logs(job.id)
        except Exception as e:
            logger.error("CT log scan failed: %s", e)
            errors.append({"step": "ct_logs", "error": str(e)})

        try:
            # 2. DNS enumeration + brute-force
            assets_found += await self._run_dns(job.id)
        except Exception as e:
            logger.error("DNS scan failed: %s", e)
            errors.append({"step": "dns", "error": str(e)})

        try:
            # 3. Passive IP intelligence (Shodan/Censys)
            assets_found += await self._run_passive_ip(job.id)
        except Exception as e:
            logger.error("Passive IP scan failed: %s", e)
            errors.append({"step": "passive_ip", "error": str(e)})

        try:
            # 4. Web fingerprinting
            assets_found += await self._run_web_fingerprint(job.id)
        except Exception as e:
            logger.error("Web fingerprint failed: %s", e)
            errors.append({"step": "web_fingerprint", "error": str(e)})

        try:
            # 5. SSL/TLS cert analysis
            assets_found += await self._run_ssl_analysis(job.id)
        except Exception as e:
            logger.error("SSL analysis failed: %s", e)
            errors.append({"step": "ssl", "error": str(e)})

        # 6. Shadow IT detection
        await self._detect_shadow_it()

        # Finalize job
        async with AsyncSessionLocal() as db:
            from sqlalchemy import select
            result = await db.execute(select(ScanJob).where(ScanJob.id == job.id))
            j = result.scalar_one()
            j.status = ScanStatus.COMPLETED if not errors else ScanStatus.FAILED
            j.completed_at = datetime.now(timezone.utc)
            j.assets_found = assets_found
            j.errors = errors
            await db.commit()

        logger.info("EASM full scan complete: %d assets, %d errors", assets_found, len(errors))

    async def run_delta_scan(self):
        """Hourly delta — CT logs and new IP registrations only."""
        logger.info("Starting EASM delta scan")
        try:
            await self._run_ct_logs(None)
        except Exception as e:
            logger.error("Delta CT log scan failed: %s", e)

    async def _run_ct_logs(self, job_id) -> int:
        from tools.dns.ct_log_monitor import fetch_ct_subdomains
        subdomains = await fetch_ct_subdomains(settings.target_domain)
        count = 0
        async with AsyncSessionLocal() as db:
            for sub in subdomains:
                asset_data = {
                    "asset_type": AssetType.SUBDOMAIN,
                    "value": sub,
                    "domain": sub,
                    "discovery_source": "CT_LOG",
                }
                await upsert_asset(db, asset_data)
                count += 1
            await db.commit()
        logger.info("CT log scan found %d subdomains", count)
        return count

    async def _run_dns(self, job_id) -> int:
        from tools.dns.dns_enum import enumerate_dns
        records = await enumerate_dns(settings.target_domain)
        count = 0
        async with AsyncSessionLocal() as db:
            for record in records:
                asset_data = {
                    "asset_type": AssetType.SUBDOMAIN if record.get("type") == "subdomain" else AssetType.IP,
                    "value": record["value"],
                    "domain": record.get("domain"),
                    "ip": record.get("ip"),
                    "discovery_source": "DNS_ENUM",
                }
                await upsert_asset(db, asset_data)
                count += 1
            await db.commit()
        logger.info("DNS enum found %d records", count)
        return count

    async def _run_passive_ip(self, job_id) -> int:
        from tools.ip.shodan_client import query_shodan
        results = await query_shodan(settings.target_domain)
        count = 0
        async with AsyncSessionLocal() as db:
            for item in results:
                # Compute risk for each discovered host
                factors = RiskFactors(
                    max_cvss=item.get("max_cvss", 0.0),
                    exposure_score=risk_agent.exposure_from_ports(item.get("ports", [])),
                )
                score, tier = risk_agent.score_and_tier(factors)

                asset_data = {
                    "asset_type": AssetType.IP,
                    "value": item["ip"],
                    "ip": item["ip"],
                    "domain": item.get("hostname"),
                    "discovery_source": "SHODAN",
                    "open_ports": item.get("ports", []),
                    "tech_stack": item.get("tech_stack", {}),
                    "risk_score": score,
                    "risk_tier": tier,
                }
                saved_asset = await upsert_asset(db, asset_data)
                count += 1

                # Alert on Critical findings immediately
                if tier == RiskTier.CRITICAL:
                    await dispatch_alert(
                        event_type="asset_critical",
                        data={"asset": item["ip"], "score": score, "source": "SHODAN"},
                        severity="CRITICAL",
                    )
            await db.commit()
        return count

    async def _run_web_fingerprint(self, job_id) -> int:
        from tools.web.fingerprint import fingerprint_assets
        from sqlalchemy import select
        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(Asset).where(Asset.discovery_source.in_(["CT_LOG", "DNS_ENUM"]))
            )
            assets = result.scalars().all()

        count = 0
        for asset in assets:
            try:
                fp = await fingerprint_assets(asset.value)
                if fp:
                    async with AsyncSessionLocal() as db:
                        result = await db.execute(
                            select(Asset).where(Asset.id == asset.id)
                        )
                        a = result.scalar_one()
                        a.tech_stack = fp.get("tech_stack", {})
                        a.open_ports = fp.get("open_ports", [])
                        await db.commit()
                    count += 1
            except Exception as e:
                logger.debug("Fingerprint failed for %s: %s", asset.value, e)
        return count

    async def _run_ssl_analysis(self, job_id) -> int:
        from tools.ssl.cert_analyzer import analyze_certificate
        from sqlalchemy import select
        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(Asset).where(Asset.asset_type.in_([AssetType.SUBDOMAIN, AssetType.DOMAIN]))
            )
            assets = result.scalars().all()

        count = 0
        for asset in assets:
            try:
                cert_data = await analyze_certificate(asset.value)
                if cert_data:
                    from services.asset_service import upsert_certificate
                    async with AsyncSessionLocal() as db:
                        await upsert_certificate(db, asset.id, cert_data)
                        await db.commit()
                    count += 1
            except Exception as e:
                logger.debug("SSL analysis failed for %s: %s", asset.value, e)
        return count

    async def _detect_shadow_it(self):
        """Cross-reference discovered assets against authorized CMDB entries."""
        from sqlalchemy import select
        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(Asset).where(Asset.cmdb_status == CmdbStatus.UNKNOWN)
            )
            unknown_assets = result.scalars().all()
            for asset in unknown_assets:
                # Assets discovered via automated scanning that have no owner
                # are flagged as Shadow IT pending manual review
                if not asset.owner_dept:
                    asset.is_shadow_it = True
                    asset.cmdb_status = CmdbStatus.SHADOW_IT
            await db.commit()
            logger.info("Shadow IT detection: flagged %d assets", len(unknown_assets))
