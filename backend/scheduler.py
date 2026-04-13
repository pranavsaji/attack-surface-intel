import logging
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger

logger = logging.getLogger(__name__)
scheduler = AsyncIOScheduler()


def start_scheduler():
    try:
        from agents.easm_agent import EasmAgent
        from agents.darkweb_agent import DarkwebAgent
        from agents.brand_agent import BrandAgent
        from agents.vuln_agent import VulnAgent
        from agents.report_agent import ReportAgent
        from tools.ssl.cert_analyzer import check_certificate_expiry
    except Exception as e:
        logger.warning("Scheduler agents unavailable (%s) — skipping scheduled jobs", e)
        scheduler.start()
        return

    easm = EasmAgent()
    darkweb = DarkwebAgent()
    brand = BrandAgent()
    vuln = VulnAgent()
    report = ReportAgent()

    # EASM: nightly full scan at 02:00
    scheduler.add_job(
        easm.run_full_scan,
        CronTrigger(hour=2, minute=0),
        id="easm_full",
        name="EASM Full Scan",
        replace_existing=True,
        misfire_grace_time=3600,
    )

    # EASM: hourly delta (CT logs + new IPs)
    scheduler.add_job(
        easm.run_delta_scan,
        IntervalTrigger(minutes=60),
        id="easm_delta",
        name="EASM Delta Scan",
        replace_existing=True,
        misfire_grace_time=300,
    )

    # Dark web: every 15 minutes
    scheduler.add_job(
        darkweb.run_cycle,
        IntervalTrigger(minutes=15),
        id="darkweb_cycle",
        name="Dark Web Surveillance",
        replace_existing=True,
        misfire_grace_time=300,
    )

    # Brand: every hour
    scheduler.add_job(
        brand.run_cycle,
        IntervalTrigger(minutes=60),
        id="brand_cycle",
        name="Brand Monitoring",
        replace_existing=True,
        misfire_grace_time=600,
    )

    # Vuln feeds: every 6 hours
    scheduler.add_job(
        vuln.refresh_feeds,
        IntervalTrigger(hours=6),
        id="vuln_feeds",
        name="Vulnerability Feed Refresh",
        replace_existing=True,
        misfire_grace_time=1800,
    )

    # Cert expiry: daily at 08:00
    scheduler.add_job(
        check_certificate_expiry,
        CronTrigger(hour=8, minute=0),
        id="cert_expiry",
        name="Certificate Expiry Check",
        replace_existing=True,
        misfire_grace_time=3600,
    )

    # Weekly digest: Mondays at 07:00
    scheduler.add_job(
        report.weekly_digest,
        CronTrigger(day_of_week="mon", hour=7, minute=0),
        id="weekly_digest",
        name="Weekly Risk Digest",
        replace_existing=True,
        misfire_grace_time=3600,
    )

    # Monthly brief: 1st of month at 07:00
    scheduler.add_job(
        report.monthly_brief,
        CronTrigger(day=1, hour=7, minute=0),
        id="monthly_brief",
        name="Monthly Executive Brief",
        replace_existing=True,
        misfire_grace_time=3600,
    )

    scheduler.start()
    logger.info("Scheduler started with %d jobs", len(scheduler.get_jobs()))


def shutdown_scheduler():
    if scheduler.running:
        scheduler.shutdown(wait=False)
        logger.info("Scheduler shut down")
