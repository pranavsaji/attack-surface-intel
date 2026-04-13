from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
import asyncio

from auth import get_current_user, require_analyst_plus
from database import get_db
from models import ScanJob, ScanStatus, ScanType, User

router = APIRouter()


class ScanTriggerRequest(BaseModel):
    scan_type: str = "FULL"
    target: str = None  # Optional targeted asset/domain override


@router.post("/trigger")
async def trigger_scan(
    req: ScanTriggerRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_analyst_plus),
):
    scan_type_map = {
        "FULL": ScanType.FULL,
        "DELTA": ScanType.DELTA,
        "DARKWEB": ScanType.DARKWEB,
        "BRAND": ScanType.BRAND,
        "VULN": ScanType.VULN,
    }
    stype = scan_type_map.get(req.scan_type.upper(), ScanType.FULL)

    job = ScanJob(
        scan_type=stype,
        status=ScanStatus.PENDING,
        triggered_by=current_user.email,
    )
    db.add(job)
    await db.commit()
    await db.refresh(job)

    # Dispatch background task
    asyncio.create_task(_run_scan(stype, job.id))

    return {"job_id": job.id, "scan_type": stype.value, "status": ScanStatus.PENDING.value}


@router.get("/status")
async def scan_status(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    # Last job per type
    from sqlalchemy import func
    result = await db.execute(
        select(ScanJob).order_by(ScanJob.created_at.desc()).limit(20)
    )
    jobs = result.scalars().all()
    return {
        "recent_jobs": [
            {
                "id": j.id,
                "scan_type": j.scan_type.value,
                "status": j.status.value,
                "started_at": j.started_at.isoformat() if j.started_at else None,
                "completed_at": j.completed_at.isoformat() if j.completed_at else None,
                "assets_found": j.assets_found,
                "alerts_generated": j.alerts_generated,
            }
            for j in jobs
        ]
    }


@router.get("/{job_id}")
async def get_job(
    job_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(select(ScanJob).where(ScanJob.id == job_id))
    job = result.scalar_one_or_none()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    return {
        "id": job.id,
        "scan_type": job.scan_type.value,
        "status": job.status.value,
        "triggered_by": job.triggered_by,
        "started_at": job.started_at.isoformat() if job.started_at else None,
        "completed_at": job.completed_at.isoformat() if job.completed_at else None,
        "assets_found": job.assets_found,
        "alerts_generated": job.alerts_generated,
        "errors": job.errors,
        "summary": job.summary,
    }


async def _run_scan(scan_type: ScanType, job_id: int):
    if scan_type in (ScanType.FULL, ScanType.DELTA):
        from agents.easm_agent import EasmAgent
        agent = EasmAgent()
        if scan_type == ScanType.FULL:
            await agent.run_full_scan()
        else:
            await agent.run_delta_scan()
    elif scan_type == ScanType.DARKWEB:
        from agents.darkweb_agent import DarkwebAgent
        await DarkwebAgent().run_cycle()
    elif scan_type == ScanType.BRAND:
        from agents.brand_agent import BrandAgent
        await BrandAgent().run_cycle()
    elif scan_type == ScanType.VULN:
        from agents.vuln_agent import VulnAgent
        await VulnAgent().refresh_feeds()
