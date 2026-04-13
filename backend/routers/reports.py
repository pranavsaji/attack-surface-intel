from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from pathlib import Path

from auth import get_current_user, require_analyst_plus
from database import get_db
from models import Report, ReportType, User

router = APIRouter()


class ReportRequest(BaseModel):
    report_type: str = "WEEKLY"
    period_days: int = 7


@router.post("/generate")
async def generate_report(
    req: ReportRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_analyst_plus),
):
    from agents.report_agent import ReportAgent
    rtype_map = {
        "WEEKLY": ReportType.WEEKLY,
        "MONTHLY": ReportType.MONTHLY,
        "SHADOW_IT": ReportType.SHADOW_IT,
        "ON_DEMAND": ReportType.ON_DEMAND,
    }
    rtype = rtype_map.get(req.report_type.upper(), ReportType.ON_DEMAND)
    report_id = await ReportAgent().generate_on_demand(rtype, req.period_days)
    return {"report_id": report_id, "status": "generated"}


@router.get("")
async def list_reports(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(select(Report).order_by(Report.created_at.desc()).limit(50))
    reports = result.scalars().all()
    return [
        {
            "id": r.id,
            "report_type": r.report_type.value,
            "title": r.title,
            "period_start": r.period_start.isoformat() if r.period_start else None,
            "period_end": r.period_end.isoformat() if r.period_end else None,
            "shadow_it_remediation_rate": r.shadow_it_remediation_rate,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in reports
    ]


@router.get("/{report_id}/download")
async def download_report(
    report_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(select(Report).where(Report.id == report_id))
    report = result.scalar_one_or_none()
    if not report or not report.pdf_path:
        raise HTTPException(status_code=404, detail="Report not found")
    if not Path(report.pdf_path).exists():
        raise HTTPException(status_code=404, detail="Report file not found on disk")
    suffix = Path(report.pdf_path).suffix
    media_type = "application/pdf" if suffix == ".pdf" else "text/html"
    return FileResponse(report.pdf_path, media_type=media_type, filename=Path(report.pdf_path).name)
