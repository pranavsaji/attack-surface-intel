from typing import Optional
from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from auth import get_current_user, require_analyst_plus
from database import get_db
from models import BrandAlert, TakedownStatus, User

router = APIRouter()


@router.get("/alerts")
async def list_brand_alerts(
    alert_type: Optional[str] = None,
    severity: Optional[str] = None,
    takedown_status: Optional[str] = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = select(BrandAlert)
    if alert_type:
        q = q.where(BrandAlert.alert_type == alert_type)
    if severity:
        q = q.where(BrandAlert.severity == severity)
    if takedown_status:
        q = q.where(BrandAlert.takedown_status == takedown_status)
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar()
    q = q.order_by(BrandAlert.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
    alerts = (await db.execute(q)).scalars().all()
    return {
        "total": total,
        "items": [_serialize(a) for a in alerts],
    }


@router.post("/takedown/{alert_id}")
async def initiate_takedown(
    alert_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_analyst_plus),
):
    from tools.brand.takedown_workflow import initiate_takedown as _takedown
    result = await _takedown(alert_id)
    await db.commit()
    return result


@router.get("/takedown/{alert_id}/status")
async def takedown_status(
    alert_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(select(BrandAlert).where(BrandAlert.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {
        "alert_id": alert_id,
        "domain": alert.lookalike_domain,
        "takedown_status": alert.takedown_status.value,
        "abuse_report_sent": alert.abuse_report_sent,
        "submitted_at": alert.abuse_report_sent_at.isoformat() if alert.abuse_report_sent_at else None,
        "resolved_at": alert.resolved_at.isoformat() if alert.resolved_at else None,
    }


def _serialize(a: BrandAlert) -> dict:
    return {
        "id": a.id,
        "alert_type": a.alert_type,
        "lookalike_domain": a.lookalike_domain,
        "registrar": a.registrar,
        "registered_date": a.registered_date.isoformat() if a.registered_date else None,
        "ip_address": a.ip_address,
        "severity": a.severity.value if a.severity else None,
        "takedown_status": a.takedown_status.value if a.takedown_status else None,
        "abuse_report_sent": a.abuse_report_sent,
        "created_at": a.created_at.isoformat() if a.created_at else None,
    }
