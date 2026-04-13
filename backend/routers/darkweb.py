from typing import Optional
from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from auth import get_current_user, require_analyst_plus
from database import get_db
from models import DarkwebAlert, CredentialExposure, AlertSeverity, User

router = APIRouter()


@router.get("/alerts")
async def list_alerts(
    severity: Optional[str] = None,
    category: Optional[str] = None,
    acknowledged: Optional[bool] = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = select(DarkwebAlert)
    if severity:
        q = q.where(DarkwebAlert.severity == severity)
    if category:
        q = q.where(DarkwebAlert.category == category)
    if acknowledged is not None:
        q = q.where(DarkwebAlert.acknowledged == acknowledged)
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar()
    q = q.order_by(DarkwebAlert.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
    alerts = (await db.execute(q)).scalars().all()
    return {
        "total": total,
        "items": [_serialize_alert(a) for a in alerts],
    }


@router.patch("/alerts/{alert_id}/acknowledge")
async def acknowledge_alert(
    alert_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_analyst_plus),
):
    result = await db.execute(select(DarkwebAlert).where(DarkwebAlert.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.acknowledged = True
    alert.acknowledged_by = current_user.email
    await db.commit()
    return {"status": "acknowledged"}


@router.get("/credentials")
async def list_credential_exposures(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_analyst_plus),
):
    q = select(CredentialExposure).order_by(CredentialExposure.risk_score.desc())
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar()
    q = q.offset((page - 1) * page_size).limit(page_size)
    creds = (await db.execute(q)).scalars().all()
    return {
        "total": total,
        "items": [
            {
                "id": c.id,
                "email_domain": c.email_domain,
                "source": c.source,
                "source_date": c.source_date.isoformat() if c.source_date else None,
                "password_hash_available": c.password_hash_available,
                "risk_score": c.risk_score,
                "reset_initiated": c.reset_initiated,
            }
            for c in creds
        ],
    }


@router.post("/credentials/{exposure_id}/reset")
async def initiate_reset(
    exposure_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_analyst_plus),
):
    from services.credential_service import mark_reset_initiated
    await mark_reset_initiated(db, exposure_id)
    await db.commit()
    return {"status": "reset_initiated"}


def _serialize_alert(a: DarkwebAlert) -> dict:
    return {
        "id": a.id,
        "category": a.category,
        "source": a.source,
        "matched_entity": a.matched_entity,
        "matched_value": a.matched_value,
        "severity": a.severity.value if a.severity else None,
        "is_credential": a.is_credential,
        "context_snippet": a.context_snippet,
        "alert_sent": a.alert_sent,
        "acknowledged": a.acknowledged,
        "created_at": a.created_at.isoformat() if a.created_at else None,
    }
