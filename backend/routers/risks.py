from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from auth import get_current_user
from database import get_db
from models import Asset, RiskTier, Vulnerability, User

router = APIRouter()


@router.get("")
async def list_risks(
    min_score: float = Query(0.0),
    tier: str = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = select(Asset).where(Asset.risk_score >= min_score)
    if tier:
        q = q.where(Asset.risk_tier == tier)
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar()
    q = q.order_by(Asset.risk_score.desc()).offset((page - 1) * page_size).limit(page_size)
    assets = (await db.execute(q)).scalars().all()
    return {
        "total": total,
        "items": [
            {
                "asset_id": a.id,
                "value": a.value,
                "asset_type": a.asset_type.value,
                "risk_score": a.risk_score,
                "risk_tier": a.risk_tier.value if a.risk_tier else None,
                "is_shadow_it": a.is_shadow_it,
            }
            for a in assets
        ],
    }


@router.get("/summary")
async def risk_summary(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    tier_counts = {}
    for tier in RiskTier:
        tier_counts[tier.value] = (await db.execute(
            select(func.count(Asset.id)).where(Asset.risk_tier == tier)
        )).scalar()

    avg_score = (await db.execute(select(func.avg(Asset.risk_score)))).scalar() or 0.0
    open_crit_vulns = (await db.execute(
        select(func.count(Vulnerability.id)).where(
            Vulnerability.status == "OPEN",
            Vulnerability.cvss_score >= 9.0,
        )
    )).scalar()
    kev_count = (await db.execute(
        select(func.count(Vulnerability.id)).where(
            Vulnerability.in_cisa_kev == True,
            Vulnerability.status == "OPEN",
        )
    )).scalar()

    return {
        "by_tier": tier_counts,
        "average_risk_score": round(avg_score, 1),
        "open_critical_vulns": open_crit_vulns,
        "open_kev_vulns": kev_count,
    }
