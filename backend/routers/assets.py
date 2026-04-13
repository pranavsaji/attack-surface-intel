from typing import List, Optional
from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from pydantic import BaseModel

from auth import get_current_user, require_analyst_plus
from database import get_db
from models import Asset, AssetType, RiskTier, CmdbStatus, User

router = APIRouter()


class AssetPatch(BaseModel):
    owner_dept: Optional[str] = None
    cmdb_status: Optional[str] = None
    is_authorized: Optional[bool] = None
    notes: Optional[str] = None


@router.get("")
async def list_assets(
    asset_type: Optional[str] = None,
    risk_tier: Optional[str] = None,
    is_shadow_it: Optional[bool] = None,
    cmdb_status: Optional[str] = None,
    search: Optional[str] = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = select(Asset)
    if asset_type:
        q = q.where(Asset.asset_type == asset_type)
    if risk_tier:
        q = q.where(Asset.risk_tier == risk_tier)
    if is_shadow_it is not None:
        q = q.where(Asset.is_shadow_it == is_shadow_it)
    if cmdb_status:
        q = q.where(Asset.cmdb_status == cmdb_status)
    if search:
        q = q.where(Asset.value.ilike(f"%{search}%"))

    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar()
    q = q.order_by(Asset.risk_score.desc()).offset((page - 1) * page_size).limit(page_size)
    assets = (await db.execute(q)).scalars().all()

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [_serialize(a) for a in assets],
    }


@router.get("/summary")
async def asset_summary(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    counts = {}
    for tier in RiskTier:
        counts[tier.value] = (await db.execute(
            select(func.count(Asset.id)).where(Asset.risk_tier == tier)
        )).scalar()

    shadow_total = (await db.execute(
        select(func.count(Asset.id)).where(Asset.is_shadow_it == True)
    )).scalar()
    shadow_remediated = (await db.execute(
        select(func.count(Asset.id)).where(
            Asset.is_shadow_it == True, Asset.is_authorized == True
        )
    )).scalar()

    return {
        "by_risk_tier": counts,
        "total": sum(counts.values()),
        "shadow_it_total": shadow_total,
        "shadow_it_remediated": shadow_remediated,
        "shadow_it_rate": round(shadow_remediated / shadow_total * 100, 1) if shadow_total else 0,
    }


@router.get("/{asset_id}")
async def get_asset(
    asset_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(select(Asset).where(Asset.id == asset_id))
    asset = result.scalar_one_or_none()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    return _serialize(asset)


@router.patch("/{asset_id}")
async def patch_asset(
    asset_id: int,
    patch: AssetPatch,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_analyst_plus),
):
    result = await db.execute(select(Asset).where(Asset.id == asset_id))
    asset = result.scalar_one_or_none()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")

    if patch.owner_dept is not None:
        asset.owner_dept = patch.owner_dept
    if patch.cmdb_status is not None:
        asset.cmdb_status = patch.cmdb_status
        if patch.cmdb_status == "AUTHORIZED":
            asset.is_shadow_it = False
            asset.is_authorized = True
    if patch.is_authorized is not None:
        asset.is_authorized = patch.is_authorized
    if patch.notes is not None:
        asset.notes = patch.notes

    await db.commit()
    await db.refresh(asset)
    return _serialize(asset)


def _serialize(a: Asset) -> dict:
    return {
        "id": a.id,
        "asset_type": a.asset_type.value,
        "value": a.value,
        "domain": a.domain,
        "ip": a.ip,
        "discovery_source": a.discovery_source,
        "first_seen": a.first_seen.isoformat() if a.first_seen else None,
        "last_seen": a.last_seen.isoformat() if a.last_seen else None,
        "tech_stack": a.tech_stack,
        "open_ports": a.open_ports,
        "risk_score": a.risk_score,
        "risk_tier": a.risk_tier.value if a.risk_tier else None,
        "owner_dept": a.owner_dept,
        "cmdb_status": a.cmdb_status.value if a.cmdb_status else None,
        "is_shadow_it": a.is_shadow_it,
        "is_authorized": a.is_authorized,
        "notes": a.notes,
    }
