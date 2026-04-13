"""
Shadow IT service.
Manages the 90-day CMDB cross-reference and remediation tracking workflow.
"""
import logging
from datetime import datetime, timezone
from typing import Dict
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from models import Asset, CmdbStatus

logger = logging.getLogger(__name__)


async def get_shadow_it_summary(db: AsyncSession) -> Dict:
    """Return current Shadow IT discovery and remediation statistics."""
    total = (await db.execute(
        select(func.count(Asset.id)).where(Asset.is_shadow_it == True)
    )).scalar() or 0

    remediated = (await db.execute(
        select(func.count(Asset.id)).where(
            Asset.is_shadow_it == True,
            Asset.cmdb_status == CmdbStatus.AUTHORIZED,
        )
    )).scalar() or 0

    by_type = {}
    from models import AssetType
    for asset_type in AssetType:
        count = (await db.execute(
            select(func.count(Asset.id)).where(
                Asset.is_shadow_it == True,
                Asset.asset_type == asset_type,
            )
        )).scalar() or 0
        if count:
            by_type[asset_type.value] = count

    rate = round((remediated / total * 100), 1) if total else 0.0
    target_met = rate >= 95.0

    return {
        "total_shadow_it": total,
        "remediated": remediated,
        "pending": total - remediated,
        "remediation_rate": rate,
        "target_met": target_met,
        "by_type": by_type,
    }


async def authorize_asset(db: AsyncSession, asset_id: int, owner_dept: str, authorized_by: str) -> Asset:
    """Mark a Shadow IT asset as authorized and assign ownership."""
    result = await db.execute(select(Asset).where(Asset.id == asset_id))
    asset = result.scalar_one_or_none()
    if not asset:
        raise ValueError(f"Asset {asset_id} not found")

    asset.cmdb_status = CmdbStatus.AUTHORIZED
    asset.is_authorized = True
    asset.owner_dept = owner_dept

    history = asset.change_history or []
    history.append({
        "ts": datetime.now(timezone.utc).isoformat(),
        "changes": {"cmdb_status": {"old": "SHADOW_IT", "new": "AUTHORIZED"}},
        "authorized_by": authorized_by,
    })
    asset.change_history = history
    await db.flush()
    return asset


async def decommission_asset(db: AsyncSession, asset_id: int) -> Asset:
    """Mark an asset as decommissioned."""
    result = await db.execute(select(Asset).where(Asset.id == asset_id))
    asset = result.scalar_one_or_none()
    if not asset:
        raise ValueError(f"Asset {asset_id} not found")
    asset.cmdb_status = CmdbStatus.DECOMMISSIONED
    asset.is_authorized = False
    await db.flush()
    return asset
