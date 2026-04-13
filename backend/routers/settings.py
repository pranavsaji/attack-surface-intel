from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from auth import get_current_user, require_analyst_plus, require_ciso
from database import get_db
from models import WatchlistKeyword, AlertConfig, User, UserRole
from auth import hash_password

router = APIRouter()


# ─── Watchlist ───────────────────────────────────────────────────────────────

class KeywordCreate(BaseModel):
    keyword: str
    category: str = "GENERAL"
    is_regex: bool = False


@router.get("/watchlist")
async def get_watchlist(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(
        select(WatchlistKeyword).where(WatchlistKeyword.is_active == True)
    )
    return [
        {"id": k.id, "keyword": k.keyword, "category": k.category, "is_regex": k.is_regex}
        for k in result.scalars().all()
    ]


@router.post("/watchlist")
async def add_keyword(
    body: KeywordCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_analyst_plus),
):
    kw = WatchlistKeyword(
        keyword=body.keyword,
        category=body.category,
        is_regex=body.is_regex,
        added_by=current_user.email,
    )
    db.add(kw)
    await db.commit()
    await db.refresh(kw)
    return {"id": kw.id, "keyword": kw.keyword}


@router.delete("/watchlist/{keyword_id}")
async def delete_keyword(
    keyword_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_analyst_plus),
):
    result = await db.execute(select(WatchlistKeyword).where(WatchlistKeyword.id == keyword_id))
    kw = result.scalar_one_or_none()
    if not kw:
        raise HTTPException(status_code=404, detail="Keyword not found")
    kw.is_active = False
    await db.commit()
    return {"status": "deleted"}


# ─── Alert Config ─────────────────────────────────────────────────────────────

class AlertConfigUpdate(BaseModel):
    critical_email: Optional[bool] = None
    critical_sms: Optional[bool] = None
    high_email: Optional[bool] = None
    high_sms: Optional[bool] = None
    cert_expiry_days: Optional[int] = None
    siem_enabled: Optional[bool] = None
    siem_endpoint: Optional[str] = None


@router.get("/alerts")
async def get_alert_config(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(select(AlertConfig))
    config = result.scalar_one_or_none()
    if not config:
        return {}
    return {
        "critical_email": config.critical_email,
        "critical_sms": config.critical_sms,
        "high_email": config.high_email,
        "high_sms": config.high_sms,
        "cert_expiry_days": config.cert_expiry_days,
        "siem_enabled": config.siem_enabled,
        "siem_endpoint": config.siem_endpoint,
    }


@router.put("/alerts")
async def update_alert_config(
    body: AlertConfigUpdate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_analyst_plus),
):
    result = await db.execute(select(AlertConfig))
    config = result.scalar_one_or_none()
    if not config:
        config = AlertConfig()
        db.add(config)

    for field, value in body.model_dump(exclude_none=True).items():
        setattr(config, field, value)
    await db.commit()
    return {"status": "updated"}


# ─── User Management (CISO only) ──────────────────────────────────────────────

class UserCreate(BaseModel):
    email: str
    full_name: str
    password: str
    role: str = "ANALYST"


@router.get("/users")
async def list_users(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_ciso),
):
    result = await db.execute(select(User).where(User.is_active == True))
    return [
        {"id": u.id, "email": u.email, "full_name": u.full_name, "role": u.role.value, "last_login": u.last_login.isoformat() if u.last_login else None}
        for u in result.scalars().all()
    ]


@router.post("/users")
async def create_user(
    body: UserCreate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_ciso),
):
    user = User(
        email=body.email,
        full_name=body.full_name,
        password_hash=hash_password(body.password),
        role=body.role,
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    return {"id": user.id, "email": user.email, "role": user.role.value}


@router.delete("/users/{user_id}")
async def deactivate_user(
    user_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_ciso),
):
    if user_id == current_user.id:
        raise HTTPException(status_code=400, detail="Cannot deactivate your own account")
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    user.is_active = False
    await db.commit()
    return {"status": "deactivated"}
