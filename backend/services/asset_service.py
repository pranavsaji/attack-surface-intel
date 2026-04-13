"""
Asset service — upsert, change detection, and inventory management.
"""
from datetime import datetime, timezone
from typing import Dict, Optional
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from models import Asset, AssetType, CmdbStatus, Certificate


async def upsert_asset(db: AsyncSession, data: Dict) -> Asset:
    """
    Insert or update an asset by value + type.
    Tracks change history when tech_stack or risk_score changes.
    """
    result = await db.execute(
        select(Asset).where(
            Asset.value == data["value"],
            Asset.asset_type == data["asset_type"],
        )
    )
    asset = result.scalar_one_or_none()

    if asset is None:
        asset = Asset(
            asset_type=data["asset_type"],
            value=data["value"],
            domain=data.get("domain"),
            ip=data.get("ip"),
            discovery_source=data.get("discovery_source"),
            tech_stack=data.get("tech_stack"),
            open_ports=data.get("open_ports"),
            risk_score=data.get("risk_score", 0.0),
            risk_tier=data.get("risk_tier"),
            owner_dept=data.get("owner_dept"),
            cmdb_status=CmdbStatus.UNKNOWN,
            change_history=[],
        )
        db.add(asset)
    else:
        changes = {}
        if data.get("tech_stack") and data["tech_stack"] != asset.tech_stack:
            changes["tech_stack"] = {"old": asset.tech_stack, "new": data["tech_stack"]}
            asset.tech_stack = data["tech_stack"]
        if data.get("risk_score") and abs(data["risk_score"] - (asset.risk_score or 0)) > 1.0:
            changes["risk_score"] = {"old": asset.risk_score, "new": data["risk_score"]}
            asset.risk_score = data["risk_score"]
            asset.risk_tier = data.get("risk_tier", asset.risk_tier)
        if data.get("open_ports"):
            asset.open_ports = data["open_ports"]
        if data.get("ip") and not asset.ip:
            asset.ip = data["ip"]
        asset.last_seen = datetime.now(timezone.utc)
        if changes:
            history = asset.change_history or []
            history.append({"ts": datetime.now(timezone.utc).isoformat(), "changes": changes})
            asset.change_history = history[-50:]  # Keep last 50 changes

    await db.flush()
    return asset


async def upsert_certificate(db: AsyncSession, asset_id: Optional[int], cert_data: Dict) -> Certificate:
    """Insert or update a certificate record."""
    domain = cert_data.get("domain", "")
    result = await db.execute(
        select(Certificate).where(Certificate.domain == domain)
    )
    cert = result.scalar_one_or_none()

    expiry_str = cert_data.get("expiry_date")
    issued_str = cert_data.get("issued_date")

    expiry_dt = datetime.fromisoformat(expiry_str) if expiry_str else None
    issued_dt = datetime.fromisoformat(issued_str) if issued_str else None

    if cert is None:
        cert = Certificate(
            asset_id=asset_id,
            domain=domain,
            issuer=cert_data.get("issuer"),
            subject=cert_data.get("subject"),
            expiry_date=expiry_dt,
            issued_date=issued_dt,
            sans=cert_data.get("sans", []),
            tls_grade=cert_data.get("tls_grade"),
            weak_ciphers=cert_data.get("weak_ciphers", []),
            days_until_expiry=cert_data.get("days_until_expiry"),
            fingerprint=cert_data.get("fingerprint"),
            serial_number=cert_data.get("serial_number"),
        )
        db.add(cert)
    else:
        cert.expiry_date = expiry_dt or cert.expiry_date
        cert.tls_grade = cert_data.get("tls_grade", cert.tls_grade)
        cert.weak_ciphers = cert_data.get("weak_ciphers", cert.weak_ciphers)
        cert.days_until_expiry = cert_data.get("days_until_expiry", cert.days_until_expiry)
        cert.sans = cert_data.get("sans", cert.sans)

    await db.flush()
    return cert
