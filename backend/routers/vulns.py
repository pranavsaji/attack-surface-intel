from typing import Optional
from fastapi import APIRouter, Depends, Query, HTTPException, BackgroundTasks
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from auth import get_current_user, require_analyst_plus
from database import get_db
from models import Vulnerability, VulnStatus, User

router = APIRouter()


@router.get("")
async def list_vulns(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    in_kev: Optional[bool] = None,
    min_cvss: float = Query(0.0),
    asset_id: Optional[int] = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = select(Vulnerability).where(Vulnerability.cvss_score >= min_cvss)
    if severity:
        q = q.where(Vulnerability.severity == severity)
    if status:
        q = q.where(Vulnerability.status == status)
    if in_kev is not None:
        q = q.where(Vulnerability.in_cisa_kev == in_kev)
    if asset_id:
        q = q.where(Vulnerability.asset_id == asset_id)
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar()
    q = q.order_by(Vulnerability.cvss_score.desc()).offset((page - 1) * page_size).limit(page_size)
    vulns = (await db.execute(q)).scalars().all()
    return {"total": total, "items": [_serialize(v) for v in vulns]}


@router.get("/{vuln_id}")
async def get_vuln(
    vuln_id: int,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(select(Vulnerability).where(Vulnerability.id == vuln_id))
    vuln = result.scalar_one_or_none()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    # Generate AI remediation on-demand if not yet done
    if not vuln.ai_remediation and vuln.cvss_score and vuln.cvss_score >= 4.0:
        from agents.vuln_agent import VulnAgent
        background_tasks.add_task(VulnAgent().generate_remediation, vuln_id)

    return _serialize(vuln)


@router.post("/{vuln_id}/ticket")
async def create_ticket(
    vuln_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_analyst_plus),
):
    result = await db.execute(select(Vulnerability).where(Vulnerability.id == vuln_id))
    vuln = result.scalar_one_or_none()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    from tools.vuln.servicenow_client import create_incident, cvss_to_urgency
    ticket = await create_incident(
        short_description=f"[EASM] {vuln.cve_id} — CVSS {vuln.cvss_score}",
        description=f"{vuln.description or ''}\n\nRemediation:\n{vuln.ai_remediation or 'Pending AI analysis'}",
        urgency=cvss_to_urgency(vuln.cvss_score or 0),
    )
    if ticket.get("number"):
        vuln.servicenow_ticket_id = ticket["number"]
        vuln.status = VulnStatus.IN_PROGRESS
        await db.commit()
    return ticket


@router.patch("/{vuln_id}/status")
async def update_status(
    vuln_id: int,
    new_status: str,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_analyst_plus),
):
    result = await db.execute(select(Vulnerability).where(Vulnerability.id == vuln_id))
    vuln = result.scalar_one_or_none()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    vuln.status = new_status
    await db.commit()
    return {"status": new_status}


def _serialize(v: Vulnerability) -> dict:
    return {
        "id": v.id,
        "asset_id": v.asset_id,
        "cve_id": v.cve_id,
        "cvss_score": v.cvss_score,
        "cvss_vector": v.cvss_vector,
        "severity": v.severity.value if v.severity else None,
        "description": v.description,
        "in_cisa_kev": v.in_cisa_kev,
        "exploit_available": v.exploit_available,
        "ai_remediation": v.ai_remediation,
        "status": v.status.value if v.status else None,
        "servicenow_ticket_id": v.servicenow_ticket_id,
        "detected_at": v.detected_at.isoformat() if v.detected_at else None,
        "remediated_at": v.remediated_at.isoformat() if v.remediated_at else None,
    }
