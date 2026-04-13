"""
SIEM export tool.
Formats alerts as CEF (Common Event Format) for Splunk/Sentinel integration
and pushes to configured SIEM endpoint via HTTP.
"""
import json
import logging
from datetime import datetime, timezone
from typing import Dict
import httpx
from database import AsyncSessionLocal

logger = logging.getLogger(__name__)


def format_cef(event_type: str, severity: int, extensions: Dict) -> str:
    """Format an event as CEF string."""
    ext_str = " ".join(f"{k}={str(v).replace('=', '\\=').replace('|', '\\|')}" for k, v in extensions.items())
    return (
        f"CEF:0|EASM-CTI|AttackSurfaceMonitor|1.0|{event_type}|{event_type}|{severity}|{ext_str}"
    )


def format_sentinel_json(event_type: str, severity: str, data: Dict) -> Dict:
    """Format event as Azure Sentinel / Log Analytics JSON."""
    return {
        "TimeGenerated": datetime.now(timezone.utc).isoformat(),
        "EventType": event_type,
        "Severity": severity,
        "SourceSystem": "EASM-CTI-Platform",
        **data,
    }


async def export_alert(event_type: str, data: Dict, severity: str = "HIGH"):
    """Push an alert to the configured SIEM endpoint."""
    from models import AlertConfig
    from sqlalchemy import select
    async with AsyncSessionLocal() as db:
        result = await db.execute(select(AlertConfig))
        config = result.scalar_one_or_none()
        if not config or not config.siem_enabled or not config.siem_endpoint:
            return

    payload = format_sentinel_json(event_type, severity, data)
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                config.siem_endpoint,
                json=payload,
                headers={"Content-Type": "application/json"},
            )
            resp.raise_for_status()
        logger.info("SIEM export: %s → %s", event_type, config.siem_endpoint)
    except Exception as e:
        logger.warning("SIEM export failed: %s", e)
