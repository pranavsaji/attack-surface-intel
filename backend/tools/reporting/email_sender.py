"""
SMTP email dispatcher for alerts and reports.
"""
import logging
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path
from typing import List, Optional

import aiosmtplib
from config import settings

logger = logging.getLogger(__name__)


async def send_alert_email(subject: str, body: str, severity: str = "HIGH"):
    """Send a security alert email to configured recipients."""
    if not settings.smtp_user or not settings.alert_recipients_list:
        logger.debug("Email not configured — alert email skipped")
        return
    await _send(
        to=settings.alert_recipients_list,
        subject=f"[{severity}] EASM Alert: {subject}",
        body=body,
    )


async def send_report_email(subject: str, body: str, pdf_path: Optional[str] = None):
    """Send a report email with optional PDF attachment."""
    if not settings.smtp_user or not settings.alert_recipients_list:
        logger.debug("Email not configured — report email skipped")
        return
    await _send(
        to=settings.alert_recipients_list,
        subject=subject,
        body=body,
        attachment_path=pdf_path,
    )


async def _send(
    to: List[str],
    subject: str,
    body: str,
    attachment_path: Optional[str] = None,
):
    msg = MIMEMultipart()
    msg["From"] = settings.smtp_user
    msg["To"] = ", ".join(to)
    msg["Subject"] = subject
    msg.attach(MIMEText(body, "plain"))

    if attachment_path and Path(attachment_path).exists():
        with open(attachment_path, "rb") as f:
            part = MIMEApplication(f.read(), Name=Path(attachment_path).name)
            part["Content-Disposition"] = f'attachment; filename="{Path(attachment_path).name}"'
            msg.attach(part)

    try:
        await aiosmtplib.send(
            msg,
            hostname=settings.smtp_host,
            port=settings.smtp_port,
            username=settings.smtp_user,
            password=settings.smtp_password,
            start_tls=True,
        )
        logger.info("Email sent to %s: %s", to, subject)
    except Exception as e:
        logger.error("Email send failed: %s", e)
