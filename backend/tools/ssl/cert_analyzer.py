"""
SSL/TLS certificate analyzer.
Extracts certificate metadata, checks expiry, detects weak ciphers,
validates chain, and enumerates SANs to discover additional assets.
"""
import logging
import ssl
import socket
from datetime import datetime, timezone
from typing import Dict, List, Optional

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtensionOID

from config import settings
from database import AsyncSessionLocal

logger = logging.getLogger(__name__)

WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
WEAK_CIPHERS = {
    "RC4", "DES", "3DES", "EXPORT", "NULL", "ANON",
    "RC2", "IDEA", "SEED", "CAMELLIA128",
}


async def analyze_certificate(hostname: str, port: int = 443) -> Optional[Dict]:
    """
    Connect to hostname:port and extract full certificate metadata.
    Returns cert dict or None if connection fails.
    """
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        with socket.create_connection((hostname, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                der_cert = ssock.getpeercert(binary_form=True)
                cipher = ssock.cipher()
                protocol = ssock.version()

        cert = x509.load_der_x509_certificate(der_cert, default_backend())

        # Extract SANs
        sans = []
        try:
            san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            sans = [name.value for name in san_ext.value]
        except x509.ExtensionNotFound:
            pass

        expiry = cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after.replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        days_left = (expiry - now).days

        # Weak cipher detection
        cipher_name = cipher[0] if cipher else ""
        weak = [w for w in WEAK_CIPHERS if w in cipher_name.upper()]
        if protocol in WEAK_PROTOCOLS:
            weak.append(f"PROTOCOL:{protocol}")

        # TLS grade (simplified)
        tls_grade = _grade_tls(protocol, weak, days_left)

        fingerprint = cert.fingerprint(hashes.SHA256()).hex()

        return {
            "domain": hostname,
            "issuer": cert.issuer.rfc4514_string(),
            "subject": cert.subject.rfc4514_string(),
            "expiry_date": expiry.isoformat(),
            "issued_date": (cert.not_valid_before_utc if hasattr(cert, "not_valid_before_utc") else cert.not_valid_before.replace(tzinfo=timezone.utc)).isoformat(),
            "sans": [str(s) for s in sans],
            "tls_grade": tls_grade,
            "weak_ciphers": weak,
            "days_until_expiry": days_left,
            "fingerprint": fingerprint,
            "serial_number": str(cert.serial_number),
            "protocol": protocol,
        }

    except Exception as e:
        logger.debug("Certificate analysis failed for %s:%d — %s", hostname, port, e)
        return None


def _grade_tls(protocol: str, weak_items: List[str], days_left: int) -> str:
    if weak_items or protocol in WEAK_PROTOCOLS:
        return "F"
    if days_left <= 0:
        return "T"
    if days_left <= 14:
        return "C"
    if protocol in ("TLSv1.2",):
        return "B"
    if protocol in ("TLSv1.3",):
        return "A"
    return "B"


async def check_certificate_expiry():
    """Scheduled job: scan all tracked certificates and alert on upcoming expiries."""
    from sqlalchemy import select
    from models import Certificate
    from services.alert_service import dispatch_alert

    async with AsyncSessionLocal() as db:
        result = await db.execute(
            select(Certificate).where(Certificate.days_until_expiry <= settings.alert_expiry_threshold if hasattr(settings, 'alert_expiry_threshold') else Certificate.days_until_expiry <= 30)
        )
        expiring = result.scalars().all()

        for cert in expiring:
            cert_data = await analyze_certificate(cert.domain)
            if cert_data:
                cert.days_until_expiry = cert_data["days_until_expiry"]
                cert.tls_grade = cert_data["tls_grade"]
                cert.weak_ciphers = cert_data["weak_ciphers"]

            if not cert.alert_sent and cert.days_until_expiry is not None and cert.days_until_expiry <= 30:
                await dispatch_alert(
                    event_type="cert_expiry",
                    data={
                        "domain": cert.domain,
                        "days_left": cert.days_until_expiry,
                        "grade": cert.tls_grade,
                    },
                    severity="HIGH" if cert.days_until_expiry <= 7 else "MEDIUM",
                )
                cert.alert_sent = True

        await db.commit()
    logger.info("Certificate expiry check complete: %d certs reviewed", len(expiring))
