import enum
from datetime import datetime
from typing import Any, Dict, List, Optional
from sqlalchemy import (
    Boolean, DateTime, Enum, Float, ForeignKey, Integer,
    String, Text, func
)
from sqlalchemy import JSON as JSONB  # use portable JSON (works with SQLite + PostgreSQL)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from database import Base


# ─── Enums ───────────────────────────────────────────────────────────────────

class AssetType(str, enum.Enum):
    IP = "IP"
    DOMAIN = "DOMAIN"
    SUBDOMAIN = "SUBDOMAIN"
    CERTIFICATE = "CERTIFICATE"
    CLOUD_INSTANCE = "CLOUD_INSTANCE"
    API_ENDPOINT = "API_ENDPOINT"
    CLOUD_BUCKET = "CLOUD_BUCKET"


class RiskTier(str, enum.Enum):
    CRITICAL = "CRITICAL"    # 85-100
    HIGH = "HIGH"            # 65-84
    MEDIUM = "MEDIUM"        # 40-64
    LOW = "LOW"              # 0-39
    INFORMATIONAL = "INFORMATIONAL"


class CmdbStatus(str, enum.Enum):
    AUTHORIZED = "AUTHORIZED"
    SHADOW_IT = "SHADOW_IT"
    DECOMMISSIONED = "DECOMMISSIONED"
    UNKNOWN = "UNKNOWN"


class VulnStatus(str, enum.Enum):
    OPEN = "OPEN"
    IN_PROGRESS = "IN_PROGRESS"
    REMEDIATED = "REMEDIATED"
    ACCEPTED_RISK = "ACCEPTED_RISK"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class AlertSeverity(str, enum.Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class TakedownStatus(str, enum.Enum):
    PENDING = "PENDING"
    SUBMITTED = "SUBMITTED"
    IN_PROGRESS = "IN_PROGRESS"
    RESOLVED = "RESOLVED"
    FAILED = "FAILED"


class UserRole(str, enum.Enum):
    CISO = "CISO"
    ANALYST = "ANALYST"
    IT_ADMIN = "IT_ADMIN"
    EXECUTIVE = "EXECUTIVE"


class ScanType(str, enum.Enum):
    FULL = "FULL"
    DELTA = "DELTA"
    TARGETED = "TARGETED"
    DARKWEB = "DARKWEB"
    BRAND = "BRAND"
    VULN = "VULN"


class ScanStatus(str, enum.Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class ReportType(str, enum.Enum):
    WEEKLY = "WEEKLY"
    MONTHLY = "MONTHLY"
    SHADOW_IT = "SHADOW_IT"
    ON_DEMAND = "ON_DEMAND"


# ─── Models ──────────────────────────────────────────────────────────────────

class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    asset_type: Mapped[AssetType] = mapped_column(Enum(AssetType), nullable=False, index=True)
    value: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    domain: Mapped[Optional[str]] = mapped_column(String(255), index=True)
    ip: Mapped[Optional[str]] = mapped_column(String(45), index=True)
    discovery_source: Mapped[Optional[str]] = mapped_column(String(100))
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now())
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now(), onupdate=func.now())
    tech_stack: Mapped[Optional[Dict]] = mapped_column(JSONB)
    open_ports: Mapped[Optional[List]] = mapped_column(JSONB)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, index=True)
    risk_tier: Mapped[RiskTier] = mapped_column(Enum(RiskTier), default=RiskTier.LOW, index=True)
    owner_dept: Mapped[Optional[str]] = mapped_column(String(200))
    cmdb_status: Mapped[CmdbStatus] = mapped_column(Enum(CmdbStatus), default=CmdbStatus.UNKNOWN, index=True)
    is_shadow_it: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    is_authorized: Mapped[bool] = mapped_column(Boolean, default=False)
    change_history: Mapped[Optional[List]] = mapped_column(JSONB, default=list)
    notes: Mapped[Optional[str]] = mapped_column(Text)

    certificates: Mapped[List["Certificate"]] = relationship(back_populates="asset")
    vulnerabilities: Mapped[List["Vulnerability"]] = relationship(back_populates="asset")


class Certificate(Base):
    __tablename__ = "certificates"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    asset_id: Mapped[Optional[int]] = mapped_column(ForeignKey("assets.id"), index=True)
    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    issuer: Mapped[Optional[str]] = mapped_column(String(500))
    subject: Mapped[Optional[str]] = mapped_column(String(500))
    expiry_date: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    issued_date: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    sans: Mapped[Optional[List]] = mapped_column(JSONB)
    tls_grade: Mapped[Optional[str]] = mapped_column(String(5))
    weak_ciphers: Mapped[Optional[List]] = mapped_column(JSONB)
    days_until_expiry: Mapped[Optional[int]] = mapped_column(Integer)
    alert_sent: Mapped[bool] = mapped_column(Boolean, default=False)
    serial_number: Mapped[Optional[str]] = mapped_column(String(100))
    fingerprint: Mapped[Optional[str]] = mapped_column(String(200))

    asset: Mapped[Optional["Asset"]] = relationship(back_populates="certificates")


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    asset_id: Mapped[Optional[int]] = mapped_column(ForeignKey("assets.id"), index=True)
    cve_id: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    cvss_score: Mapped[Optional[float]] = mapped_column(Float)
    cvss_vector: Mapped[Optional[str]] = mapped_column(String(200))
    severity: Mapped[Optional[AlertSeverity]] = mapped_column(Enum(AlertSeverity))
    description: Mapped[Optional[str]] = mapped_column(Text)
    in_cisa_kev: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    exploit_available: Mapped[bool] = mapped_column(Boolean, default=False)
    ai_remediation: Mapped[Optional[str]] = mapped_column(Text)
    status: Mapped[VulnStatus] = mapped_column(Enum(VulnStatus), default=VulnStatus.OPEN, index=True)
    servicenow_ticket_id: Mapped[Optional[str]] = mapped_column(String(100))
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now())
    remediated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    asset: Mapped[Optional["Asset"]] = relationship(back_populates="vulnerabilities")


class DarkwebAlert(Base):
    __tablename__ = "darkweb_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    category: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(200), nullable=False)
    raw_content_hash: Mapped[Optional[str]] = mapped_column(String(64), index=True)
    matched_entity: Mapped[Optional[str]] = mapped_column(String(200))
    matched_value: Mapped[Optional[str]] = mapped_column(String(500))
    severity: Mapped[AlertSeverity] = mapped_column(Enum(AlertSeverity), default=AlertSeverity.MEDIUM, index=True)
    is_credential: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    context_snippet: Mapped[Optional[str]] = mapped_column(Text)
    alert_sent: Mapped[bool] = mapped_column(Boolean, default=False)
    notified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now(), index=True)
    acknowledged: Mapped[bool] = mapped_column(Boolean, default=False)
    acknowledged_by: Mapped[Optional[str]] = mapped_column(String(200))


class CredentialExposure(Base):
    __tablename__ = "credential_exposures"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    email_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    email_domain: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(200))
    source_date: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    password_hash_available: Mapped[bool] = mapped_column(Boolean, default=False)
    recency_score: Mapped[float] = mapped_column(Float, default=0.0)
    credibility_score: Mapped[float] = mapped_column(Float, default=0.0)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    reset_initiated: Mapped[bool] = mapped_column(Boolean, default=False)
    reset_initiated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now())


class BrandAlert(Base):
    __tablename__ = "brand_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    alert_type: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    lookalike_domain: Mapped[Optional[str]] = mapped_column(String(255), index=True)
    registrar: Mapped[Optional[str]] = mapped_column(String(200))
    registered_date: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    ip_address: Mapped[Optional[str]] = mapped_column(String(45))
    screenshot_path: Mapped[Optional[str]] = mapped_column(String(500))
    evidence: Mapped[Optional[Dict]] = mapped_column(JSONB)
    severity: Mapped[AlertSeverity] = mapped_column(Enum(AlertSeverity), default=AlertSeverity.MEDIUM, index=True)
    takedown_status: Mapped[TakedownStatus] = mapped_column(Enum(TakedownStatus), default=TakedownStatus.PENDING)
    abuse_report_sent: Mapped[bool] = mapped_column(Boolean, default=False)
    abuse_report_sent_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now(), index=True)


class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    scan_type: Mapped[ScanType] = mapped_column(Enum(ScanType), nullable=False, index=True)
    status: Mapped[ScanStatus] = mapped_column(Enum(ScanStatus), default=ScanStatus.PENDING, index=True)
    triggered_by: Mapped[Optional[str]] = mapped_column(String(200))
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    assets_found: Mapped[int] = mapped_column(Integer, default=0)
    alerts_generated: Mapped[int] = mapped_column(Integer, default=0)
    errors: Mapped[Optional[List]] = mapped_column(JSONB, default=list)
    summary: Mapped[Optional[Dict]] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now())


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    report_type: Mapped[ReportType] = mapped_column(Enum(ReportType), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    period_start: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    period_end: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    generated_by: Mapped[Optional[str]] = mapped_column(String(200))
    pdf_path: Mapped[Optional[str]] = mapped_column(String(500))
    shadow_it_remediation_rate: Mapped[Optional[float]] = mapped_column(Float)
    summary_data: Mapped[Optional[Dict]] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now())


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    full_name: Mapped[Optional[str]] = mapped_column(String(200))
    role: Mapped[UserRole] = mapped_column(Enum(UserRole), default=UserRole.ANALYST, index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now())
    last_login: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))


class WatchlistKeyword(Base):
    __tablename__ = "watchlist_keywords"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    keyword: Mapped[str] = mapped_column(String(500), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(100), default="GENERAL")
    is_regex: Mapped[bool] = mapped_column(Boolean, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    added_by: Mapped[Optional[str]] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now())


class AlertConfig(Base):
    __tablename__ = "alert_config"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    critical_email: Mapped[bool] = mapped_column(Boolean, default=True)
    critical_sms: Mapped[bool] = mapped_column(Boolean, default=True)
    high_email: Mapped[bool] = mapped_column(Boolean, default=True)
    high_sms: Mapped[bool] = mapped_column(Boolean, default=False)
    cert_expiry_days: Mapped[int] = mapped_column(Integer, default=30)
    siem_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    siem_endpoint: Mapped[Optional[str]] = mapped_column(String(500))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now(), onupdate=func.now())
