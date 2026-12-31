"""Database schema. Every business table carries org_id; every query filters on it.

Encrypted columns hold configuration-derived content (blob, model, evidence, reports, comments).
Plain columns are limited to what the interface must filter or sort on.
"""
from __future__ import annotations

import secrets
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Index, Integer, String, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, deferred, mapped_column, relationship

from .crypto import EncryptedBytes, EncryptedJSON


def now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)


def uid() -> str:
    return uuid.uuid4().hex


class Base(DeclarativeBase):
    type_annotation_map = {datetime: DateTime(), dict[str, Any]: JSON, list[Any]: JSON}


PK = lambda: mapped_column(String(32), primary_key=True, default=uid)  # noqa: E731


def fk(target: str, *, null: bool = False, cascade: bool = True):
    return mapped_column(String(32), ForeignKey(target, ondelete="CASCADE" if cascade else "SET NULL"), nullable=null, index=True)


class Organization(Base):
    __tablename__ = "organizations"
    id: Mapped[str] = PK()
    name: Mapped[str] = mapped_column(String(200), unique=True)
    settings: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)      # risk policy, ai switch
    chain_key: Mapped[bytes] = mapped_column(EncryptedBytes("organizations.chain_key"), default=lambda: secrets.token_bytes(32))
    created_at: Mapped[datetime] = mapped_column(default=now)


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = PK()
    org_id: Mapped[str] = fk("organizations.id")
    email: Mapped[str] = mapped_column(String(254), unique=True)
    name: Mapped[str] = mapped_column(String(120))
    role: Mapped[str] = mapped_column(String(20))
    password_hash: Mapped[str] = mapped_column(String(200))
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    totp_secret: Mapped[bytes | None] = mapped_column(EncryptedBytes("users.totp_secret"), nullable=True)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    totp_last_step: Mapped[int] = mapped_column(Integer, default=0)            # a code works once
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None]
    language: Mapped[str] = mapped_column(String(2), default="ar")
    created_at: Mapped[datetime] = mapped_column(default=now)
    last_login_at: Mapped[datetime | None]


class UserSession(Base):
    __tablename__ = "sessions"
    id: Mapped[str] = PK()
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    csrf: Mapped[str] = mapped_column(String(64))
    user_id: Mapped[str] = fk("users.id")
    created_at: Mapped[datetime] = mapped_column(default=now)
    last_seen_at: Mapped[datetime] = mapped_column(default=now)
    expires_at: Mapped[datetime]
    ip: Mapped[str] = mapped_column(String(64), default="")
    user_agent: Mapped[str] = mapped_column(String(200), default="")
    user: Mapped[User] = relationship()


class Firewall(Base):
    __tablename__ = "firewalls"
    __table_args__ = (UniqueConstraint("org_id", "name"),)
    id: Mapped[str] = PK()
    org_id: Mapped[str] = fk("organizations.id")
    name: Mapped[str] = mapped_column(String(120))
    vendor: Mapped[str] = mapped_column(String(30), default="")
    model: Mapped[str] = mapped_column(String(60), default="")
    version: Mapped[str] = mapped_column(String(30), default="")
    environment: Mapped[str] = mapped_column(String(60), default="")
    criticality: Mapped[str] = mapped_column(String(10), default="medium")
    zone_overrides: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    sensitive_networks: Mapped[Any] = mapped_column(EncryptedJSON("firewalls.sensitive_networks"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=now)


class ConfigVersion(Base):
    __tablename__ = "config_versions"
    id: Mapped[str] = PK()
    org_id: Mapped[str] = fk("organizations.id")
    firewall_id: Mapped[str] = fk("firewalls.id")
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    size: Mapped[int] = mapped_column(Integer)
    filename: Mapped[str] = mapped_column(String(200))
    blob: Mapped[bytes] = deferred(mapped_column(EncryptedBytes("config_versions.blob")))
    uploaded_by: Mapped[str | None] = fk("users.id", null=True, cascade=False)
    created_at: Mapped[datetime] = mapped_column(default=now)


class Audit(Base):
    __tablename__ = "audits"
    __table_args__ = (Index("ix_audits_org_created", "org_id", "created_at"),)
    id: Mapped[str] = PK()
    org_id: Mapped[str] = fk("organizations.id")
    firewall_id: Mapped[str] = fk("firewalls.id")
    config_id: Mapped[str] = fk("config_versions.id")
    name: Mapped[str] = mapped_column(String(160))
    vendor_override: Mapped[str] = mapped_column(String(30), default="")
    status: Mapped[str] = mapped_column(String(12), default="queued", index=True)      # queued running completed failed
    stage: Mapped[str] = mapped_column(String(60), default="queued")
    progress: Mapped[int] = mapped_column(Integer, default=0)
    error_code: Mapped[str] = mapped_column(String(40), default="")
    error_detail: Mapped[str] = mapped_column(String(300), default="")
    vendor: Mapped[str] = mapped_column(String(30), default="")
    version: Mapped[str] = mapped_column(String(30), default="")
    engine_version: Mapped[str] = mapped_column(String(20), default="")
    posture: Mapped[int | None] = mapped_column(Integer)
    coverage: Mapped[float | None] = mapped_column(Float)
    counts: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    options: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)                # criticality, risk policy used
    summary: Mapped[Any] = deferred(mapped_column(EncryptedJSON("audits.summary"), nullable=True))    # device, parse report, outcomes, stats
    model: Mapped[Any] = deferred(mapped_column(EncryptedJSON("audits.model"), nullable=True))        # normalised configuration
    created_by: Mapped[str | None] = fk("users.id", null=True, cascade=False)
    created_at: Mapped[datetime] = mapped_column(default=now)
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    firewall: Mapped[Firewall] = relationship()
    config: Mapped[ConfigVersion] = relationship()


class FindingRow(Base):
    __tablename__ = "findings"
    __table_args__ = (Index("ix_findings_audit_sort", "audit_id", "severity_rank", "score"), Index("ix_findings_fp", "org_id", "fingerprint"))
    id: Mapped[str] = PK()
    org_id: Mapped[str] = fk("organizations.id")
    audit_id: Mapped[str] = fk("audits.id")
    number: Mapped[str] = mapped_column(String(10))
    check_id: Mapped[str] = mapped_column(String(40), index=True)
    category: Mapped[str] = mapped_column(String(20))
    severity: Mapped[str] = mapped_column(String(10))
    severity_rank: Mapped[int] = mapped_column(Integer)
    score: Mapped[int] = mapped_column(Integer)
    business_score: Mapped[int] = mapped_column(Integer)
    priority: Mapped[str] = mapped_column(String(2))
    confidence: Mapped[int] = mapped_column(Integer)
    assurance: Mapped[str] = mapped_column(String(10))
    subject_type: Mapped[str] = mapped_column(String(20))
    subject_id: Mapped[str] = mapped_column(String(200))
    subject_name: Mapped[str] = mapped_column(String(200))
    zones: Mapped[str] = mapped_column(String(1000), default="")                       # |zone1|zone2|
    fingerprint: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)
    assignee_id: Mapped[str | None] = fk("users.id", null=True, cascade=False)
    due_date: Mapped[datetime | None]
    accepted_until: Mapped[datetime | None]
    first_seen: Mapped[datetime] = mapped_column(default=now)
    updated_at: Mapped[datetime] = mapped_column(default=now)
    data: Mapped[Any] = deferred(mapped_column(EncryptedJSON("findings.data")))


class FindingEvent(Base):
    __tablename__ = "finding_events"
    id: Mapped[str] = PK()
    org_id: Mapped[str] = fk("organizations.id")
    finding_id: Mapped[str] = fk("findings.id")
    user_id: Mapped[str | None] = fk("users.id", null=True, cascade=False)
    at: Mapped[datetime] = mapped_column(default=now)
    seq: Mapped[int] = mapped_column(Integer, default=0)
    kind: Mapped[str] = mapped_column(String(20))              # status assignee due_date comment evidence carried reappeared
    old: Mapped[str] = mapped_column(String(200), default="")
    new: Mapped[str] = mapped_column(String(200), default="")
    note: Mapped[Any] = mapped_column(EncryptedJSON("finding_events.note"), nullable=True)


class Attachment(Base):
    __tablename__ = "attachments"
    id: Mapped[str] = PK()
    org_id: Mapped[str] = fk("organizations.id")
    finding_id: Mapped[str] = fk("findings.id")
    event_id: Mapped[str] = fk("finding_events.id")
    filename: Mapped[str] = mapped_column(String(200))
    media_type: Mapped[str] = mapped_column(String(60))
    size: Mapped[int] = mapped_column(Integer)
    sha256: Mapped[str] = mapped_column(String(64))
    blob: Mapped[bytes] = deferred(mapped_column(EncryptedBytes("attachments.blob")))


class Report(Base):
    __tablename__ = "reports"
    id: Mapped[str] = PK()
    org_id: Mapped[str] = fk("organizations.id")
    audit_id: Mapped[str] = fk("audits.id")
    kind: Mapped[str] = mapped_column(String(12))
    format: Mapped[str] = mapped_column(String(5))
    language: Mapped[str] = mapped_column(String(2))
    options: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(10), default="queued")
    error: Mapped[str] = mapped_column(String(200), default="")
    filename: Mapped[str] = mapped_column(String(200), default="")
    size: Mapped[int] = mapped_column(Integer, default=0)
    sha256: Mapped[str] = mapped_column(String(64), default="")
    blob: Mapped[bytes | None] = deferred(mapped_column(EncryptedBytes("reports.blob"), nullable=True))
    created_by: Mapped[str | None] = fk("users.id", null=True, cascade=False)
    created_at: Mapped[datetime] = mapped_column(default=now)


class CustomRuleRow(Base):
    __tablename__ = "custom_rules"
    __table_args__ = (UniqueConstraint("org_id", "code"),)
    id: Mapped[str] = PK()
    org_id: Mapped[str] = fk("organizations.id")
    code: Mapped[str] = mapped_column(String(32))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    definition: Mapped[dict[str, Any]] = mapped_column(JSON)
    updated_by: Mapped[str | None] = fk("users.id", null=True, cascade=False)
    updated_at: Mapped[datetime] = mapped_column(default=now)


class AuditLog(Base):
    """Append-only activity log. Each entry contains the hash of the previous one."""
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    org_id: Mapped[str] = mapped_column(String(32), index=True)
    at: Mapped[datetime] = mapped_column(default=now)
    user_id: Mapped[str | None] = mapped_column(String(32))
    actor: Mapped[str] = mapped_column(String(254), default="")
    action: Mapped[str] = mapped_column(String(60), index=True)
    object_type: Mapped[str] = mapped_column(String(30), default="")
    object_id: Mapped[str] = mapped_column(String(64), default="")
    ip: Mapped[str] = mapped_column(String(64), default="")
    detail: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))
