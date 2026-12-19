"""Database schema for the ABH2 Offline Network Test Tool.

Enumerations are stored as short strings with CHECK constraints (not native Postgres
enums) so adding a value later is a simple migration.
"""

import uuid
from datetime import date, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base

ROLES = ("admin", "auditor", "viewer")
SEVERITIES = ("critical", "high", "medium", "low", "info")
FINDING_STATUSES = ("open", "accepted", "false_positive", "fixed")
WORK_STATES = ("todo", "in_progress", "ready")  # remediation progress while a finding is open
ASSESSMENT_STATUSES = ("draft", "in_progress", "complete", "archived")
PARSE_STATUSES = ("pending", "parsed", "warnings", "failed")
VENDORS = ("cisco", "fortinet", "juniper", "paloalto")
DEVICE_ROLES = ("firewall", "router", "switch", "wireless")
JOB_STATUSES = ("queued", "running", "done", "failed", "cancelled")


def _in(col: str, values: tuple[str, ...], name: str) -> CheckConstraint:
    quoted = ", ".join(f"'{v}'" for v in values)
    return CheckConstraint(f"{col} IN ({quoted})", name=name)


def _now() -> Mapped[datetime]:
    return mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


def new_assessment_id() -> str:
    return f"asm-{uuid.uuid4().hex[:12]}"


# ---------------------------------------------------------------- people & access
class User(Base):
    __tablename__ = "users"
    __table_args__ = (_in("role", ROLES, "ck_users_role"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(254), unique=True, nullable=False)  # stored lower-case
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(16), nullable=False, default="auditor")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    failed_logins: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _now()
    # "local" (password here) or "ldap" (directory sign-in; no usable local password)
    auth_source: Mapped[str] = mapped_column(String(8), nullable=False, default="local", server_default="local")
    # Two-factor sign-in (TOTP). The secret is encrypted with the data key.
    totp_secret: Mapped[bytes | None] = mapped_column(LargeBinary, deferred=True)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    totp_last_counter: Mapped[int | None] = mapped_column(BigInteger)
    recovery_codes: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list, server_default="[]")  # sha256 hashes


class LoginChallenge(Base):
    """A password check passed; waiting for the second factor. Short-lived, limited attempts."""

    __tablename__ = "login_challenges"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class ApiToken(Base):
    """Personal access token for scripts and CI. Only a hash is stored; the token is shown once."""

    __tablename__ = "api_tokens"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    prefix: Mapped[str] = mapped_column(String(16), nullable=False)  # first characters, to recognise it in lists
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    read_only: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = _now()
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class UserSession(Base):
    """Server-side sessions. Only a SHA-256 hash of the cookie token is stored."""

    __tablename__ = "sessions"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    created_at: Mapped[datetime] = _now()
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = _now()
    ip: Mapped[str | None] = mapped_column(String(64))
    user_agent: Mapped[str | None] = mapped_column(String(300))

    user: Mapped[User] = relationship(lazy="joined")


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    at: Mapped[datetime] = _now()
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    target_type: Mapped[str | None] = mapped_column(String(32))
    target_id: Mapped[str | None] = mapped_column(String(64))
    detail: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    ip: Mapped[str | None] = mapped_column(String(64))

    __table_args__ = (Index("ix_audit_log_at", "at"),)


# ---------------------------------------------------------------- engagements & configs
class Assessment(Base):
    __tablename__ = "assessments"
    __table_args__ = (_in("status", ASSESSMENT_STATUSES, "ck_assessments_status"),)

    id: Mapped[str] = mapped_column(String(40), primary_key=True, default=new_assessment_id)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    client: Mapped[str] = mapped_column(String(200), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="draft")
    previous_assessment_id: Mapped[str | None] = mapped_column(ForeignKey("assessments.id", ondelete="SET NULL"))
    # Wizard choices: the platforms the user expects (empty = auto-detect) and the frameworks to assess against.
    environment: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list, server_default="[]")
    client_logo: Mapped[bytes | None] = mapped_column(LargeBinary, deferred=True)
    client_logo_mime: Mapped[str | None] = mapped_column(String(40))
    frameworks: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=lambda: ["cis", "pci", "nist", "iso"],
                                                  server_default='["cis", "pci", "nist", "iso"]')
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = _now()
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class ConfigFile(Base):
    __tablename__ = "config_files"
    __table_args__ = (
        UniqueConstraint("assessment_id", "sha256", name="uq_config_files_assessment_sha256"),
        _in("parse_status", PARSE_STATUSES, "ck_config_files_parse_status"),
        CheckConstraint("vendor IS NULL OR vendor IN ('cisco', 'fortinet', 'juniper', 'paloalto')", name="ck_config_files_vendor"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True)
    file_name: Mapped[str] = mapped_column(String(255), nullable=False)
    size: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    content: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    vendor: Mapped[str | None] = mapped_column(String(16))
    os: Mapped[str | None] = mapped_column(String(40))
    os_version: Mapped[str | None] = mapped_column(String(40))
    hostname: Mapped[str | None] = mapped_column(String(255))
    parse_status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    parse_warnings: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    uploaded_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    uploaded_at: Mapped[datetime] = _now()


class Device(Base):
    __tablename__ = "devices"
    __table_args__ = (
        _in("vendor", VENDORS, "ck_devices_vendor"),
        _in("role", DEVICE_ROLES, "ck_devices_role"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True)
    config_file_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("config_files.id", ondelete="CASCADE"), nullable=False, unique=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    vendor: Mapped[str] = mapped_column(String(16), nullable=False)
    os: Mapped[str] = mapped_column(String(40), nullable=False)
    version: Mapped[str] = mapped_column(String(40), nullable=False, default="")
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    site: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    # Business importance, for CVSS environmental scoring (confidentiality, integrity and availability requirements).
    criticality: Mapped[str] = mapped_column(String(8), nullable=False, default="medium", server_default="medium")
    model: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)  # vendor-neutral DeviceModel
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    compliance_pct: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    analysed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # set by the check engine
    checks_run: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    parser_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")
    created_at: Mapped[datetime] = _now()


# ---------------------------------------------------------------- check catalogue & compliance
class Check(Base):
    __tablename__ = "checks"
    __table_args__ = (_in("severity", SEVERITIES, "ck_checks_severity"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)  # e.g. ABH-MGMT-001
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    cvss: Mapped[Decimal] = mapped_column(Numeric(3, 1), nullable=False)
    category: Mapped[str] = mapped_column(String(40), nullable=False)
    roles: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    impact: Mapped[str] = mapped_column(Text, nullable=False)
    remediation: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)  # {summary, cli: {vendor: text}}
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


class ComplianceFramework(Base):
    __tablename__ = "compliance_frameworks"

    id: Mapped[str] = mapped_column(String(16), primary_key=True)  # cis, pci, nist, iso
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    version: Mapped[str] = mapped_column(String(40), nullable=False)


class ComplianceControl(Base):
    __tablename__ = "compliance_controls"

    framework_id: Mapped[str] = mapped_column(ForeignKey("compliance_frameworks.id", ondelete="CASCADE"), primary_key=True)
    control_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    section: Mapped[str] = mapped_column(String(200), nullable=False)
    assessable: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)  # false = needs process evidence


class CheckControlMap(Base):
    __tablename__ = "check_control_map"
    __table_args__ = (
        ForeignKeyConstraint(
            ["framework_id", "control_id"],
            ["compliance_controls.framework_id", "compliance_controls.control_id"],
            ondelete="CASCADE",
            name="fk_check_control_map_control",
        ),
    )

    check_id: Mapped[str] = mapped_column(ForeignKey("checks.id", ondelete="CASCADE"), primary_key=True)
    framework_id: Mapped[str] = mapped_column(String(16), primary_key=True)
    control_id: Mapped[str] = mapped_column(String(32), primary_key=True)


class ScoringOverride(Base):
    """Organisation-wide severity override for a check."""

    __tablename__ = "scoring_overrides"
    __table_args__ = (_in("severity", SEVERITIES, "ck_scoring_overrides_severity"),)

    check_id: Mapped[str] = mapped_column(ForeignKey("checks.id", ondelete="CASCADE"), primary_key=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


# ---------------------------------------------------------------- results
class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        _in("severity", SEVERITIES, "ck_findings_severity"),
        _in("status", FINDING_STATUSES, "ck_findings_status"),
        _in("work_state", WORK_STATES, "ck_findings_work_state"),
        UniqueConstraint("device_id", "check_id", "instance_key", name="uq_findings_device_check_instance"),
        Index("ix_findings_assessment_status", "assessment_id", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False)
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    check_id: Mapped[str] = mapped_column(ForeignKey("checks.id"), nullable=False)
    # Distinguishes several hits of one check on one device (e.g. two shadowed rules). Empty for single hits.
    instance_key: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    severity: Mapped[str] = mapped_column(String(16), nullable=False)  # check default at analysis time
    cvss: Mapped[Decimal] = mapped_column(Numeric(3, 1), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="open")
    evidence: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)  # [{line, text}]
    detail: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")  # what exactly was found
    fix_cli: Mapped[str | None] = mapped_column(Text)  # instance-specific commands; else the catalogue's
    # Remediation tracking. due_date overrides the organisation's due-date rule for the finding's severity.
    owner_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    due_date: Mapped[date | None] = mapped_column(Date)
    work_state: Mapped[str] = mapped_column(String(16), nullable=False, default="todo", server_default="todo")
    # Set when a run of an updated configuration no longer finds it: the proof of fix.
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _now()
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class FindingStatusChange(Base):
    __tablename__ = "finding_status_history"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    from_status: Mapped[str] = mapped_column(String(16), nullable=False)
    to_status: Mapped[str] = mapped_column(String(16), nullable=False)
    comment: Mapped[str] = mapped_column(Text, nullable=False, default="")
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    at: Mapped[datetime] = _now()


class FindingEvent(Base):
    """Remediation timeline of a finding: assigned, due date set, work progress, notes, verified fixed, reopened."""

    __tablename__ = "finding_events"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    kind: Mapped[str] = mapped_column(String(24), nullable=False)
    detail: Mapped[str] = mapped_column(Text, nullable=False, default="")
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    at: Mapped[datetime] = _now()


class ExposureResult(Base):
    __tablename__ = "exposure_results"

    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), primary_key=True)
    zones: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    matrix: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    exposed_services: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)
    computed_at: Mapped[datetime] = _now()


class Report(Base):
    __tablename__ = "reports"
    __table_args__ = (
        _in("type", ("executive", "technical", "compliance", "remediation", "device", "changes"), "ck_reports_type"),
        _in("format", ("pdf", "docx", "html", "csv", "json"), "ck_reports_format"),
        _in("status", JOB_STATUSES, "ck_reports_status"),
        _in("state", ("draft", "reviewed", "approved"), "ck_reports_state"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True)
    type: Mapped[str] = mapped_column(String(16), nullable=False)
    format: Mapped[str] = mapped_column(String(8), nullable=False)
    options: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="queued")
    file_path: Mapped[str | None] = mapped_column(String(500))
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = _now()
    # Document control: version of this template's document, and its review/approval state.
    version: Mapped[str] = mapped_column(String(20), nullable=False, default="0.1", server_default="0.1")
    state: Mapped[str] = mapped_column(String(12), nullable=False, default="draft", server_default="draft")
    reviewed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    approved_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Branding(Base):
    """The assessing organisation shown on every report (single row, id 1)."""

    __tablename__ = "branding"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    organisation: Mapped[str] = mapped_column(String(200), nullable=False, default="ABH2 Technologies")
    logo: Mapped[bytes | None] = mapped_column(LargeBinary, deferred=True)
    logo_mime: Mapped[str | None] = mapped_column(String(40))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class Job(Base):
    """Background work (parsing, analysis, report generation). Picked up by the worker process."""

    __tablename__ = "jobs"
    __table_args__ = (
        _in("status", JOB_STATUSES, "ck_jobs_status"),
        Index("ix_jobs_status_created", "status", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    assessment_id: Mapped[str | None] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"))
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="queued")
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    result: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = _now()
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Updated every few seconds while a run is alive, so a run whose process died can be told apart from a slow one.
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Set by a user to stop a run; the runner checks it between steps.
    cancel_requested: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")


class JobEvent(Base):
    """One line of a job's live activity log (an assessment run's progress, checks, findings and results)."""

    __tablename__ = "job_events"
    __table_args__ = (
        UniqueConstraint("job_id", "seq", name="uq_job_events_job_seq"),
        _in("level", ("info", "success", "warning", "finding", "violation", "error"), "ck_job_events_level"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    job_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("jobs.id", ondelete="CASCADE"), nullable=False)
    seq: Mapped[int] = mapped_column(Integer, nullable=False)
    at: Mapped[datetime] = _now()
    level: Mapped[str] = mapped_column(String(16), nullable=False)
    phase: Mapped[str] = mapped_column(String(24), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    data: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)


class AppSetting(Base):
    """Organisation-wide settings changed in the app (for example data retention), as key → JSON value."""

    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[Any] = mapped_column(JSONB, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


# ---------------------------------------------------------------- change validation
VALIDATION_VERDICTS = ("pass", "fail", "report")


class ChangeValidation(Base):
    """Summary of one change validation (a proposed config checked before deployment). The proposed config itself is not kept."""

    __tablename__ = "change_validations"
    __table_args__ = (_in("verdict", VALIDATION_VERDICTS, "ck_change_validations_verdict"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True)
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), nullable=False)
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    file_name: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    via: Mapped[str] = mapped_column(String(8), nullable=False, default="web")  # web | api
    policy: Mapped[str] = mapped_column(String(8), nullable=False)
    verdict: Mapped[str] = mapped_column(String(8), nullable=False)
    counts: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    reasons: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    created_at: Mapped[datetime] = _now()


# ---------------------------------------------------------------- hardening baselines
class Baseline(Base):
    """An organisation's hardening baseline for one platform: rules made from a golden configuration (app/baselines.py)."""

    __tablename__ = "baselines"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    platform: Mapped[str] = mapped_column(String(40), nullable=False)  # DeviceFacts.os, e.g. "IOS XE"
    roles: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)  # empty = every role
    hostname_pattern: Mapped[str] = mapped_column(String(120), nullable=False, default="*")  # glob on the device hostname
    source: Mapped[str] = mapped_column(String(16), nullable=False, default="golden")  # golden | imported
    rules: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = _now()
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


# ---------------------------------------------------------------- custom checks
class CustomCheck(Base):
    """A check written by the organisation in the check builder (app/checks/custom.py). Ids look like CUS-001."""

    __tablename__ = "custom_checks"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    impact: Mapped[str] = mapped_column(Text, nullable=False, default="")
    fix: Mapped[str] = mapped_column(Text, nullable=False, default="")
    cli: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")
    vector: Mapped[str] = mapped_column(String(80), nullable=False, default="")  # CVSS v3.1 base vector, optional
    platforms: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)  # DeviceFacts.os values; empty = all
    roles: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)  # empty = all
    scope: Mapped[str] = mapped_column(String(200), nullable=False, default="")  # block the conditions apply in, e.g. "line vty"
    conditions: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)
    compliance: Mapped[list[list[str]]] = mapped_column(JSONB, nullable=False, default=list)  # [[framework, control], ...]
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = _now()
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


# ---------------------------------------------------------------- custom compliance frameworks
class CustomFramework(Base):
    """A framework defined by the organisation (built in the app or imported from CSV). Published into
    compliance_frameworks / compliance_controls / check_control_map so assessments and reports use it like a built-in one."""

    __tablename__ = "custom_frameworks"

    id: Mapped[str] = mapped_column(String(16), primary_key=True)  # "x-" + short name
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    version: Mapped[str] = mapped_column(String(40), nullable=False, default="")
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    controls: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)  # [{id, title, section, assessable, checks}]
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = _now()
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


# ---------------------------------------------------------------- config collectors
class Collector(Base):
    """Imports saved configuration files from a folder on the server (or a backup tool's Git working copy) into an
    assessment. Reads files only: no device logins, no scanning (app/collectors.py)."""

    __tablename__ = "collectors"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    kind: Mapped[str] = mapped_column(String(8), nullable=False, default="folder")  # folder | git
    path: Mapped[str] = mapped_column(String(500), nullable=False)  # relative to the collector root
    pattern: Mapped[str] = mapped_column(String(120), nullable=False, default="*")
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True)
    interval_minutes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)  # 0 = only when asked
    run_after: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)  # start an assessment run when something changed
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    state: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)  # {relative path: sha256} seen last time
    last_pull_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_status: Mapped[str] = mapped_column(String(8), nullable=False, default="never")  # never | ok | warning | error
    last_message: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = _now()


class CollectorPull(Base):
    __tablename__ = "collector_pulls"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    collector_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("collectors.id", ondelete="CASCADE"), nullable=False, index=True)
    at: Mapped[datetime] = _now()
    trigger: Mapped[str] = mapped_column(String(12), nullable=False, default="manual")  # manual | schedule
    found: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    changed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    imported: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    errors: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    commit: Mapped[str] = mapped_column(String(40), nullable=False, default="")
    run_job_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))


# ---------------------------------------------------------------- integrations
class TicketLink(Base):
    """A finding's ticket in Jira or ServiceNow (app/integrations.py)."""

    __tablename__ = "ticket_links"
    __table_args__ = (UniqueConstraint("finding_id", "system", name="uq_ticket_links_finding_system"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    system: Mapped[str] = mapped_column(String(16), nullable=False)  # jira | servicenow
    key: Mapped[str] = mapped_column(String(64), nullable=False)  # PROJ-123 / INC0012345
    remote_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")  # ServiceNow sys_id
    url: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    remote_status: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    done: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = _now()
    synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


# ---------------------------------------------------------------- schedules, drift and alerts
class Schedule(Base):
    """Run an assessment on a schedule (app/schedules.py). Times are in the server's ABH2_TIMEZONE."""

    __tablename__ = "schedules"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True)
    frequency: Mapped[str] = mapped_column(String(8), nullable=False, default="weekly")  # daily | weekly | monthly
    hour: Mapped[int] = mapped_column(Integer, nullable=False, default=2)
    minute: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    weekday: Mapped[int] = mapped_column(Integer, nullable=False, default=0)  # 0 = Monday
    day_of_month: Mapped[int] = mapped_column(Integer, nullable=False, default=1)  # 1-28
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_job_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    last_message: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = _now()


class DriftEvent(Base):
    """A device's configuration changed: a newer export replaced the previous one. The diff is stored with secrets masked."""

    __tablename__ = "drift_events"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True)
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), nullable=False)
    at: Mapped[datetime] = _now()
    old_file: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    new_file: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    added: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    removed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    diff: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)  # [{kind, text}] masked, capped
    new_findings: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    fixed_findings: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    source: Mapped[str] = mapped_column(String(16), nullable=False, default="upload")  # upload | collector


class AlertMessage(Base):
    """Outbox: an alert waiting to be sent, or sent, to the configured channels (app/alerts.py)."""

    __tablename__ = "alert_messages"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    at: Mapped[datetime] = _now()
    kind: Mapped[str] = mapped_column(String(24), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False, default="")
    data: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    status: Mapped[str] = mapped_column(String(8), nullable=False, default="pending")  # pending | sent | failed
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    results: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)  # channel -> "ok" or error
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
