"""API request and response shapes. Field names are camelCase on the wire to match frontend/src/api/types.ts."""

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel

Role = Literal["admin", "auditor", "viewer"]


def _email(v: str) -> str:
    # Lenient on purpose: offline sites use internal domains such as .local, .internal or .lan.
    v = v.strip().lower()
    local, _, domain = v.partition("@")
    if not local or not domain or " " in v or v.count("@") != 1 or domain.startswith(".") or domain.endswith("."):
        raise ValueError("Enter a valid email address.")
    return v


Email = Annotated[str, Field(min_length=3, max_length=254), AfterValidator(_email)]
AssessmentStatus = Literal["draft", "in_progress", "complete", "archived"]


class ApiModel(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True, from_attributes=True)


# ---------------------------------------------------------------- auth & users
class LoginIn(ApiModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)


class UserOut(ApiModel):
    id: uuid.UUID
    email: str
    name: str
    role: Role
    is_active: bool
    last_login_at: datetime | None = None
    auth_source: str = "local"
    totp_enabled: bool = False
    # Set on /me when an admin must set up two-factor sign-in before doing anything else.
    mfa_setup_required: bool = False


class MfaChallengeOut(ApiModel):
    mfa_required: bool = True
    ticket: str


class MfaVerifyIn(ApiModel):
    ticket: str = Field(min_length=10, max_length=200)
    code: str = Field(min_length=6, max_length=20)


class MfaCodeIn(ApiModel):
    code: str = Field(min_length=6, max_length=20)
    password: str = Field(default="", max_length=256)


class UserCreateIn(ApiModel):
    email: Email
    name: str = Field(min_length=1, max_length=120)
    role: Role = "auditor"
    password: str = Field(min_length=12, max_length=256)


class UserUpdateIn(ApiModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    role: Role | None = None
    is_active: bool | None = None


class PasswordChangeIn(ApiModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)


# ---------------------------------------------------------------- assessments
PLATFORMS = ("cisco-ios", "cisco-asa", "cisco-nxos", "cisco-wlc", "fortinet", "juniper", "paloalto")
FRAMEWORK_IDS = ("cis", "pci", "nist", "iso")
Platform = Literal["cisco-ios", "cisco-asa", "cisco-nxos", "cisco-wlc", "fortinet", "juniper", "paloalto"]
# Built-in framework ids, or a custom framework's ("x-…"); the assessments router checks they exist.
FrameworkId = Annotated[str, Field(min_length=2, max_length=16, pattern=r"^[a-z0-9][a-z0-9-]*$")]


class AssessmentCreateIn(ApiModel):
    name: str = Field(min_length=1, max_length=200)
    client: str = Field(min_length=1, max_length=200)
    previous_assessment_id: str | None = None
    environment: list[Platform] = Field(default_factory=list, max_length=7)
    frameworks: list[FrameworkId] = Field(default_factory=lambda: list(FRAMEWORK_IDS), min_length=1, max_length=20)


class AssessmentUpdateIn(ApiModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    client: str | None = Field(default=None, min_length=1, max_length=200)
    status: AssessmentStatus | None = None
    previous_assessment_id: str | None = None
    environment: list[Platform] | None = Field(default=None, max_length=7)
    frameworks: list[FrameworkId] | None = Field(default=None, min_length=1, max_length=20)


class RunSummary(ApiModel):
    id: uuid.UUID
    status: str
    progress: int = 0
    started_at: datetime | None = None
    finished_at: datetime | None = None


class AssessmentOut(ApiModel):
    id: str
    name: str
    client: str
    created_at: datetime
    status: AssessmentStatus
    previous_assessment_id: str | None = None
    device_count: int = 0
    open_findings: int = 0
    critical_high: int = 0
    compliance_pct: int = 0
    environment: list[str] = []
    frameworks: list[str] = []
    files: int = 0
    has_client_logo: bool = False
    last_run: RunSummary | None = None
    # The newest run that finished: its results and reports stay available even if a later run failed.
    last_complete_run: RunSummary | None = None
    # Devices imported or changed since the last completed run (their results are missing or out of date).
    needs_run: bool = False


class Message(ApiModel):
    detail: str


# ---------------------------------------------------------------- configs and devices
class ImportOut(ApiModel):
    config_id: uuid.UUID
    device_id: uuid.UUID | None
    file_name: str
    size: int
    vendor: str | None
    os: str | None
    hostname: str | None
    status: Literal["parsed", "warnings", "failed"]
    message: str
    warnings: list[str] = []
    findings: int = 0
    # Set when the file is a newer export of a device already in the assessment: that device now uses this file.
    replaced: str | None = None
    # Multi-VDOM / multi-vsys exports: the devices the file was split into.
    contexts: list[str] = []


class ArchiveImportOut(ApiModel):
    imported: list[ImportOut] = []
    skipped: list[dict[str, str]] = []  # {"file", "reason"}


class ConfigFileOut(ApiModel):
    id: uuid.UUID
    file_name: str
    size: int
    vendor: str | None
    os: str | None
    os_version: str | None
    hostname: str | None
    parse_status: str
    parse_warnings: list[str]
    uploaded_at: datetime
    device_id: uuid.UUID | None = None
    sha256: str = ""
    # Details of the device read from the file, for the wizard's validation view.
    platform: str | None = None
    role: str | None = None
    interfaces: int = 0
    rules: int = 0
    analysed: bool = False


class IdentifyOut(ApiModel):
    """What a file is, without storing it (the wizard's "not sure" helper)."""
    file_name: str
    size: int
    vendor: str | None
    os: str | None
    version: str | None
    hostname: str | None
    platform: str | None
    role: str | None
    status: Literal["parsed", "warnings", "failed"]
    message: str
    warnings: list[str] = []
    interfaces: int = 0
    rules: int = 0


class SeverityCounts(ApiModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0


class DeviceOut(ApiModel):
    id: uuid.UUID
    hostname: str
    vendor: str
    os: str
    version: str
    role: str
    site: str
    file_name: str
    config_file_id: uuid.UUID
    parse_status: str
    parse_warnings: list[str]
    imported_at: datetime
    findings: SeverityCounts
    risk_score: int
    compliance_pct: int
    analysed_at: datetime | None
    criticality: str = "medium"
    # Vulnerable-feature flags read from the config (web UI, SSL-VPN…), shown with known-vulnerability findings.
    features: dict[str, bool | None] = {}


class DeviceUpdateIn(ApiModel):
    criticality: Literal["high", "medium", "low"] | None = None
    site: str | None = Field(default=None, max_length=120)


class DeviceDetailOut(ApiModel):
    device: DeviceOut
    model: dict | None
    findings: list[dict] = []


# ---------------------------------------------------------------- findings and scoring
FindingStatus = Literal["open", "accepted", "false_positive", "fixed"]
Severity = Literal["critical", "high", "medium", "low", "info"]


class EvidenceLine(ApiModel):
    line: int
    text: str


class Remediation(ApiModel):
    summary: str
    cli: str


class ComplianceRef(ApiModel):
    framework: str
    control: str


class FindingOut(ApiModel):
    id: uuid.UUID
    check_id: str
    title: str
    severity: Severity
    default_severity: Severity
    cvss: float
    category: str
    device_id: uuid.UUID
    hostname: str
    vendor: str
    os: str
    status: FindingStatus
    description: str
    impact: str
    detail: str
    evidence: list[EvidenceLine]
    remediation: Remediation
    compliance: list[ComplianceRef]
    created_at: datetime
    updated_at: datetime
    cvss_vector: str = ""
    # CVSS environmental score for the device's criticality (equals the base score for medium criticality).
    env_score: float | None = None
    criticality: str = "medium"


class FindingStatusIn(ApiModel):
    status: FindingStatus
    comment: str = Field(default="", max_length=2000)


class FindingBulkStatusIn(FindingStatusIn):
    ids: list[uuid.UUID] = Field(min_length=1, max_length=1000)


class FindingHistoryOut(ApiModel):
    from_status: str
    to_status: str
    comment: str
    user_name: str | None
    at: datetime


class ScoringRow(ApiModel):
    check_id: str
    title: str
    category: str
    default_severity: Severity
    severity: Severity


class ScoringIn(ApiModel):
    check_id: str
    severity: Severity


class AnalysisOut(ApiModel):
    devices: int
    findings: int
