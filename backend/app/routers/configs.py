"""Config import, imported files, devices and their parsed model."""

import hashlib
import io
import uuid
import zipfile

from fastapi import APIRouter, Depends, HTTPException, Request, UploadFile, status
from fastapi.responses import PlainTextResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..checks.engine import analyse_device
from ..crypto import seal, unseal
from ..db import get_db
from ..models import Assessment, ConfigFile, Device, Finding, ScoringOverride, User
from ..parsing import MAX_BYTES, parse_config
from ..parsing.contexts import split_fortios, split_panos
from ..parsing.detect import decode
from ..parsing.model import DeviceFacts
from ..parsing.view import build_view
from ..redact import redact_text
from ..schedules import finish_drift, record_drift
from ..schemas import (
    ArchiveImportOut,
    ConfigFileOut,
    DeviceDetailOut,
    DeviceOut,
    DeviceUpdateIn,
    IdentifyOut,
    ImportOut,
    SeverityCounts,
)
from ..security import audit, client_ip, current_user, require_role
from .findings import finding_rows

router = APIRouter(tags=["configs"])


def _assessment(db: Session, assessment_id: str) -> Assessment:
    a = db.get(Assessment, assessment_id)
    if not a:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Assessment not found.")
    return a


async def _read_limited(file: UploadFile) -> bytes:
    data = await file.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, f"File is larger than {MAX_BYTES // (1024 * 1024)} MB.")
    return data


class DuplicateConfig(Exception):
    pass


def split_contexts(name: str, data: bytes) -> list[tuple[str, bytes, str | None]]:
    """A multi-VDOM FortiGate or multi-vsys PAN-OS export becomes one (file name, content, context) per virtual firewall."""
    if data[:4096].lstrip().startswith((b"<?xml", b"<config")):
        parts = split_panos(data)
        if parts:
            return [(f"{name} [vsys {v}]", b, v) for v, b in parts]
    elif b"config global" in data and b"config vdom" in data:
        parts = split_fortios(decode(data))
        if parts and len(parts) > 1:
            return [(f"{name} [vdom {v}]", t.encode(), v) for v, t in parts]
    return [(name, data, None)]


def store_config_all(db: Session, a: Assessment, name: str, data: bytes, user_id: uuid.UUID | None, analyse: bool = True,
                     replace: bool = True, source: str = "upload") -> list[tuple]:
    """store_config for each virtual firewall in the file (usually just one)."""
    return [store_config(db, a, n, d, user_id, analyse, replace, context=ctx, source=source) for n, d, ctx in split_contexts(name, data)]


def store_config(db: Session, a: Assessment, name: str, data: bytes, user_id: uuid.UUID | None, analyse: bool = True,
                 replace: bool = True, context: str | None = None, source: str = "upload"):
    """Save a config file, parse it, create the device and run the checks. Shared by upload and the dev seed.

    With replace (the default), a newer export of a device already in the assessment (same hostname and vendor) takes the
    old file's place: the device keeps its identity, so finding statuses and history carry over to the next run.
    """
    digest = hashlib.sha256(data).hexdigest()
    existing = db.scalar(select(ConfigFile).where(ConfigFile.assessment_id == a.id, ConfigFile.sha256 == digest))
    if existing:
        raise DuplicateConfig(f"This file is already in the assessment as {existing.file_name}"
                              + (f" ({existing.hostname})." if existing.hostname else "."))
    outcome = parse_config(data)
    det, facts = outcome.detection, outcome.facts
    if facts and context:
        facts.hostname = f"{facts.hostname}/{context}"  # each virtual firewall is its own device
    cf = ConfigFile(assessment_id=a.id, file_name=name, size=len(data), sha256=digest, content=seal(data),
                    vendor=det.vendor, os=det.os, os_version=det.version or None,
                    hostname=(facts.hostname if facts else det.hostname),
                    parse_status=outcome.status, parse_warnings=outcome.warnings or ([outcome.message] if outcome.status == "failed" else []),
                    uploaded_by=user_id)
    db.add(cf)
    db.flush()
    device, findings, drift = None, 0, None
    cf.replaced = None  # type: ignore[attr-defined]
    started = db.scalar(select(func.now()))  # the database's clock: new findings are stamped with the transaction's time
    if facts:
        if facts.hostname == "unknown":
            facts.hostname = name.rsplit(".", 1)[0]
        old = db.scalar(select(Device).where(Device.assessment_id == a.id, Device.hostname == facts.hostname,
                                             Device.vendor == facts.vendor)) if replace else None
        if old is not None:
            previous = db.get(ConfigFile, old.config_file_id)
            device = old
            device.config_file_id, device.os, device.version, device.role, device.site = cf.id, facts.os, facts.version, facts.role, facts.site
            device.model, device.analysed_at = facts.model_dump(mode="json"), None
            db.flush()
            if previous is not None:
                cf.replaced = previous.file_name  # type: ignore[attr-defined]
                # Config drift: what changed since the previous export of this device (secrets masked).
                drift = record_drift(db, device, decode(unseal(previous.content)), decode(data), previous.file_name, name, source)
                db.delete(previous)
        else:
            device = Device(assessment_id=a.id, config_file_id=cf.id, hostname=facts.hostname, vendor=facts.vendor,
                            os=facts.os, version=facts.version, role=facts.role, site=facts.site,
                            model=facts.model_dump(mode="json"))
            db.add(device)
        db.flush()
        if analyse:
            findings = analyse_device(db, device, decode(data))
            if drift is not None:
                db.flush()
                finish_drift(db, drift, device, started)
    if a.status in ("draft", "complete"):
        a.status = "in_progress"  # new input: earlier results no longer cover everything
    return cf, device, outcome, findings


@router.post("/api/assessments/{assessment_id}/configs", response_model=ImportOut, status_code=status.HTTP_201_CREATED)
async def import_config(assessment_id: str, file: UploadFile, request: Request, analyse: bool = True,
                        user: User = Depends(require_role("auditor")), db: Session = Depends(get_db)) -> ImportOut:
    """Upload one config. With analyse=false (the wizard) it is only validated and parsed; checks run in the assessment run."""
    a = _assessment(db, assessment_id)
    data = await _read_limited(file)
    name = (file.filename or "config.txt").replace("\\", "/").rsplit("/", 1)[-1][:255] or "config.txt"
    try:
        stored = store_config_all(db, a, name, data, user.id, analyse=analyse)
    except DuplicateConfig as e:
        raise HTTPException(status.HTTP_409_CONFLICT, str(e)) from None
    cf, device, outcome, findings = stored[0]
    det = outcome.detection
    audit(db, "config_imported", user, target_type="assessment", target_id=a.id,
          detail={"file": name, "sha256": cf.sha256, "status": outcome.status, "vendor": det.vendor, "os": det.os}, ip=client_ip(request))
    db.commit()
    out = _import_out(cf, device, outcome, findings, cf.file_name, len(data))
    if len(stored) > 1:
        out.contexts = [s[0].hostname for s in stored]
        out.message = f"Split into {len(stored)} virtual firewalls: {', '.join(out.contexts)}. Each is assessed as its own device."
    return out


def _import_out(cf: ConfigFile, device: Device | None, outcome, findings: int, name: str, size: int) -> ImportOut:
    det = outcome.detection
    return ImportOut(config_id=cf.id, device_id=device.id if device else None, file_name=name, size=size,
                     vendor=det.vendor, os=det.os, hostname=cf.hostname, status=outcome.status,  # type: ignore[arg-type]
                     message=outcome.message, warnings=outcome.warnings, findings=findings, replaced=getattr(cf, "replaced", None))


ZIP_MAX_FILES = 500
ZIP_MAX_TOTAL = 200 * 1024 * 1024  # uncompressed, across the archive
ZIP_MAX_RATIO = 200  # compression ratio above this is treated as a zip bomb


@router.post("/api/assessments/{assessment_id}/configs/archive", response_model=ArchiveImportOut, status_code=status.HTTP_201_CREATED)
async def import_archive(assessment_id: str, file: UploadFile, request: Request, analyse: bool = False,
                         user: User = Depends(require_role("auditor")), db: Session = Depends(get_db)) -> ArchiveImportOut:
    """Upload a .zip of config exports. Each file inside is validated like a single upload; folders are flattened."""
    a = _assessment(db, assessment_id)
    raw = await file.read(ZIP_MAX_TOTAL // 4 + 1)
    if len(raw) > ZIP_MAX_TOTAL // 4:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, f"Archive is larger than {ZIP_MAX_TOTAL // 4 // (1024 * 1024)} MB.")
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw))
        entries = [i for i in zf.infolist() if not i.is_dir()]
    except zipfile.BadZipFile:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "This is not a valid .zip file.") from None
    if len(entries) > ZIP_MAX_FILES:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"The archive has more than {ZIP_MAX_FILES} files.")
    out = ArchiveImportOut()
    total = 0
    for info in entries:
        name = info.filename.replace("\\", "/").rsplit("/", 1)[-1][:255]
        if not name or name.startswith(".") or "__MACOSX/" in info.filename:
            continue  # macOS metadata and hidden files
        if info.flag_bits & 0x1:
            out.skipped.append({"file": name, "reason": "Encrypted entries are not supported."})
            continue
        if info.file_size > MAX_BYTES:
            out.skipped.append({"file": name, "reason": f"Larger than {MAX_BYTES // (1024 * 1024)} MB."})
            continue
        if info.compress_size and info.file_size / info.compress_size > ZIP_MAX_RATIO:
            out.skipped.append({"file": name, "reason": "Unusually high compression; skipped for safety."})
            continue
        with zf.open(info) as fh:
            data = fh.read(MAX_BYTES + 1)  # never trust the declared size
        total += len(data)
        if len(data) > MAX_BYTES or total > ZIP_MAX_TOTAL:
            out.skipped.append({"file": name, "reason": "Too large once extracted."})
            continue
        try:
            with db.begin_nested():
                stored = store_config_all(db, a, name, data, user.id, analyse=analyse)
        except DuplicateConfig as e:
            out.skipped.append({"file": name, "reason": str(e)})
            continue
        for cf, device, outcome, findings in stored:
            out.imported.append(_import_out(cf, device, outcome, findings, cf.file_name, cf.size))
    audit(db, "config_archive_imported", user, target_type="assessment", target_id=a.id,
          detail={"archive": (file.filename or "")[:255], "imported": len(out.imported), "skipped": len(out.skipped)}, ip=client_ip(request))
    db.commit()
    return out


def platform_of(vendor: str | None, os: str | None, role: str | None) -> str | None:
    """The wizard's platform key for a detected vendor and OS."""
    if vendor == "cisco":
        if os == "ASA":
            return "cisco-asa"
        if os == "NX-OS":
            return "cisco-nxos"
        return "cisco-wlc" if role == "wireless" else "cisco-ios"
    return vendor


def _counts(model: dict | None) -> tuple[int, int]:
    if not model:
        return 0, 0
    return len(model.get("interfaces") or []), sum(len(a.get("entries") or []) for a in model.get("acls") or [])


@router.get("/api/assessments/{assessment_id}/configs", response_model=list[ConfigFileOut])
def list_configs(assessment_id: str, _: User = Depends(current_user), db: Session = Depends(get_db)) -> list[ConfigFileOut]:
    _assessment(db, assessment_id)
    rows = db.execute(
        select(ConfigFile, Device).outerjoin(Device, Device.config_file_id == ConfigFile.id)
        .where(ConfigFile.assessment_id == assessment_id).order_by(ConfigFile.uploaded_at.desc())
    )
    out = []
    for cf, device in rows:
        item = ConfigFileOut.model_validate(cf)
        if device:
            item.device_id, item.role, item.analysed = device.id, device.role, device.analysed_at is not None
            item.interfaces, item.rules = _counts(device.model)
        item.platform = platform_of(cf.vendor, cf.os, item.role)
        out.append(item)
    return out


@router.post("/api/identify", response_model=IdentifyOut)
async def identify(file: UploadFile, _: User = Depends(current_user)) -> IdentifyOut:
    """Inspect a file and say what it is. Nothing is stored."""
    data = await _read_limited(file)
    outcome = parse_config(data)
    det, facts = outcome.detection, outcome.facts
    model = facts.model_dump() if facts else None
    ifaces, rules = _counts(model)
    role = facts.role if facts else None
    return IdentifyOut(file_name=(file.filename or "config.txt").replace("\\", "/").rsplit("/", 1)[-1][:255], size=len(data),
                       vendor=det.vendor, os=det.os, version=det.version or None, hostname=det.hostname, role=role,
                       platform=platform_of(det.vendor, det.os, role), status=outcome.status,  # type: ignore[arg-type]
                       message=outcome.message, warnings=outcome.warnings, interfaces=ifaces, rules=rules)


@router.delete("/api/configs/{config_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_config(config_id: uuid.UUID, request: Request, user: User = Depends(require_role("auditor")),
                  db: Session = Depends(get_db)) -> None:
    cf = db.get(ConfigFile, config_id)
    if not cf:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "File not found.")
    audit(db, "config_deleted", user, target_type="assessment", target_id=cf.assessment_id,
          detail={"file": cf.file_name, "hostname": cf.hostname}, ip=client_ip(request))
    db.delete(cf)  # the device and its findings go with it
    db.commit()


RISK_WEIGHT = {"critical": 25, "high": 10, "medium": 4, "low": 1, "info": 0}


def _risk(c: SeverityCounts | None) -> int:
    """0-100 from open findings (after severity overrides): critical 25, high 10, medium 4, low 1."""
    if c is None:
        return 0
    return min(100, sum(getattr(c, k) * w for k, w in RISK_WEIGHT.items()))


def _device_rows(db: Session, assessment_id: str, device_id: uuid.UUID | None = None) -> list[DeviceOut]:
    effective = func.coalesce(ScoringOverride.severity, Finding.severity)
    counts_q = (
        select(Finding.device_id, effective.label("sev"), func.count())
        .outerjoin(ScoringOverride, ScoringOverride.check_id == Finding.check_id)
        .where(Finding.assessment_id == assessment_id, Finding.status == "open")
        .group_by(Finding.device_id, effective)
    )
    counts: dict[uuid.UUID, SeverityCounts] = {}
    for dev_id, sev, n in db.execute(counts_q):
        setattr(counts.setdefault(dev_id, SeverityCounts()), sev, n)

    from ..analysis.compliance import compute

    device_pct = compute(db, assessment_id).device_pct
    q = select(Device, ConfigFile).join(ConfigFile, ConfigFile.id == Device.config_file_id).where(Device.assessment_id == assessment_id)
    if device_id:
        q = q.where(Device.id == device_id)
    out = []
    for d, cf in db.execute(q.order_by(Device.hostname)):
        out.append(DeviceOut(id=d.id, hostname=d.hostname, vendor=d.vendor, os=d.os, version=d.version, role=d.role, site=d.site,
                             file_name=cf.file_name, config_file_id=cf.id, parse_status=cf.parse_status,
                             parse_warnings=cf.parse_warnings, imported_at=cf.uploaded_at,
                             findings=counts.get(d.id, SeverityCounts()), risk_score=_risk(counts.get(d.id)),
                             compliance_pct=device_pct.get(d.id, 0), analysed_at=d.analysed_at, criticality=d.criticality,
                             features=(d.model or {}).get("features") or {}))
    return out


@router.get("/api/assessments/{assessment_id}/devices", response_model=list[DeviceOut])
def list_devices(assessment_id: str, _: User = Depends(current_user), db: Session = Depends(get_db)) -> list[DeviceOut]:
    _assessment(db, assessment_id)
    return _device_rows(db, assessment_id)


def _device(db: Session, assessment_id: str, device_id: uuid.UUID) -> Device:
    d = db.get(Device, device_id)
    if not d or d.assessment_id != assessment_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Device not found in this assessment.")
    return d


@router.get("/api/assessments/{assessment_id}/devices/{device_id}", response_model=DeviceDetailOut)
def get_device(assessment_id: str, device_id: uuid.UUID, _: User = Depends(current_user),
               db: Session = Depends(get_db)) -> DeviceDetailOut:
    d = _device(db, assessment_id, device_id)
    findings = finding_rows(db, device_id=d.id)
    view = build_view(DeviceFacts.model_validate(d.model)) if d.model else None
    if view and d.analysed_at:
        _mark_issues(view, findings)
    return DeviceDetailOut(device=_device_rows(db, assessment_id, d.id)[0], model=view,
                           findings=[f.model_dump(mode="json", by_alias=True) for f in findings])


RULE_FLAGS = {"ABH-FW-001": "any-any", "ABH-FW-002": "shadowed", "ABH-FW-003": "redundant"}


def _mark_issues(view: dict, findings: list) -> None:
    """Mark rows on the device tabs that an open finding points at. Rows without a finding get no judgement."""
    open_ = [f for f in findings if f.status == "open"]
    issue_lines = {e.line for f in open_ for e in f.evidence}
    for section in ("aaa", "logging", "snmp", "crypto"):
        for row in view[section]:
            if set(row.get("lines") or []) & issue_lines:
                row["ok"] = False
    flag_lines: dict[int, set[str]] = {}
    for f in open_:
        if f.check_id in RULE_FLAGS and f.evidence:
            flag_lines.setdefault(f.evidence[-1].line, set()).add(RULE_FLAGS[f.check_id])
        if f.check_id == "ABH-LOG-002":
            for e in f.evidence:
                flag_lines.setdefault(e.line, set()).add("no-log")
    for r in view["rules"]:
        r["flags"] = sorted(set(r["flags"]) | flag_lines.get(r.get("line") or -1, set()))


@router.patch("/api/assessments/{assessment_id}/devices/{device_id}", response_model=DeviceOut)
def update_device(assessment_id: str, device_id: uuid.UUID, body: DeviceUpdateIn, request: Request,
                  user: User = Depends(require_role("auditor")), db: Session = Depends(get_db)) -> DeviceOut:
    """Set a device's business criticality (CVSS environmental scoring) or site."""
    d = _device(db, assessment_id, device_id)
    changes = body.model_dump(exclude_none=True)
    for k, v in changes.items():
        setattr(d, k, v.strip() if isinstance(v, str) and k == "site" else v)
    audit(db, "device_updated", user, target_type="device", target_id=str(d.id), detail=changes, ip=client_ip(request))
    db.commit()
    return next(r for r in _device_rows(db, assessment_id) if r.id == d.id)


@router.get("/api/assessments/{assessment_id}/devices/{device_id}/source", response_class=PlainTextResponse)
def device_source(assessment_id: str, device_id: uuid.UUID, request: Request, reveal: bool = False, user: User = Depends(current_user),
                  db: Session = Depends(get_db)) -> PlainTextResponse:
    """The device's configuration with secrets masked. Admins may ask for the raw file (reveal=true); that is audited separately."""
    if reveal and user.role != "admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only admins can view configurations with secrets shown.")
    d = _device(db, assessment_id, device_id)
    cf = db.get(ConfigFile, d.config_file_id)
    assert cf is not None


    audit(db, "config_secrets_revealed" if reveal else "config_viewed", user, target_type="device", target_id=str(d.id), ip=client_ip(request))
    db.commit()
    text = decode(unseal(cf.content))
    return PlainTextResponse(text if reveal else redact_text(text), headers={"Content-Disposition": f'inline; filename="{cf.file_name}"'})
