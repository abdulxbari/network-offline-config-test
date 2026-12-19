"""Findings, their status workflow, re-analysis and severity overrides."""

import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..checks.catalog import CHECK_BY_ID, platform_key
from ..cvss import environmental_score
from ..db import get_db
from ..models import Assessment, Check, CheckControlMap, Device, Finding, FindingStatusChange, ScoringOverride, User
from ..redact import redact_line
from ..schemas import (
    FindingBulkStatusIn,
    FindingHistoryOut,
    FindingOut,
    FindingStatusIn,
    ScoringIn,
    ScoringRow,
)
from ..security import audit, client_ip, current_user, require_role

router = APIRouter(tags=["findings"])
NEEDS_REASON = {"accepted", "false_positive"}


def finding_rows(db: Session, *, assessment_id: str | None = None, device_id: uuid.UUID | None = None,
                 finding_id: uuid.UUID | None = None) -> list[FindingOut]:
    q = (select(Finding, Check, Device, ScoringOverride.severity)
         .join(Check, Check.id == Finding.check_id)
         .join(Device, Device.id == Finding.device_id)
         .outerjoin(ScoringOverride, ScoringOverride.check_id == Finding.check_id))
    if assessment_id:
        q = q.where(Finding.assessment_id == assessment_id)
    if device_id:
        q = q.where(Finding.device_id == device_id)
    if finding_id:
        q = q.where(Finding.id == finding_id)
    rows = db.execute(q).all()
    maps: dict[str, list[dict]] = {}
    for m in db.scalars(select(CheckControlMap)):
        maps.setdefault(m.check_id, []).append({"framework": m.framework_id, "control": m.control_id})
    out = []
    for f, c, d, override in rows:
        cli_by_platform = c.remediation.get("cli", {})
        cli = f.fix_cli or cli_by_platform.get(platform_key(d.vendor, d.os)) or cli_by_platform.get("ios", "")
        cat = CHECK_BY_ID.get(c.id)
        vec = cat.vector if cat else ""
        req = {"high": "H", "low": "L"}.get(d.criticality, "M")
        env = environmental_score(vec, req, req, req) if vec else None
        out.append(FindingOut(
            id=f.id, check_id=c.id, title=c.title, severity=override or f.severity, default_severity=f.severity, cvss=float(f.cvss),
            category=c.category, device_id=d.id, hostname=d.hostname, vendor=d.vendor, os=d.os, status=f.status,  # type: ignore[arg-type]
            description=c.description, impact=c.impact, detail=f.detail, evidence=[{**e, "text": redact_line(e.get("text", ""))} for e in f.evidence or []],  # type: ignore[arg-type]
            remediation={"summary": c.remediation.get("summary", ""), "cli": cli}, compliance=maps.get(c.id, []),  # type: ignore[arg-type]
            created_at=f.created_at, updated_at=f.updated_at, cvss_vector=vec, env_score=env, criticality=d.criticality))
    return out


@router.get("/api/assessments/{assessment_id}/findings", response_model=list[FindingOut])
def list_findings(assessment_id: str, _: User = Depends(current_user), db: Session = Depends(get_db)) -> list[FindingOut]:
    if not db.get(Assessment, assessment_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Assessment not found.")
    return finding_rows(db, assessment_id=assessment_id)


@router.patch("/api/findings/{finding_id}", response_model=FindingOut)
def update_finding(finding_id: uuid.UUID, body: FindingStatusIn, request: Request, user: User = Depends(require_role("auditor")),
                   db: Session = Depends(get_db)) -> FindingOut:
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found.")
    comment = body.comment.strip()
    if body.status in NEEDS_REASON and len(comment) < 3:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Give a reason when accepting a risk or marking a false positive.")
    if body.status != f.status:
        db.add(FindingStatusChange(finding_id=f.id, from_status=f.status, to_status=body.status, comment=comment, user_id=user.id))
        audit(db, "finding_status_changed", user, target_type="finding", target_id=str(f.id),
              detail={"from": f.status, "to": body.status, "check": f.check_id}, ip=client_ip(request))
        f.status = body.status
    db.commit()
    return finding_rows(db, finding_id=f.id)[0]


@router.post("/api/assessments/{assessment_id}/findings/status")
def bulk_update(assessment_id: str, body: FindingBulkStatusIn, request: Request, user: User = Depends(require_role("auditor")),
                db: Session = Depends(get_db)) -> dict:
    """Set one status, with one reason, on many findings of an assessment. Each change is recorded in its history."""
    comment = body.comment.strip()
    if body.status in NEEDS_REASON and len(comment) < 3:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Give a reason when accepting a risk or marking a false positive.")
    found = list(db.scalars(select(Finding).where(Finding.assessment_id == assessment_id, Finding.id.in_(body.ids))))
    if len(found) != len(set(body.ids)):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Some findings are not in this assessment.")
    changed = 0
    for f in found:
        if f.status != body.status:
            db.add(FindingStatusChange(finding_id=f.id, from_status=f.status, to_status=body.status, comment=comment, user_id=user.id))
            f.status = body.status
            changed += 1
    audit(db, "finding_status_bulk_changed", user, target_type="assessment", target_id=assessment_id,
          detail={"to": body.status, "count": changed}, ip=client_ip(request))
    db.commit()
    return {"changed": changed}


@router.get("/api/findings/{finding_id}/history", response_model=list[FindingHistoryOut])
def finding_history(finding_id: uuid.UUID, _: User = Depends(current_user), db: Session = Depends(get_db)) -> list[FindingHistoryOut]:
    if not db.get(Finding, finding_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found.")
    rows = db.execute(select(FindingStatusChange, User.name).outerjoin(User, User.id == FindingStatusChange.user_id)
                      .where(FindingStatusChange.finding_id == finding_id).order_by(FindingStatusChange.at.desc()))
    return [FindingHistoryOut(from_status=h.from_status, to_status=h.to_status, comment=h.comment, user_name=name, at=h.at) for h, name in rows]


@router.post("/api/assessments/{assessment_id}/reanalyse", status_code=status.HTTP_202_ACCEPTED)
def reanalyse(assessment_id: str, request: Request, user: User = Depends(require_role("auditor")), db: Session = Depends(get_db)) -> dict:
    """Kept for API clients: starts a regular assessment run (with its log and reports) and returns it."""
    from .runs import create_run

    return create_run(assessment_id, request, user, db)


@router.get("/api/settings/scoring", response_model=list[ScoringRow])
def get_scoring(_: User = Depends(current_user), db: Session = Depends(get_db)) -> list[ScoringRow]:
    rows = db.execute(select(Check, ScoringOverride.severity).outerjoin(ScoringOverride, ScoringOverride.check_id == Check.id)
                      .where(Check.enabled.is_(True)).order_by(Check.id))
    return [ScoringRow(check_id=c.id, title=c.title, category=c.category, default_severity=c.severity, severity=o or c.severity)  # type: ignore[arg-type]
            for c, o in rows]


@router.put("/api/settings/scoring", response_model=list[ScoringRow])
def put_scoring(body: list[ScoringIn], request: Request, user: User = Depends(require_role("admin")),
                db: Session = Depends(get_db)) -> list[ScoringRow]:
    checks = {c.id: c for c in db.scalars(select(Check))}
    unknown = [r.check_id for r in body if r.check_id not in checks]
    if unknown:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"Unknown checks: {', '.join(unknown[:5])}")
    db.execute(delete(ScoringOverride))
    changed = {}
    for r in body:
        if r.severity != checks[r.check_id].severity:
            db.add(ScoringOverride(check_id=r.check_id, severity=r.severity, updated_by=user.id))
            changed[r.check_id] = r.severity
    audit(db, "scoring_updated", user, detail={"overrides": changed}, ip=client_ip(request))
    db.commit()
    return get_scoring(user, db)
