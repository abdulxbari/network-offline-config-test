"""Dashboard, exposure and compliance for an assessment."""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ..analysis import compliance as comp
from ..analysis.summary import dashboard, exposure
from ..db import get_db
from ..models import Assessment, Check, ComplianceControl, Device, Finding, User
from ..security import current_user

router = APIRouter(prefix="/api/assessments/{assessment_id}", tags=["analysis"])


def _check(db: Session, assessment_id: str) -> None:
    if not db.get(Assessment, assessment_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Assessment not found.")


@router.get("/summary")
def get_summary(assessment_id: str, _: User = Depends(current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    _check(db, assessment_id)
    return dashboard(db, assessment_id)


@router.get("/exposure")
def get_exposure(assessment_id: str, _: User = Depends(current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    _check(db, assessment_id)
    return exposure(db, assessment_id)


@router.get("/priorities")
def get_priorities(assessment_id: str, _: User = Depends(current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    """Open findings ranked by what to fix first, and the attack paths they open."""
    from ..analysis import priorities
    from .network import _graph

    _check(db, assessment_id)
    return priorities.compute(db, assessment_id, _graph(db, assessment_id))


@router.get("/compliance")
def get_frameworks(assessment_id: str, _: User = Depends(current_user), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    _check(db, assessment_id)
    c = comp.compute(db, assessment_id)
    return [fw.summary() for fw in c.frameworks]


@router.get("/compliance/{framework_id}")
def get_controls(assessment_id: str, framework_id: str, _: User = Depends(current_user),
                 db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    _check(db, assessment_id)
    fw = next((f for f in comp.compute(db, assessment_id, [framework_id]).frameworks if f.id == framework_id), None)
    if fw is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Framework not found.")
    rows = db.execute(select(Finding.id, Finding.detail, Finding.status, Device.hostname, Finding.check_id)
                      .join(Device, Device.id == Finding.device_id).where(Finding.assessment_id == assessment_id))
    info = {fid: {"id": str(fid), "detail": detail, "status": st, "hostname": host, "checkId": chk} for fid, detail, st, host, chk in rows}
    return [{"id": c.id, "title": c.title, "section": c.section, "result": c.result, "evidence": c.evidence,
             "findingIds": [str(x) for x in c.finding_ids], "deviceIds": [str(x) for x in c.device_ids],
             "findings": [info[x] for x in c.finding_ids if x in info]} for c in fw.controls]


@router.get("/search")
def search(assessment_id: str, q: str = Query(min_length=2, max_length=100), _: User = Depends(current_user),
           db: Session = Depends(get_db)) -> dict[str, list[dict[str, Any]]]:
    """Find devices, findings and compliance controls in an assessment by name, hostname, check ID or text."""
    _check(db, assessment_id)
    like = f"%{q.strip().lower()}%"
    devices = db.execute(select(Device.id, Device.hostname, Device.vendor, Device.os, Device.role)
                         .where(Device.assessment_id == assessment_id, func.lower(Device.hostname).like(like)).limit(8))
    findings = db.execute(
        select(Finding.id, Finding.check_id, Finding.detail, Finding.severity, Finding.status, Device.hostname, Check.title)
        .join(Device, Device.id == Finding.device_id).join(Check, Check.id == Finding.check_id)
        .where(Finding.assessment_id == assessment_id,
               or_(func.lower(Check.title).like(like), func.lower(Finding.check_id).like(like), func.lower(Finding.detail).like(like),
                   func.lower(Device.hostname).like(like)))
        .order_by(Finding.status != "open").limit(12))
    controls = db.execute(select(ComplianceControl.framework_id, ComplianceControl.control_id, ComplianceControl.title)
                          .where(or_(func.lower(ComplianceControl.control_id).like(like), func.lower(ComplianceControl.title).like(like))).limit(8))
    return {
        "devices": [{"id": str(i), "hostname": h, "vendor": v, "os": o, "role": r} for i, h, v, o, r in devices],
        "findings": [{"id": str(i), "checkId": c, "detail": d, "severity": s, "status": st, "hostname": h, "title": t}
                     for i, c, d, s, st, h, t in findings],
        "controls": [{"framework": f, "id": c, "title": t} for f, c, t in controls],
    }
