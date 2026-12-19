from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from ..analysis.compliance import compute
from ..db import get_db
from ..models import Assessment, ConfigFile, Device, Finding, Job, ScoringOverride, User
from ..schemas import AssessmentCreateIn, AssessmentOut, AssessmentUpdateIn, RunSummary
from ..security import audit, client_ip, current_user, require_role

router = APIRouter(prefix="/api/assessments", tags=["assessments"])


def _summaries(db: Session, ids: list[str] | None = None) -> list[AssessmentOut]:
    """Assessments with device and open-finding counts. Severity overrides apply to the critical + high count."""
    devices = (
        select(Device.assessment_id, func.count().label("n"),
               func.avg(case((Device.analysed_at.is_not(None), Device.compliance_pct))).label("pct"),
               func.sum(case((Device.analysed_at.is_(None), 1), else_=0)).label("pending"))
        .group_by(Device.assessment_id).subquery()
    )
    files = select(ConfigFile.assessment_id, func.count().label("n")).group_by(ConfigFile.assessment_id).subquery()
    effective = func.coalesce(ScoringOverride.severity, Finding.severity)
    findings = (
        select(
            Finding.assessment_id,
            func.count().label("open"),
            func.sum(case((effective.in_(("critical", "high")), 1), else_=0)).label("crit_high"),
        )
        .outerjoin(ScoringOverride, ScoringOverride.check_id == Finding.check_id)
        .where(Finding.status == "open")
        .group_by(Finding.assessment_id)
        .subquery()
    )
    q = (
        select(Assessment, devices.c.n, devices.c.pct, findings.c.open, findings.c.crit_high, devices.c.pending, files.c.n)
        .outerjoin(devices, devices.c.assessment_id == Assessment.id)
        .outerjoin(files, files.c.assessment_id == Assessment.id)
        .outerjoin(findings, findings.c.assessment_id == Assessment.id)
        .order_by(Assessment.created_at.desc())
    )
    if ids is not None:
        q = q.where(Assessment.id.in_(ids))
    out = []
    rows = list(db.execute(q))
    # Latest run and latest finished run per assessment, in two queries for the whole list.
    latest = {j.assessment_id: j for j in db.scalars(
        select(Job).where(Job.kind == "assessment_run").distinct(Job.assessment_id).order_by(Job.assessment_id, Job.created_at.desc()))}
    latest_done = {j.assessment_id: j for j in db.scalars(
        select(Job).where(Job.kind == "assessment_run", Job.status == "done").distinct(Job.assessment_id)
        .order_by(Job.assessment_id, Job.created_at.desc()))}
    for a, n, pct, open_, crit, pending, nfiles in rows:
        item = AssessmentOut.model_validate(a)
        item.device_count = n or 0
        item.open_findings = open_ or 0
        item.critical_high = int(crit or 0)
        item.files = nfiles or 0
        item.has_client_logo = a.client_logo_mime is not None
        # Share of compliance checks passed, for the frameworks chosen on this assessment.
        item.compliance_pct = (compute(db, a.id).overall_pct or 0) if pct is not None else 0
        run = latest.get(a.id)
        if run:
            item.last_run = RunSummary(id=run.id, status=run.status, progress=(run.result or {}).get("progress", 0),
                                       started_at=run.started_at, finished_at=run.finished_at)
        done = latest_done.get(a.id)
        if done:
            item.last_complete_run = RunSummary(id=done.id, status=done.status, progress=100, started_at=done.started_at, finished_at=done.finished_at)
        item.needs_run = bool(pending)
        out.append(item)
    return out


def _get(db: Session, assessment_id: str) -> Assessment:
    a = db.get(Assessment, assessment_id)
    if not a:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Assessment not found.")
    return a


def _check_previous(db: Session, assessment_id: str | None, previous_id: str | None) -> None:
    if previous_id is None:
        return
    if previous_id == assessment_id:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "An assessment can't be compared with itself.")
    if not db.get(Assessment, previous_id):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "The previous assessment doesn't exist.")


@router.get("", response_model=list[AssessmentOut], response_model_by_alias=True)
def list_assessments(archived: bool = False, _: User = Depends(current_user), db: Session = Depends(get_db)) -> list[AssessmentOut]:
    """Assessments, newest first. Archived ones only when asked for."""
    return [a for a in _summaries(db) if archived or a.status != "archived"]


def _check_frameworks(db: Session, ids: list[str]) -> None:
    from ..models import ComplianceFramework

    known = {f for (f,) in db.execute(select(ComplianceFramework.id))}
    unknown = [i for i in ids if i not in known]
    if unknown:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"Unknown framework: {', '.join(unknown)}.")


@router.post("", response_model=AssessmentOut, status_code=status.HTTP_201_CREATED)
def create_assessment(body: AssessmentCreateIn, request: Request, user: User = Depends(require_role("auditor")),
                      db: Session = Depends(get_db)) -> AssessmentOut:
    _check_previous(db, None, body.previous_assessment_id)
    _check_frameworks(db, body.frameworks)
    a = Assessment(name=body.name.strip(), client=body.client.strip(), previous_assessment_id=body.previous_assessment_id,
                   environment=list(dict.fromkeys(body.environment)), frameworks=list(dict.fromkeys(body.frameworks)), created_by=user.id)
    db.add(a)
    db.flush()
    audit(db, "assessment_created", user, target_type="assessment", target_id=a.id, ip=client_ip(request))
    db.commit()
    return _summaries(db, [a.id])[0]


@router.get("/{assessment_id}", response_model=AssessmentOut)
def get_assessment(assessment_id: str, _: User = Depends(current_user), db: Session = Depends(get_db)) -> AssessmentOut:
    _get(db, assessment_id)
    return _summaries(db, [assessment_id])[0]


@router.patch("/{assessment_id}", response_model=AssessmentOut)
def update_assessment(assessment_id: str, body: AssessmentUpdateIn, request: Request,
                      user: User = Depends(require_role("auditor")), db: Session = Depends(get_db)) -> AssessmentOut:
    a = _get(db, assessment_id)
    changes = body.model_dump(exclude_unset=True)
    if "previous_assessment_id" in changes:
        _check_previous(db, assessment_id, changes["previous_assessment_id"])
    if changes.get("frameworks"):
        _check_frameworks(db, changes["frameworks"])
    for k, v in changes.items():
        if k in ("environment", "frameworks") and v is not None:
            v = list(dict.fromkeys(v))
        setattr(a, k, v.strip() if isinstance(v, str) and k in ("name", "client") else v)
    audit(db, "assessment_updated", user, target_type="assessment", target_id=a.id, detail=changes, ip=client_ip(request))
    db.commit()
    return _summaries(db, [a.id])[0]


@router.delete("/{assessment_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_assessment(assessment_id: str, request: Request, user: User = Depends(require_role("admin")),
                      db: Session = Depends(get_db)) -> None:
    a = _get(db, assessment_id)
    audit(db, "assessment_deleted", user, target_type="assessment", target_id=a.id,
          detail={"name": a.name, "client": a.client}, ip=client_ip(request))
    db.delete(a)
    db.commit()


