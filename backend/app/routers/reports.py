"""Report generation, history and download. Files are written under data_dir/reports, never served by path."""

import re
import uuid
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import FileResponse, HTMLResponse, Response
from pydantic import Field, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_db
from ..models import Assessment, Job, Report, User
from ..reports.data import ReportOptions, build
from ..reports.render import RENDERERS, to_html, to_pdf
from ..schemas import ApiModel
from ..security import audit, client_ip, current_user, require_role

router = APIRouter(tags=["reports"])


class ReportIn(ApiModel):
    type: str = Field(pattern="^(executive|technical|compliance|remediation|device|changes)$")
    device_ids: list[str] = Field(default_factory=list, max_length=500)
    format: str = Field(pattern="^(pdf|docx|html|csv|json)$")
    frameworks: list[str] = Field(default_factory=lambda: ["cis", "pci", "nist", "iso"], max_length=10)
    min_severity: str = Field(default="medium", pattern="^(critical|high|medium|low|info)$")
    include_evidence: bool = True
    include_remediation: bool = True
    client_name: str = Field(default="", max_length=200)
    prepared_by: str = Field(default="", max_length=200)
    classification: str = Field(default="Confidential", pattern="^(Confidential|Restricted|Internal)$")
    version: str = Field(default="", max_length=20)
    reviewed_by: str = Field(default="", max_length=200)
    approved_by: str = Field(default="", max_length=200)


class ReportOut(ApiModel):
    id: uuid.UUID
    type: str
    format: str
    status: str
    version: str = "0.1"
    state: str = "draft"
    reviewed_by: str | None = None
    reviewed_at: datetime | None = None
    approved_by: str | None = None
    approved_at: datetime | None = None
    created_by_id: uuid.UUID | None = None
    file_name: str
    size: int
    created_at: datetime
    created_by: str | None
    download_url: str


def _dir() -> Path:
    d = get_settings().data_dir / "reports"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _file_name(a: Assessment, r: Report) -> str:
    def slug(s: str) -> str:
        return re.sub(r"[^A-Za-z0-9]+", "-", s).strip("-")[:60] or "report"

    client = r.options.get("client_name") or a.client
    return f"ABH2_{slug(client)}_{slug(a.name)}_{r.type}_{r.created_at:%Y-%m-%d}.{r.format}"


def _name(db: Session, uid: uuid.UUID | None) -> str | None:
    u = db.get(User, uid) if uid else None
    return u.name if u else None


def _out(r: Report, a: Assessment, creator: str | None, db: Session | None = None) -> ReportOut:
    path = _dir() / (r.file_path or "")
    return ReportOut(id=r.id, type=r.type, format=r.format, status=r.status, file_name=_file_name(a, r),
                     size=path.stat().st_size if r.file_path and path.is_file() else 0, created_at=r.created_at,
                     created_by=creator, download_url=f"/api/reports/{r.id}/download", version=r.version, state=r.state,
                     reviewed_by=_name(db, r.reviewed_by) if db else None, reviewed_at=r.reviewed_at,
                     approved_by=_name(db, r.approved_by) if db else None, approved_at=r.approved_at, created_by_id=r.created_by)


def _bump(version: str, major: bool = False) -> str:
    try:
        ma, mi = (int(x) for x in (version.split(".") + ["0"])[:2])
    except ValueError:
        return "1.0" if major else "0.1"
    return f"{ma + 1}.0" if major else f"{ma}.{mi + 1}"


def next_version(db: Session, assessment_id: str, report_type: str) -> str:
    """Drafts are 0.1, 0.2… A draft re-exported in another format keeps its number until new results arrive; after an
    approval the next draft is 1.1, and approving it makes 2.0."""
    def key(r: Report) -> tuple[int, int, int, datetime]:
        try:
            ma, mi = (int(x) for x in (r.version.split(".") + ["0"])[:2])
        except ValueError:
            ma = mi = 0
        return (ma, mi, r.state == "approved", r.created_at)

    done = list(db.scalars(select(Report).where(Report.assessment_id == assessment_id, Report.type == report_type, Report.status == "done")))
    if not done:
        return "0.1"
    last = max(done, key=key)  # the highest version (approved wins a tie)
    if last.state == "draft":
        newer = db.scalar(select(Job.finished_at).where(Job.assessment_id == assessment_id, Job.kind == "assessment_run",
                                                         Job.status == "done").order_by(Job.finished_at.desc()).limit(1))
        return last.version if newer is None or newer <= last.created_at else _bump(last.version)
    return _bump(last.version)


def document_control(db: Session, r: Report) -> dict:
    """Version history of this template's document for the assessment, and this report's review and approval."""
    rows = db.scalars(select(Report).where(Report.assessment_id == r.assessment_id, Report.type == r.type, Report.status == "done",
                                           Report.created_at <= r.created_at).order_by(Report.created_at)).all()
    hist: dict[str, dict] = {}
    for x in [*rows, r]:
        h = hist.setdefault(x.version, {"version": x.version, "date": x.created_at.astimezone().strftime("%d %b %Y"),
                                        "author": _name(db, x.created_by) or "", "description": "Draft"})
        if x.state == "approved" and x.approved_at:
            h["description"] = f"Approved by {_name(db, x.approved_by)} on {x.approved_at.astimezone():%d %b %Y}"
        elif x.state == "reviewed" and x.reviewed_at and h["description"] == "Draft":
            h["description"] = f"Reviewed by {_name(db, x.reviewed_by)} on {x.reviewed_at.astimezone():%d %b %Y}"
    fmt = lambda d: d.astimezone().strftime("%d %b %Y") if d else ""
    return {"version": r.version, "state": r.state, "history": list(hist.values()),
            "reviewedBy": _name(db, r.reviewed_by) or "", "reviewedAt": fmt(r.reviewed_at),
            "approvedBy": _name(db, r.approved_by) or "", "approvedAt": fmt(r.approved_at)}


def _render(db: Session, a: Assessment, r: Report, opts: ReportOptions, author: str) -> None:
    render, _ = RENDERERS[r.format]
    content = render(build(db, a.id, opts, author, document_control(db, r)))
    name = f"{r.id}.{r.format}"
    (_dir() / name).write_bytes(content)
    r.file_path = name


def make_report(db: Session, a: Assessment, report_type: str, fmt: str, opts: ReportOptions, user: User, ip: str | None) -> Report:
    """Render and store a report file. Used by the Reports API and by assessment runs."""
    version = opts.version.strip() or next_version(db, a.id, report_type)
    r = Report(assessment_id=a.id, type=report_type, format=fmt, options=opts.model_dump(), status="running", created_by=user.id,
               version=version, state="draft")
    db.add(r)
    db.flush()
    try:
        _render(db, a, r, opts, user.name)
    except Exception:
        r.status = "failed"
        db.commit()
        raise
    r.status = "done"
    audit(db, "report_generated", user, target_type="assessment", target_id=a.id,
          detail={"report": str(r.id), "type": r.type, "format": r.format}, ip=ip)
    db.commit()
    db.refresh(r)
    return r


@router.post("/api/assessments/{assessment_id}/reports", response_model=ReportOut, status_code=status.HTTP_201_CREATED)
def create_report(assessment_id: str, body: ReportIn, request: Request, background: bool = False, user: User = Depends(current_user),
                  db: Session = Depends(get_db)) -> ReportOut:
    """Generate a report. With background=true it is queued (status "queued"); poll the report list until it is "done"."""
    a = db.get(Assessment, assessment_id)
    if not a:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Assessment not found.")
    fields = body.model_dump(exclude={"format"}, exclude_unset=True)
    fields.setdefault("frameworks", list(a.frameworks))  # default to the frameworks chosen for the assessment
    opts = ReportOptions(**{**ReportIn(type=body.type, format=body.format).model_dump(exclude={"format"}), **fields})
    if background:
        r = Report(assessment_id=a.id, type=body.type, format=body.format, options=opts.model_dump(), status="queued",
                   created_by=user.id, version=opts.version.strip() or next_version(db, a.id, body.type), state="draft")
        db.add(r)
        db.flush()
        job = Job(kind="report", assessment_id=a.id, status="queued", payload={"report_id": str(r.id), "user_id": str(user.id),
                                                                                "ip": client_ip(request)})
        db.add(job)
        db.commit()
        from ..runs import dispatch

        dispatch(job.id)
        return _out(r, a, user.name, db)
    try:
        r = make_report(db, a, body.type, body.format, opts, user, client_ip(request))
    except Exception as e:
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "The report could not be generated. The error has been logged.") from e
    return _out(r, a, user.name, db)


def execute_report_job(job_id: uuid.UUID) -> None:
    """Render a queued report (worker or background thread)."""
    from datetime import UTC

    from ..db import session_factory

    with session_factory()() as db:
        job = db.get(Job, job_id)
        if job is None:
            return
        r = db.get(Report, uuid.UUID(job.payload["report_id"]))
        user = db.get(User, uuid.UUID(job.payload["user_id"]))
        a = db.get(Assessment, r.assessment_id) if r else None
        if r is None or user is None or a is None:
            job.status, job.error = "failed", "The report or its author no longer exists."
            db.commit()
            return
        job.status, job.started_at, r.status = "running", datetime.now(UTC), "running"
        db.commit()
        try:
            _render(db, a, r, ReportOptions(**r.options), user.name)
            r.status, job.status = "done", "done"
            audit(db, "report_generated", user, target_type="assessment", target_id=a.id,
                  detail={"report": str(r.id), "type": r.type, "format": r.format, "background": True}, ip=job.payload.get("ip"))
        except Exception as e:  # noqa: BLE001
            db.rollback()
            r = db.get(Report, r.id)
            job = db.get(Job, job_id)
            r.status, job.status, job.error = "failed", "failed", f"The report could not be generated: {e}"
        job.finished_at = datetime.now(UTC)
        db.commit()


@router.get("/api/assessments/{assessment_id}/reports/preview", response_class=HTMLResponse)
def preview_report(assessment_id: str, type: str = "technical", frameworks: str = "cis,pci,nist,iso", min_severity: str = "medium",
                   include_evidence: bool = True, include_remediation: bool = True, client_name: str = "", prepared_by: str = "",
                   classification: str = "Confidential", version: str = "", reviewed_by: str = "", approved_by: str = "",
                   format: str = "html", device_ids: str = "", user: User = Depends(current_user), db: Session = Depends(get_db)) -> Response:
    """The report exactly as it will be exported, as HTML for the in-app preview. Nothing is stored."""
    a = db.get(Assessment, assessment_id)
    if not a:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Assessment not found.")
    try:
        opts = ReportOptions(type=type, frameworks=[f for f in frameworks.split(",") if f], min_severity=min_severity,
                             include_evidence=include_evidence, include_remediation=include_remediation, client_name=client_name,
                             prepared_by=prepared_by, classification=classification, version=version, reviewed_by=reviewed_by, approved_by=approved_by,
                             device_ids=[d for d in device_ids.split(",") if d])
    except ValidationError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Invalid report options.") from e
    data = build(db, a.id, opts, user.name, {"version": opts.version.strip() or next_version(db, a.id, opts.type)})
    if format == "pdf":
        # The exact PDF, shown in the browser's viewer; nothing is stored.
        return Response(to_pdf(data), media_type="application/pdf",
                        headers={"Content-Disposition": f'inline; filename="preview-{opts.type}.pdf"', "Cache-Control": "no-store"})
    html = to_html(data)
    # Shown in a frame inside the app only; the report itself runs no scripts.
    return HTMLResponse(html, headers={
        "X-Frame-Options": "SAMEORIGIN",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; font-src data:; img-src data:; frame-ancestors 'self'; sandbox",
    })


@router.get("/api/assessments/{assessment_id}/reports", response_model=list[ReportOut])
def list_reports(assessment_id: str, _: User = Depends(current_user), db: Session = Depends(get_db)) -> list[ReportOut]:
    a = db.get(Assessment, assessment_id)
    if not a:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Assessment not found.")
    rows = db.execute(select(Report, User.name).outerjoin(User, User.id == Report.created_by)
                      .where(Report.assessment_id == assessment_id, Report.status == "done").order_by(Report.created_at.desc()))
    return [_out(r, a, name, db) for r, name in rows]


def _report(db: Session, report_id: uuid.UUID) -> tuple[Report, Assessment]:
    r = db.get(Report, report_id)
    a = db.get(Assessment, r.assessment_id) if r else None
    if not r or not a or r.status != "done" or not r.file_path:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Report not found.")
    return r, a


@router.get("/api/reports/{report_id}/download")
def download_report(report_id: uuid.UUID, request: Request, inline: bool = False, user: User = Depends(current_user),
                    db: Session = Depends(get_db)) -> FileResponse:
    r, a = _report(db, report_id)
    path = (_dir() / r.file_path).resolve()
    if _dir().resolve() not in path.parents or not path.is_file():
        raise HTTPException(status.HTTP_404_NOT_FOUND, "The report file is missing.")
    audit(db, "report_downloaded", user, target_type="assessment", target_id=a.id, detail={"report": str(r.id)}, ip=client_ip(request))
    db.commit()
    viewable = inline and r.format in ("pdf", "html")  # open in a browser tab instead of downloading
    headers = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
    if viewable and r.format == "html":
        headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; font-src data:; img-src data:; sandbox"
    return FileResponse(path, media_type=RENDERERS[r.format][1], filename=_file_name(a, r), headers=headers,
                        content_disposition_type="inline" if viewable else "attachment")


@router.post("/api/reports/{report_id}/review", response_model=ReportOut)
def review_report(report_id: uuid.UUID, request: Request, user: User = Depends(require_role("auditor")), db: Session = Depends(get_db)) -> ReportOut:
    """Record a peer review. The author can't review their own report."""
    r, a = _report(db, report_id)
    if r.created_by == user.id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Someone other than the author must review a report.")
    if r.state != "draft":
        raise HTTPException(status.HTTP_409_CONFLICT, "This report has already been reviewed.")
    r.state, r.reviewed_by, r.reviewed_at = "reviewed", user.id, datetime.now().astimezone()
    _render(db, a, r, ReportOptions(**r.options), _name(db, r.created_by) or "")
    audit(db, "report_reviewed", user, target_type="assessment", target_id=a.id, detail={"report": str(r.id), "version": r.version}, ip=client_ip(request))
    db.commit()
    return _out(r, a, _name(db, r.created_by), db)


@router.post("/api/reports/{report_id}/approve", response_model=ReportOut)
def approve_report(report_id: uuid.UUID, request: Request, user: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> ReportOut:
    """Approve for issue: the document becomes the next major version (0.3 → 1.0) and is locked."""
    r, a = _report(db, report_id)
    if r.created_by == user.id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Someone other than the author must approve a report.")
    if r.state == "approved":
        raise HTTPException(status.HTTP_409_CONFLICT, "This report is already approved.")
    if r.format in ("csv", "json"):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Only documents (PDF, Word, HTML) are approved; data exports carry no document control.")
    r.version = _bump(r.version, major=True)
    r.state, r.approved_by, r.approved_at = "approved", user.id, datetime.now().astimezone()
    _render(db, a, r, ReportOptions(**r.options), _name(db, r.created_by) or "")
    audit(db, "report_approved", user, target_type="assessment", target_id=a.id, detail={"report": str(r.id), "version": r.version}, ip=client_ip(request))
    db.commit()
    return _out(r, a, _name(db, r.created_by), db)


@router.get("/api/assessments/{assessment_id}/reports/next-version")
def get_next_version(assessment_id: str, type: str, _: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    return {"version": next_version(db, assessment_id, type)}


@router.delete("/api/reports/{report_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_report(report_id: uuid.UUID, request: Request, user: User = Depends(require_role("auditor")),
                  db: Session = Depends(get_db)) -> None:
    r, a = _report(db, report_id)
    if r.state == "approved" and user.role != "admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Approved reports can only be deleted by an admin.")
    if r.file_path:
        (_dir() / r.file_path).unlink(missing_ok=True)
    audit(db, "report_deleted", user, target_type="assessment", target_id=a.id, detail={"report": str(r.id)}, ip=client_ip(request))
    db.delete(r)
    db.commit()
