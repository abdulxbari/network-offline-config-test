"""Assessment runs and their live activity log."""

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import Assessment, Job, JobEvent, User
from ..runs import KIND, NothingToRun, RunInProgress, mark_if_stale, start_run
from ..security import audit, client_ip, current_user, require_role

router = APIRouter(tags=["runs"])


def job_out(db: Session, job: Job, after: int = 0, limit: int = 500) -> dict:
    events = db.scalars(select(JobEvent).where(JobEvent.job_id == job.id, JobEvent.seq > after).order_by(JobEvent.seq).limit(limit)).all()
    r = job.result or {}
    return {
        "id": str(job.id), "kind": job.kind, "assessmentId": job.assessment_id, "status": job.status, "error": job.error,
        "progress": r.get("progress", 0), "phase": r.get("phase", "queued"), "counts": r.get("counts", {}), "reports": r.get("reports", []),
        "compliance": r.get("compliance"), "frameworkScores": r.get("frameworkScores", {}), "findings": r.get("findings"),
        "seconds": r.get("seconds"), "frameworks": (job.payload or {}).get("frameworks", []),
        "cancelRequested": job.cancel_requested, "comparable": "snapshot" in r,
        "createdAt": job.created_at.isoformat(), "startedAt": job.started_at.isoformat() if job.started_at else None,
        "finishedAt": job.finished_at.isoformat() if job.finished_at else None,
        "events": [{"seq": e.seq, "at": e.at.isoformat(), "level": e.level, "phase": e.phase, "message": e.message, "data": e.data} for e in events],
        "lastSeq": events[-1].seq if events else after,
    }


@router.post("/api/assessments/{assessment_id}/runs", status_code=status.HTTP_202_ACCEPTED)
def create_run(assessment_id: str, request: Request, user: User = Depends(require_role("auditor")), db: Session = Depends(get_db)) -> dict:
    a = db.get(Assessment, assessment_id)
    if not a:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Assessment not found.")
    try:
        job = start_run(db, a, user, client_ip(request))
    except RunInProgress as e:
        raise HTTPException(status.HTTP_409_CONFLICT, {"message": str(e), "jobId": str(e.job_id)}) from None
    except NothingToRun as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from None
    audit(db, "assessment_run_started", user, target_type="assessment", target_id=a.id,
          detail={"run": str(job.id), "frameworks": list(a.frameworks)}, ip=client_ip(request))
    db.commit()
    return job_out(db, job)


@router.get("/api/assessments/{assessment_id}/runs")
def list_runs(assessment_id: str, _: User = Depends(current_user), db: Session = Depends(get_db)) -> list[dict]:
    jobs = db.scalars(select(Job).where(Job.assessment_id == assessment_id, Job.kind == KIND).order_by(Job.created_at.desc()).limit(10)).all()
    return [{k: v for k, v in job_out(db, mark_if_stale(db, j), limit=0).items() if k != "events"} for j in jobs]


@router.post("/api/jobs/{job_id}/cancel")
def cancel_run(job_id: uuid.UUID, request: Request, user: User = Depends(require_role("auditor")), db: Session = Depends(get_db)) -> dict:
    job = db.get(Job, job_id)
    if not job:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Run not found.")
    if job.status not in ("queued", "running"):
        raise HTTPException(status.HTTP_409_CONFLICT, "This run has already finished.")
    job.cancel_requested = True
    audit(db, "assessment_run_cancelled", user, target_type="assessment", target_id=job.assessment_id, detail={"run": str(job.id)},
          ip=client_ip(request))
    db.commit()
    return {"status": "cancelling"}


@router.get("/api/assessments/{assessment_id}/runs/compare")
def compare_runs(assessment_id: str, base: uuid.UUID, target: uuid.UUID, _: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    """What changed between two finished runs: findings that are new, fixed, or still open."""
    runs = {j.id: j for j in db.scalars(select(Job).where(Job.id.in_([base, target]), Job.assessment_id == assessment_id, Job.kind == KIND))}
    if base not in runs or target not in runs:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Run not found.")
    snaps = {k: (j.result or {}).get("snapshot") for k, j in runs.items()}
    if snaps[base] is None or snaps[target] is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Only finished runs can be compared.")
    a = {x["key"]: x for x in snaps[base]}
    b = {x["key"]: x for x in snaps[target]}
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

    def srt(xs: list[dict]) -> list[dict]:
        return sorted(xs, key=lambda x: (order.get(x["severity"], 9), x["hostname"], x["checkId"]))

    return {"base": str(base), "target": str(target),
            "new": srt([v for k, v in b.items() if k not in a]), "fixed": srt([v for k, v in a.items() if k not in b]),
            "unchanged": len(set(a) & set(b))}


@router.get("/api/jobs/{job_id}")
def get_job(job_id: uuid.UUID, after: int = Query(0, ge=0), _: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    job = db.get(Job, job_id)
    if not job:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Run not found.")
    return job_out(db, mark_if_stale(db, job), after)


