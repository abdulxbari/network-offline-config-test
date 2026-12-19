"""Config collectors (folder / backup-tool Git copy) and NetBox device-list import."""

import csv
import io
import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from fastapi.responses import Response
from pydantic import Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import collectors as col
from ..db import get_db
from ..models import Assessment, Collector, CollectorPull, Device, User
from ..schemas import ApiModel
from ..security import audit, client_ip, current_user, require_role

router = APIRouter(tags=["collectors"])


class CollectorIn(ApiModel):
    name: str = Field(min_length=2, max_length=120)
    kind: Literal["folder", "git"] = "folder"
    path: str = Field(default="", max_length=500)
    pattern: str = Field(default="*", min_length=1, max_length=120)
    assessment_id: str = Field(min_length=1, max_length=40)
    interval_minutes: int = Field(default=0, ge=0, le=7 * 24 * 60)
    run_after: bool = True
    enabled: bool = True


def _last(db: Session, ids: list[uuid.UUID]) -> dict[uuid.UUID, CollectorPull]:
    if not ids:
        return {}
    latest = select(CollectorPull.collector_id, func.max(CollectorPull.id).label("m")).where(CollectorPull.collector_id.in_(ids)) \
        .group_by(CollectorPull.collector_id).subquery()
    return {p.collector_id: p for p in db.scalars(select(CollectorPull).join(latest, CollectorPull.id == latest.c.m))}


@router.get("/api/collectors")
def list_collectors(_: User = Depends(current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    rows = db.execute(select(Collector, Assessment.client, Assessment.name).join(Assessment, Assessment.id == Collector.assessment_id)
                      .order_by(Collector.name)).all()
    last = _last(db, [c.id for c, _c, _n in rows])
    base = col.root()
    return {"root": str(base), "rootExists": base.is_dir(), "folders": col.list_folders(),
            "collectors": [col.summary(c, f"{client} · {name}", last.get(c.id)) for c, client, name in rows]}


def _validate(db: Session, body: CollectorIn) -> None:
    if not db.get(Assessment, body.assessment_id):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Choose an assessment for the collector to feed.")
    try:
        col.safe_dir(body.path)
    except col.CollectorError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from None
    if body.interval_minutes and body.interval_minutes < 15:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Pull at most every 15 minutes, or set 0 to pull only when asked.")


@router.post("/api/collectors", status_code=status.HTTP_201_CREATED)
def create_collector(body: CollectorIn, request: Request, user: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> dict[str, Any]:
    _validate(db, body)
    c = Collector(**body.model_dump(), created_by=user.id)
    c.path = body.path.strip().lstrip("/")
    db.add(c)
    db.flush()
    audit(db, "collector_created", user, target_type="collector", target_id=str(c.id), detail={"name": c.name, "path": c.path},
          ip=client_ip(request))
    db.commit()
    a = db.get(Assessment, c.assessment_id)
    return col.summary(c, f"{a.client} · {a.name}" if a else "", None)


@router.put("/api/collectors/{collector_id}")
def update_collector(collector_id: uuid.UUID, body: CollectorIn, request: Request, user: User = Depends(require_role("admin")),
                     db: Session = Depends(get_db)) -> dict[str, Any]:
    c = db.get(Collector, collector_id)
    if not c:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Collector not found.")
    _validate(db, body)
    moved = body.path.strip().lstrip("/") != c.path or body.pattern != c.pattern or body.assessment_id != c.assessment_id
    for k, v in body.model_dump().items():
        setattr(c, k, v)
    c.path = body.path.strip().lstrip("/")
    if moved:
        c.state = {}  # a different source: every file counts as new on the next pull
    audit(db, "collector_updated", user, target_type="collector", target_id=str(c.id), detail={"name": c.name}, ip=client_ip(request))
    db.commit()
    a = db.get(Assessment, c.assessment_id)
    return col.summary(c, f"{a.client} · {a.name}" if a else "", _last(db, [c.id]).get(c.id))


@router.delete("/api/collectors/{collector_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_collector(collector_id: uuid.UUID, request: Request, user: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> Response:
    c = db.get(Collector, collector_id)
    if not c:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Collector not found.")
    audit(db, "collector_deleted", user, target_type="collector", target_id=str(c.id), detail={"name": c.name}, ip=client_ip(request))
    db.delete(c)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/api/collectors/{collector_id}/pull")
def pull_now(collector_id: uuid.UUID, request: Request, user: User = Depends(require_role("auditor")), db: Session = Depends(get_db)) -> dict[str, Any]:
    c = db.get(Collector, collector_id)
    if not c:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Collector not found.")
    rec = col.pull(db, c, "manual", user)
    audit(db, "collector_pulled", user, target_type="collector", target_id=str(c.id),
          detail={"found": rec.found, "changed": rec.changed, "imported": rec.imported, "errors": len(rec.errors)}, ip=client_ip(request))
    db.commit()
    return col.pull_out(rec)


@router.get("/api/collectors/{collector_id}/pulls")
def pulls(collector_id: uuid.UUID, _: User = Depends(current_user), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    if not db.get(Collector, collector_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Collector not found.")
    return [col.pull_out(p) for p in db.scalars(select(CollectorPull).where(CollectorPull.collector_id == collector_id)
                                                .order_by(CollectorPull.id.desc()).limit(30))]


# ---------------------------------------------------------------- NetBox device list
@router.post("/api/assessments/{assessment_id}/netbox")
async def import_netbox(assessment_id: str, file: Annotated[UploadFile, File()], request: Request, user: User = Depends(require_role("auditor")),
                        db: Session = Depends(get_db)) -> dict[str, Any]:
    """Label devices from a NetBox device export (CSV): site, and criticality from a 'criticality' column or tag if present."""
    if not db.get(Assessment, assessment_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Assessment not found.")
    try:
        text = (await file.read(10 * 1024 * 1024)).decode("utf-8-sig")
    except UnicodeDecodeError:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Save the export as UTF-8 CSV.") from None
    rows = list(csv.DictReader(io.StringIO(text)))
    if not rows or not any(k and k.strip().lower() in ("name", "device") for k in rows[0]):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "This doesn't look like a NetBox device export: it needs a 'Name' column.")

    def col_of(r: dict[str, str], *names: str) -> str:
        for k, v in r.items():
            if k and k.strip().lower() in names:
                return (v or "").strip()
        return ""

    devices = {d.hostname.split("/")[0].lower(): d for d in db.scalars(select(Device).where(Device.assessment_id == assessment_id))}
    by_short = {h.split(".")[0]: d for h, d in devices.items()}
    matched, updated, unmatched = 0, 0, []
    for r in rows:
        name = col_of(r, "name", "device").lower()
        if not name:
            continue
        d = devices.get(name) or by_short.get(name.split(".")[0])
        if d is None:
            unmatched.append(name)
            continue
        matched += 1
        site = col_of(r, "site")
        crit = col_of(r, "criticality", "cf_criticality").lower()
        tags = col_of(r, "tags").lower()
        if not crit:
            crit = next((c for c in ("high", "medium", "low") if f"criticality-{c}" in tags or f"criticality:{c}" in tags), "")
        changed = False
        if site and site != d.site:
            d.site, changed = site[:120], True
        if crit in ("high", "medium", "low") and crit != d.criticality:
            d.criticality, changed = crit, True
        updated += changed
    audit(db, "netbox_imported", user, target_type="assessment", target_id=assessment_id,
          detail={"rows": len(rows), "matched": matched, "updated": updated}, ip=client_ip(request))
    db.commit()
    return {"rows": len(rows), "matched": matched, "updated": updated, "unmatched": unmatched[:50], "unmatchedCount": len(unmatched)}
