"""Scheduled runs, config drift history, and alert settings."""

import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import Response
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import alerts as al
from .. import schedules as sch
from ..db import get_db
from ..models import Assessment, Device, DriftEvent, Schedule, User
from ..schemas import ApiModel
from ..security import audit, client_ip, current_user, require_role

router = APIRouter(tags=["automation"])


# ---------------------------------------------------------------- schedules
class ScheduleIn(ApiModel):
    assessment_id: str = Field(min_length=1, max_length=40)
    frequency: Literal["daily", "weekly", "monthly"] = "weekly"
    hour: int = Field(default=2, ge=0, le=23)
    minute: int = Field(default=0, ge=0, le=59)
    weekday: int = Field(default=0, ge=0, le=6)
    day_of_month: int = Field(default=1, ge=1, le=28)
    enabled: bool = True


def _names(db: Session) -> dict[str, str]:
    return {a.id: f"{a.client} · {a.name}" for a in db.scalars(select(Assessment))}


@router.get("/api/schedules")
def list_schedules(_: User = Depends(current_user), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    names = _names(db)
    return [sch.summary(s, names.get(s.assessment_id, "")) for s in db.scalars(select(Schedule).order_by(Schedule.created_at))]


def _apply(s: Schedule, body: ScheduleIn) -> None:
    for k, v in body.model_dump().items():
        setattr(s, k, v)
    s.next_run_at = sch.next_run(s, datetime.now(UTC)) if s.enabled else None


@router.post("/api/schedules", status_code=status.HTTP_201_CREATED)
def create_schedule(body: ScheduleIn, request: Request, user: User = Depends(require_role("auditor")), db: Session = Depends(get_db)) -> dict[str, Any]:
    if not db.get(Assessment, body.assessment_id):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Choose an assessment to run.")
    s = Schedule(created_by=user.id, last_message="")
    _apply(s, body)
    db.add(s)
    db.flush()
    audit(db, "schedule_created", user, target_type="schedule", target_id=str(s.id), detail={"assessment": s.assessment_id, "when": sch.describe(s)},
          ip=client_ip(request))
    db.commit()
    return sch.summary(s, _names(db).get(s.assessment_id, ""))


@router.put("/api/schedules/{schedule_id}")
def update_schedule(schedule_id: uuid.UUID, body: ScheduleIn, request: Request, user: User = Depends(require_role("auditor")),
                    db: Session = Depends(get_db)) -> dict[str, Any]:
    s = db.get(Schedule, schedule_id)
    if not s:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Schedule not found.")
    if not db.get(Assessment, body.assessment_id):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Choose an assessment to run.")
    _apply(s, body)
    s.created_by = user.id  # runs as the person who last set it up
    audit(db, "schedule_updated", user, target_type="schedule", target_id=str(s.id), detail={"when": sch.describe(s), "enabled": s.enabled},
          ip=client_ip(request))
    db.commit()
    return sch.summary(s, _names(db).get(s.assessment_id, ""))


@router.delete("/api/schedules/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_schedule(schedule_id: uuid.UUID, request: Request, user: User = Depends(require_role("auditor")), db: Session = Depends(get_db)) -> Response:
    s = db.get(Schedule, schedule_id)
    if not s:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Schedule not found.")
    audit(db, "schedule_deleted", user, target_type="schedule", target_id=str(s.id), ip=client_ip(request))
    db.delete(s)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ---------------------------------------------------------------- drift
@router.get("/api/assessments/{assessment_id}/drift")
def drift_list(assessment_id: str, _: User = Depends(current_user), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.execute(select(DriftEvent, Device.hostname).join(Device, Device.id == DriftEvent.device_id)
                      .where(DriftEvent.assessment_id == assessment_id).order_by(DriftEvent.id.desc()).limit(200))
    return [{"id": e.id, "at": e.at.isoformat(), "deviceId": str(e.device_id), "hostname": host, "oldFile": e.old_file, "newFile": e.new_file,
             "added": e.added, "removed": e.removed, "newFindings": e.new_findings, "fixedFindings": e.fixed_findings, "source": e.source}
            for e, host in rows]


@router.get("/api/drift/{event_id}")
def drift_detail(event_id: int, _: User = Depends(current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    e = db.get(DriftEvent, event_id)
    if not e:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Change not found.")
    d = db.get(Device, e.device_id)
    return {"id": e.id, "at": e.at.isoformat(), "hostname": d.hostname if d else "", "added": e.added, "removed": e.removed, "diff": e.diff,
            "truncated": len(e.diff) >= sch.MAX_DIFF}


# ---------------------------------------------------------------- alerts
class AlertsIn(ApiModel):
    rules: dict[str, bool] = Field(default_factory=dict)
    email: dict[str, Any] = Field(default_factory=dict)
    teams: dict[str, Any] = Field(default_factory=dict)
    slack: dict[str, Any] = Field(default_factory=dict)
    webhook: dict[str, Any] = Field(default_factory=dict)
    # Write-only secrets: None keeps the stored value, "" removes it.
    email_password: str | None = Field(default=None, max_length=1000)
    teams_url: str | None = Field(default=None, max_length=2000)
    slack_url: str | None = Field(default=None, max_length=2000)
    webhook_url: str | None = Field(default=None, max_length=2000)


@router.get("/api/alerts")
def get_alerts(_: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> dict[str, Any]:
    return {**al.public_config(db), "ruleLabels": al.RULES}


@router.put("/api/alerts")
def put_alerts(body: AlertsIn, request: Request, user: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        al.save_config(db, {"rules": body.rules, "email": body.email, "teams": body.teams, "slack": body.slack, "webhook": body.webhook},
                       {"email": body.email_password, "teams": body.teams_url, "slack": body.slack_url, "webhook": body.webhook_url})
    except al.AlertError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from None
    cfg = al.get_config(db)
    audit(db, "alerts_changed", user, detail={"rules": cfg["rules"], "channels": {c: bool(cfg[c]["enabled"]) for c in al.CHANNELS}},
          ip=client_ip(request))
    db.commit()
    return {**al.public_config(db), "ruleLabels": al.RULES}


class ChannelIn(ApiModel):
    channel: Literal["email", "teams", "slack", "webhook"]


@router.post("/api/alerts/test")
def test_alert(body: ChannelIn, _: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        return {"ok": True, "message": al.test_channel(db, body.channel)}
    except al.AlertError as e:
        return {"ok": False, "message": str(e)}


@router.get("/api/alerts/messages")
def alert_messages(_: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    return al.recent(db)
