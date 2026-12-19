"""Remediation tracking: owners, due dates, progress, and proof of fix from a re-run of the updated configuration."""

import csv
import io
import uuid
from datetime import UTC, date, datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import StreamingResponse
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import AppSetting, Assessment, Finding, FindingEvent, FindingStatusChange, TicketLink, User
from ..schemas import ApiModel
from ..security import audit, client_ip, current_user, require_role

router = APIRouter(tags=["remediation"])

RULES_KEY = "remediation_due_days"
DEFAULT_RULES = {"critical": 7, "high": 30, "medium": 90, "low": 180, "info": 365}
SOON_DAYS = 7
WORK_LABEL = {"todo": "Open", "in_progress": "In progress", "ready": "Ready to verify"}


def due_rules(db: Session) -> dict[str, int]:
    row = db.get(AppSetting, RULES_KEY)
    return {**DEFAULT_RULES, **(row.value if row else {})}


def _state(f: Any) -> str:
    """One remediation state from the finding's status and work state."""
    if f.status == "fixed":
        return "verified" if f.verified_at else "ready"
    if f.status == "accepted":
        return "accepted"
    return f.work_state


def _rows(db: Session, assessment_id: str) -> list[dict[str, Any]]:
    from .findings import finding_rows

    rules = due_rules(db)
    extra = {f.id: f for f in db.scalars(select(Finding).where(Finding.assessment_id == assessment_id))}
    owners = {u.id: u.name for u in db.scalars(select(User))}
    tickets: dict[Any, list[dict[str, Any]]] = {}
    for t in db.scalars(select(TicketLink).join(Finding, Finding.id == TicketLink.finding_id).where(Finding.assessment_id == assessment_id)):
        tickets.setdefault(t.finding_id, []).append({"system": t.system, "key": t.key, "url": t.url, "status": t.remote_status, "done": t.done})
    today = datetime.now(UTC).date()
    out = []
    for r in finding_rows(db, assessment_id=assessment_id):
        if r.status == "false_positive":
            continue
        f = extra[r.id]
        first = r.created_at.date()
        rule_due = first + timedelta(days=rules[r.severity])
        due = f.due_date or rule_due
        state = _state(f)
        done = state in ("verified", "accepted")
        days_left = (due - today).days
        out.append({
            "id": str(r.id), "checkId": r.check_id, "title": r.title, "detail": r.detail, "deviceId": str(r.device_id), "hostname": r.hostname,
            "severity": r.severity, "status": r.status, "state": state, "workState": f.work_state,
            "owner": {"id": str(f.owner_id), "name": owners.get(f.owner_id, "Former user")} if f.owner_id else None,
            "dueDate": due.isoformat(), "dueSource": "set" if f.due_date else "rule", "daysLeft": None if done else days_left,
            "overdue": not done and days_left < 0, "firstSeen": r.created_at.isoformat(),
            "verifiedAt": f.verified_at.isoformat() if f.verified_at else None,
            "fix": r.remediation.summary, "cli": r.remediation.cli,
            "evidence": [e.model_dump() for e in r.evidence[:4]],
            "tickets": tickets.get(r.id, []),
        })
    sev = ["critical", "high", "medium", "low", "info"]
    rank = {"todo": 0, "in_progress": 0, "ready": 1, "accepted": 2, "verified": 3}
    out.sort(key=lambda x: (rank[x["state"]], not x["overdue"], x["dueDate"], sev.index(x["severity"])))
    return out


@router.get("/api/assessments/{assessment_id}/remediation")
def remediation(assessment_id: str, _: User = Depends(current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    if not db.get(Assessment, assessment_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Assessment not found.")
    items = _rows(db, assessment_id)
    active = [i for i in items if i["state"] in ("todo", "in_progress", "ready")]
    by_owner: dict[str, dict[str, Any]] = {}
    for i in active:
        key = i["owner"]["id"] if i["owner"] else ""
        o = by_owner.setdefault(key, {"id": key or None, "name": i["owner"]["name"] if i["owner"] else "Unassigned", "open": 0, "overdue": 0})
        o["open"] += 1
        o["overdue"] += int(i["overdue"])
    users = [{"id": str(u.id), "name": u.name} for u in db.scalars(select(User).where(User.is_active, User.role.in_(("admin", "auditor"))).order_by(User.name))]
    return {
        "summary": {
            "overdue": sum(1 for i in active if i["overdue"]),
            "dueSoon": sum(1 for i in active if not i["overdue"] and i["daysLeft"] is not None and i["daysLeft"] <= SOON_DAYS),
            "onTrack": sum(1 for i in active if i["daysLeft"] is not None and i["daysLeft"] > SOON_DAYS),
            "readyToVerify": sum(1 for i in active if i["state"] == "ready"),
            "verified": sum(1 for i in items if i["state"] == "verified"),
            "accepted": sum(1 for i in items if i["state"] == "accepted"),
            "unassigned": sum(1 for i in active if not i["owner"]),
        },
        "owners": sorted(by_owner.values(), key=lambda o: (o["id"] is None, -o["overdue"], -o["open"])),
        "items": items,
        "rules": due_rules(db),
        "users": users,
    }


class RemediationIn(ApiModel):
    owner_id: uuid.UUID | None = None
    due_date: date | None = None
    work_state: Literal["todo", "in_progress", "ready"] | None = None
    note: str = Field(default="", max_length=2000)


class BulkRemediationIn(RemediationIn):
    ids: list[uuid.UUID] = Field(min_length=1, max_length=1000)


def _apply(db: Session, f: Finding, body: RemediationIn, user: User, names: dict[uuid.UUID, str]) -> list[str]:
    """Apply only the fields the request sets. Returns what changed, for the audit log."""
    changed = []
    sent = body.model_fields_set
    if "owner_id" in sent and body.owner_id != f.owner_id:
        if body.owner_id is not None and body.owner_id not in names:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Assign findings to an active auditor or admin.")
        f.owner_id = body.owner_id
        db.add(FindingEvent(finding_id=f.id, kind="assigned", detail=f"Assigned to {names[body.owner_id]}" if body.owner_id else "Unassigned", user_id=user.id))
        changed.append("owner")
    if "due_date" in sent and body.due_date != f.due_date:
        f.due_date = body.due_date
        db.add(FindingEvent(finding_id=f.id, kind="due", detail=f"Due {body.due_date.isoformat()}" if body.due_date else "Due date back to the rule for its severity",
                            user_id=user.id))
        changed.append("due")
    if body.work_state and body.work_state != f.work_state:
        if f.status not in ("open", "fixed") or (f.status == "fixed" and f.verified_at):
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Progress can only be set on findings that are still open.")
        f.work_state = body.work_state
        db.add(FindingEvent(finding_id=f.id, kind="progress", detail=WORK_LABEL[body.work_state], user_id=user.id))
        changed.append("progress")
    if body.note.strip():
        db.add(FindingEvent(finding_id=f.id, kind="note", detail=body.note.strip(), user_id=user.id))
        changed.append("note")
    return changed


def _assignable(db: Session) -> dict[uuid.UUID, str]:
    return {u.id: u.name for u in db.scalars(select(User).where(User.is_active, User.role.in_(("admin", "auditor"))))}


@router.patch("/api/findings/{finding_id}/remediation")
def update_remediation(finding_id: uuid.UUID, body: RemediationIn, request: Request, user: User = Depends(require_role("auditor")),
                       db: Session = Depends(get_db)) -> dict[str, Any]:
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found.")
    changed = _apply(db, f, body, user, _assignable(db))
    if changed:
        audit(db, "finding_remediation_changed", user, target_type="finding", target_id=str(f.id), detail={"changed": changed},
              ip=client_ip(request))
    db.commit()
    return next(i for i in _rows(db, f.assessment_id) if i["id"] == str(f.id))


@router.post("/api/assessments/{assessment_id}/remediation/bulk")
def bulk_remediation(assessment_id: str, body: BulkRemediationIn, request: Request, user: User = Depends(require_role("auditor")),
                     db: Session = Depends(get_db)) -> dict[str, int]:
    found = list(db.scalars(select(Finding).where(Finding.assessment_id == assessment_id, Finding.id.in_(body.ids))))
    if len(found) != len(set(body.ids)):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Some findings are not in this assessment.")
    names = _assignable(db)
    changed = sum(1 for f in found if _apply(db, f, body, user, names))
    audit(db, "finding_remediation_bulk_changed", user, target_type="assessment", target_id=assessment_id,
          detail={"count": changed, "fields": sorted(body.model_fields_set - {"ids"})}, ip=client_ip(request))
    db.commit()
    return {"changed": changed}


@router.get("/api/findings/{finding_id}/timeline")
def timeline(finding_id: uuid.UUID, _: User = Depends(current_user), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found.")
    names = {u.id: u.name for u in db.scalars(select(User))}
    out = [{"at": f.created_at.isoformat(), "kind": "found", "detail": "Found in the configuration", "user": None}]
    for e in db.scalars(select(FindingEvent).where(FindingEvent.finding_id == f.id)):
        out.append({"at": e.at.isoformat(), "kind": e.kind, "detail": e.detail, "user": names.get(e.user_id) if e.user_id else None})
    for h in db.scalars(select(FindingStatusChange).where(FindingStatusChange.finding_id == f.id, FindingStatusChange.user_id.is_not(None))):
        out.append({"at": h.at.isoformat(), "kind": "status", "detail": f"Status {h.from_status.replace('_', ' ')} → {h.to_status.replace('_', ' ')}"
                    + (f": {h.comment}" if h.comment else ""), "user": names.get(h.user_id)})
    return sorted(out, key=lambda x: x["at"])


class RulesIn(ApiModel):
    critical: int = Field(ge=1, le=3650)
    high: int = Field(ge=1, le=3650)
    medium: int = Field(ge=1, le=3650)
    low: int = Field(ge=1, le=3650)
    info: int = Field(ge=1, le=3650)


@router.get("/api/settings/remediation")
def get_rules(_: User = Depends(current_user), db: Session = Depends(get_db)) -> dict[str, int]:
    return due_rules(db)


@router.put("/api/settings/remediation")
def set_rules(body: RulesIn, request: Request, user: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> dict[str, int]:
    value = body.model_dump()
    row = db.get(AppSetting, RULES_KEY)
    if row is None:
        db.add(AppSetting(key=RULES_KEY, value=value))
    else:
        row.value = value
    audit(db, "remediation_rules_changed", user, detail=value, ip=client_ip(request))
    db.commit()
    return value


STATE_LABEL = {"todo": "Open", "in_progress": "In progress", "ready": "Ready to verify", "verified": "Verified fixed", "accepted": "Risk accepted"}


@router.get("/api/assessments/{assessment_id}/remediation/evidence.csv")
def evidence_csv(assessment_id: str, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> StreamingResponse:
    """Remediation evidence: every tracked finding with its owner, due date and, for fixes, when a re-run verified it."""
    a = db.get(Assessment, assessment_id)
    if not a:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Assessment not found.")
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Device", "Check", "Finding", "Severity", "State", "Owner", "Due", "First seen", "Verified fixed", "Evidence (last seen)"])
    for i in _rows(db, assessment_id):
        ev = "; ".join(f"line {e['line']}: {e['text']}" for e in i["evidence"])
        w.writerow([i["hostname"], i["checkId"], i["title"], i["severity"], STATE_LABEL[i["state"]], i["owner"]["name"] if i["owner"] else "",
                    i["dueDate"], i["firstSeen"][:10], (i["verifiedAt"] or "")[:10], _csv_safe(ev)])
    audit(db, "remediation_evidence_exported", user, target_type="assessment", target_id=assessment_id, ip=client_ip(request))
    db.commit()
    name = f"ABH2_remediation-evidence_{assessment_id}_{datetime.now(UTC):%Y-%m-%d}.csv"
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="{name}"'})


def _csv_safe(v: str) -> str:
    """Stop spreadsheet formula injection from config text."""
    return "'" + v if v[:1] in ("=", "+", "-", "@") else v
