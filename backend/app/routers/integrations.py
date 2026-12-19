"""Jira, ServiceNow and SIEM integration settings, tickets for findings, and ticket status sync."""

import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import integrations as ig
from ..db import get_db
from ..models import Finding, TicketLink, User
from ..schemas import ApiModel
from ..security import audit, client_ip, current_user, require_role

router = APIRouter(tags=["integrations"])
System = Literal["jira", "servicenow"]


class SettingsIn(ApiModel):
    jira: dict[str, Any] = Field(default_factory=dict)
    servicenow: dict[str, Any] = Field(default_factory=dict)
    siem: dict[str, Any] = Field(default_factory=dict)
    tls: dict[str, Any] = Field(default_factory=dict)
    # Write-only. None leaves the stored secret as it is; "" removes it.
    jira_token: str | None = Field(default=None, max_length=4000)
    servicenow_password: str | None = Field(default=None, max_length=4000)


@router.get("/api/integrations")
def get_settings_(_: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> dict[str, Any]:
    return ig.public_config(db)


@router.get("/api/integrations/status")
def integration_status(_: User = Depends(current_user), db: Session = Depends(get_db)) -> dict[str, bool]:
    """Which ticket systems are set up (for the ticket buttons). Readable by everyone."""
    cfg = ig.get_config(db)
    return {"jira": bool(cfg["jira"]["enabled"]), "servicenow": bool(cfg["servicenow"]["enabled"]), "siem": bool(cfg["siem"]["enabled"])}


@router.put("/api/integrations")
def put_settings(body: SettingsIn, request: Request, user: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        ig.save_config(db, {"jira": body.jira, "servicenow": body.servicenow, "siem": body.siem, "tls": body.tls},
                       {"jira": body.jira_token, "servicenow": body.servicenow_password})
    except ig.IntegrationError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from None
    cfg = ig.get_config(db)
    audit(db, "integrations_changed", user, detail={k: bool(cfg[k]["enabled"]) for k in ("jira", "servicenow", "siem")}
          | {"jiraTokenChanged": body.jira_token is not None, "servicenowPasswordChanged": body.servicenow_password is not None},
          ip=client_ip(request))
    db.commit()
    return ig.public_config(db)


class TestIn(ApiModel):
    system: Literal["jira", "servicenow", "siem"]


@router.post("/api/integrations/test")
def test_connection(body: TestIn, user: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        return {"ok": True, "message": ig.test(db, body.system)}
    except ig.IntegrationError as e:
        return {"ok": False, "message": str(e)}


@router.post("/api/integrations/sync")
def sync_now(request: Request, user: User = Depends(require_role("auditor")), db: Session = Depends(get_db)) -> dict[str, int]:
    r = ig.sync_tickets(db)
    audit(db, "tickets_synced", user, detail=r, ip=client_ip(request))
    db.commit()
    return r


def _link_out(t: TicketLink) -> dict[str, Any]:
    return {"system": t.system, "key": t.key, "url": t.url, "status": t.remote_status, "done": t.done,
            "syncedAt": t.synced_at.isoformat() if t.synced_at else None}


class TicketIn(ApiModel):
    system: System


@router.post("/api/findings/{finding_id}/tickets")
def create_ticket(finding_id: uuid.UUID, body: TicketIn, request: Request, user: User = Depends(require_role("auditor")),
                  db: Session = Depends(get_db)) -> dict[str, Any]:
    if not db.get(Finding, finding_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found.")
    try:
        t = ig.create_ticket(db, finding_id, body.system, user)
    except ig.IntegrationError as e:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(e)) from None
    audit(db, "ticket_created", user, target_type="finding", target_id=str(finding_id), detail={"system": t.system, "key": t.key},
          ip=client_ip(request))
    db.commit()
    return _link_out(t)


class BulkTicketIn(TicketIn):
    ids: list[uuid.UUID] = Field(min_length=1, max_length=200)


@router.post("/api/assessments/{assessment_id}/tickets")
def bulk_tickets(assessment_id: str, body: BulkTicketIn, request: Request, user: User = Depends(require_role("auditor")),
                 db: Session = Depends(get_db)) -> dict[str, Any]:
    found = {f.id for f in db.scalars(select(Finding).where(Finding.assessment_id == assessment_id, Finding.id.in_(body.ids)))}
    if len(found) != len(set(body.ids)):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Some findings are not in this assessment.")
    made, error = [], None
    for fid in body.ids:
        try:
            with db.begin_nested():
                made.append(_link_out(ig.create_ticket(db, fid, body.system, user)))
        except ig.IntegrationError as e:
            error = str(e)
            break
    audit(db, "tickets_created", user, target_type="assessment", target_id=assessment_id, detail={"system": body.system, "count": len(made)},
          ip=client_ip(request))
    db.commit()
    return {"created": made, "error": error}


@router.get("/api/assessments/{assessment_id}/tickets")
def list_tickets(assessment_id: str, _: User = Depends(current_user), db: Session = Depends(get_db)) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for t in db.scalars(select(TicketLink).join(Finding, Finding.id == TicketLink.finding_id).where(Finding.assessment_id == assessment_id)):
        out.setdefault(str(t.finding_id), []).append(_link_out(t))
    return out
