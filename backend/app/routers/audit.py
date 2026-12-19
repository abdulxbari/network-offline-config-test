"""Audit log: who did what, when and from where. Admin only."""

import csv
import io
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import AuditLog, User
from ..security import audit, client_ip, require_role

router = APIRouter(prefix="/api/audit", tags=["audit"])
admin_only = require_role("admin")


def _query(action: str | None, user_id: uuid.UUID | None, since: datetime | None, until: datetime | None):
    q = select(AuditLog, User.name, User.email).outerjoin(User, User.id == AuditLog.user_id)
    if action:
        q = q.where(AuditLog.action == action)
    if user_id:
        q = q.where(AuditLog.user_id == user_id)
    if since:
        q = q.where(AuditLog.at >= since)
    if until:
        q = q.where(AuditLog.at < until)
    return q


def _row(a: AuditLog, name: str | None, email: str | None) -> dict:
    return {"id": a.id, "at": a.at.isoformat(), "userName": name, "userEmail": email, "action": a.action, "targetType": a.target_type,
            "targetId": a.target_id, "detail": a.detail, "ip": a.ip}


@router.get("")
def list_audit(action: str | None = None, user_id: uuid.UUID | None = Query(None, alias="userId"), since: datetime | None = None,
               until: datetime | None = None, before: int | None = None, limit: int = Query(100, ge=1, le=500),
               _: User = Depends(admin_only), db: Session = Depends(get_db)) -> dict:
    q = _query(action, user_id, since, until)
    if before:
        q = q.where(AuditLog.id < before)
    rows = db.execute(q.order_by(AuditLog.id.desc()).limit(limit + 1)).all()
    items = [_row(*r) for r in rows[:limit]]
    return {"items": items, "nextBefore": items[-1]["id"] if len(rows) > limit else None}


@router.get("/actions")
def list_actions(_: User = Depends(admin_only), db: Session = Depends(get_db)) -> list[str]:
    return list(db.scalars(select(AuditLog.action).distinct().order_by(AuditLog.action)))


@router.get("/export")
def export_audit(request: Request, action: str | None = None, since: datetime | None = None, until: datetime | None = None,
                 admin: User = Depends(admin_only), db: Session = Depends(get_db)) -> Response:
    rows = db.execute(_query(action, None, since, until).order_by(AuditLog.id)).all()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "time (UTC)", "user", "email", "action", "target type", "target", "detail", "ip"])
    for a, name, email in rows:
        w.writerow([a.id, a.at.isoformat(), name or "", email or "", a.action, a.target_type or "", a.target_id or "",
                    "; ".join(f"{k}={v}" for k, v in (a.detail or {}).items()), a.ip or ""])
    audit(db, "audit_exported", admin, detail={"rows": len(rows)}, ip=client_ip(request))
    db.commit()
    return Response(("﻿" + buf.getvalue()).encode(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="abh2-audit-log.csv"'})
