"""Data retention settings (admin)."""

from fastapi import APIRouter, Depends, Request
from pydantic import Field
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import User
from ..retention import get_policy, purge, set_policy
from ..schemas import ApiModel
from ..security import audit, client_ip, require_role

router = APIRouter(tags=["settings"])


class RetentionIn(ApiModel):
    reports_days: int = Field(ge=0, le=3650)
    run_logs_days: int = Field(ge=0, le=3650)
    archived_days: int = Field(ge=0, le=3650)


@router.get("/api/settings/retention")
def read_retention(_: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> dict:
    return get_policy(db)


@router.put("/api/settings/retention")
def save_retention(body: RetentionIn, request: Request, user: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> dict:
    p = set_policy(db, {"reportsDays": body.reports_days, "runLogsDays": body.run_logs_days, "archivedDays": body.archived_days})
    audit(db, "retention_changed", user, detail=p, ip=client_ip(request))
    db.commit()
    return p


@router.post("/api/settings/retention/apply")
def apply_retention(request: Request, user: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> dict:
    """Apply the policy now instead of waiting for the next scheduled run."""
    result = purge(db)
    audit(db, "retention_applied", user, detail=result, ip=client_ip(request))
    db.commit()
    return result
