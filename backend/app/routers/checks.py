"""Check catalogue and the check builder: the organisation's own checks, created, tested and shared without code."""

import json
import uuid
from decimal import Decimal
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from fastapi.responses import Response
from pydantic import Field
from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from .. import baselines as bl
from ..checks import catalog
from ..checks import custom as cc
from ..crypto import unseal
from ..db import get_db
from ..models import Check, CheckControlMap, ConfigFile, CustomCheck, Device, Finding, User
from ..parsing.detect import decode
from ..parsing.model import DeviceFacts
from ..schemas import ApiModel
from ..security import audit, client_ip, current_user, require_role

router = APIRouter(prefix="/api/checks", tags=["checks"])
FORMAT = "abh2-checks/1"
MAX_SAMPLE = 2 * 1024 * 1024


class ConditionIn(ApiModel):
    kind: Literal["contains", "not_contains", "regex", "not_regex", "value"]
    pattern: str = Field(min_length=1, max_length=500)
    op: Literal["le", "ge", "eq"] | None = None
    value: int | None = Field(default=None, ge=0, le=10_000_000)
    zero_unlimited: bool = False


class CustomCheckIn(ApiModel):
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(default="", max_length=4000)
    impact: str = Field(default="", max_length=4000)
    fix: str = Field(default="", max_length=4000)
    cli: str = Field(default="", max_length=8000)
    severity: Literal["critical", "high", "medium", "low", "info"] = "medium"
    vector: str = Field(default="", max_length=80)
    platforms: list[str] = Field(default_factory=list, max_length=20)
    roles: list[Literal["firewall", "router", "switch", "wireless"]] = Field(default_factory=list)
    scope: str = Field(default="", max_length=200)
    conditions: list[ConditionIn] = Field(min_length=1, max_length=50)
    compliance: list[tuple[str, str]] = Field(default_factory=list, max_length=50)
    enabled: bool = True


def _conditions(body_conditions: list[ConditionIn]) -> list[dict[str, Any]]:
    out = [{"kind": c.kind, "pattern": c.pattern.strip(), **({"op": c.op, "value": c.value, "zeroUnlimited": c.zero_unlimited} if c.kind == "value" else {})}
           for c in body_conditions]
    for n, r in enumerate(cc.to_rules("", out), 1):
        problem = bl.validate_rule(r)
        if problem:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"Condition {n}: {problem}")
    return out


def _check_input(body: CustomCheckIn) -> None:
    for fw, ctl in body.compliance:
        if (fw, ctl) not in catalog.CONTROLS:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"Unknown control {fw} {ctl}.")
    if body.vector:
        try:
            cc.scored(body.severity, body.vector)
        except (ValueError, KeyError):
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "That isn't a valid CVSS v3.1 base vector.") from None


def _publish(db: Session, row: CustomCheck) -> None:
    """Make the check's catalogue row and control mappings match, and tell every process to reload."""
    d = cc.to_def(row)
    values = {"version": d.version, "title": d.title, "severity": d.severity, "cvss": Decimal(str(d.cvss)), "category": d.category,
              "roles": list(d.roles), "description": d.description, "impact": d.impact, "remediation": {"summary": d.fix, "cli": d.cli},
              "enabled": row.enabled}
    db.execute(insert(Check).values(id=d.id, **values).on_conflict_do_update(index_elements=["id"], set_=values))
    db.execute(delete(CheckControlMap).where(CheckControlMap.check_id == d.id))
    for fw, ctl in row.compliance:
        db.add(CheckControlMap(check_id=d.id, framework_id=fw, control_id=ctl))
    cc.bump(db)


def _full(row: CustomCheck) -> dict[str, Any]:
    severity, cvss = cc.scored(row.severity, row.vector)
    return {"id": row.id, "title": row.title, "description": row.description, "impact": row.impact, "fix": row.fix, "cli": row.cli,
            "severity": severity, "chosenSeverity": row.severity, "cvss": cvss, "vector": row.vector, "platforms": row.platforms,
            "roles": row.roles, "scope": row.scope, "conditions": row.conditions, "compliance": row.compliance, "enabled": row.enabled,
            "version": row.version, "updatedAt": row.updated_at.isoformat() if row.updated_at else None}


@router.get("")
def list_checks(_: User = Depends(current_user), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    """The whole catalogue: built-in checks, known-vulnerability checks and the organisation's own."""
    cc.refresh(db)
    out = []
    for c in catalog.CHECKS:
        source = "custom" if c.id.startswith(cc.PREFIX) else "advisory" if c.id.startswith("CVE-") else "abh2"
        out.append({"id": c.id, "title": c.title, "severity": c.severity, "cvss": c.cvss, "category": c.category, "platforms": list(c.platforms),
                    "roles": list(c.roles), "source": source, "enabled": True, "frameworks": [f"{fw} {ctl}" for fw, ctl in c.compliance]})
    for row in db.scalars(select(CustomCheck).where(CustomCheck.enabled.is_(False))):
        severity, cvss = cc.scored(row.severity, row.vector)
        out.append({"id": row.id, "title": row.title, "severity": severity, "cvss": cvss, "category": "Custom checks", "platforms": row.platforms,
                    "roles": row.roles or list(catalog.ALL_ROLES), "source": "custom", "enabled": False,
                    "frameworks": [f"{fw} {ctl}" for fw, ctl in row.compliance]})
    return out


@router.get("/controls")
def controls(_: User = Depends(current_user)) -> list[dict[str, str]]:
    return [{"framework": fw, "control": ctl, "title": title} for (fw, ctl), (title, _section, _a) in sorted(catalog.CONTROLS.items())]


@router.get("/custom/export")
def export_custom(_: User = Depends(current_user), db: Session = Depends(get_db)) -> Response:
    rows = list(db.scalars(select(CustomCheck).order_by(CustomCheck.id)))
    keys = ("title", "description", "impact", "fix", "cli", "severity", "vector", "platforms", "roles", "scope", "conditions", "compliance", "enabled")
    body = {"format": FORMAT, "checks": [{"id": r.id, **{k: getattr(r, k) for k in keys}} for r in rows]}
    return Response(json.dumps(body, indent=2), media_type="application/json",
                    headers={"Content-Disposition": 'attachment; filename="ABH2-custom-checks.json"'})


@router.post("/custom/import")
async def import_custom(file: Annotated[UploadFile, File()], request: Request, user: User = Depends(require_role("auditor")),
                        db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        data = json.loads(await file.read(5 * 1024 * 1024 + 1))
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "That isn't a check pack (JSON).") from None
    if not isinstance(data, dict) or data.get("format") != FORMAT or not isinstance(data.get("checks"), list):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"Not an ABH2 check pack (expected format {FORMAT}).")
    added, skipped = [], []
    for n, raw in enumerate(data["checks"], 1):
        try:
            body = CustomCheckIn.model_validate(raw)
            _check_input(body)
            conds = _conditions(body.conditions)
        except (ValueError, HTTPException) as e:
            skipped.append(f"Check {n}: {getattr(e, 'detail', None) or str(e)[:200]}")
            continue
        row = CustomCheck(id=cc.next_id(db), conditions=conds, created_by=user.id,
                          **body.model_dump(exclude={"conditions", "compliance"}), compliance=[list(x) for x in body.compliance])
        db.add(row)
        db.flush()
        _publish(db, row)
        added.append(row.id)
    audit(db, "custom_checks_imported", user, detail={"added": added, "skipped": len(skipped)}, ip=client_ip(request))
    db.commit()
    return {"added": added, "skipped": skipped}


@router.get("/custom/{check_id}")
def get_custom(check_id: str, _: User = Depends(current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    row = db.get(CustomCheck, check_id)
    if not row:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Custom check not found.")
    return _full(row)


@router.post("/custom", status_code=status.HTTP_201_CREATED)
def create_custom(body: CustomCheckIn, request: Request, user: User = Depends(require_role("auditor")), db: Session = Depends(get_db)) -> dict[str, Any]:
    _check_input(body)
    row = CustomCheck(id=cc.next_id(db), conditions=_conditions(body.conditions), created_by=user.id,
                      **body.model_dump(exclude={"conditions", "compliance"}), compliance=[list(x) for x in body.compliance])
    db.add(row)
    db.flush()
    _publish(db, row)
    audit(db, "custom_check_created", user, target_type="check", target_id=row.id, detail={"title": row.title}, ip=client_ip(request))
    db.commit()
    db.refresh(row)
    return _full(row)


@router.put("/custom/{check_id}")
def update_custom(check_id: str, body: CustomCheckIn, request: Request, user: User = Depends(require_role("auditor")),
                  db: Session = Depends(get_db)) -> dict[str, Any]:
    row = db.get(CustomCheck, check_id)
    if not row:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Custom check not found.")
    _check_input(body)
    for k, v in body.model_dump(exclude={"conditions", "compliance"}).items():
        setattr(row, k, v)
    row.conditions = _conditions(body.conditions)
    row.compliance = [list(x) for x in body.compliance]
    row.version += 1
    _publish(db, row)
    audit(db, "custom_check_updated", user, target_type="check", target_id=row.id, detail={"version": row.version}, ip=client_ip(request))
    db.commit()
    db.refresh(row)
    return _full(row)


@router.delete("/custom/{check_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_custom(check_id: str, request: Request, user: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> Response:
    row = db.get(CustomCheck, check_id)
    if not row:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Custom check not found.")
    n = db.execute(delete(Finding).where(Finding.check_id == check_id)).rowcount
    db.execute(delete(CheckControlMap).where(CheckControlMap.check_id == check_id))
    db.execute(delete(Check).where(Check.id == check_id))
    db.delete(row)
    cc.bump(db)
    audit(db, "custom_check_deleted", user, target_type="check", target_id=check_id, detail={"title": row.title, "findingsRemoved": n},
          ip=client_ip(request))
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


class TestIn(ApiModel):
    scope: str = Field(default="", max_length=200)
    conditions: list[ConditionIn] = Field(min_length=1, max_length=50)
    text: str = Field(default="", max_length=MAX_SAMPLE)
    device_id: uuid.UUID | None = None
    vendor: str = "cisco"


@router.post("/test")
def test_check(body: TestIn, _: User = Depends(require_role("auditor")), db: Session = Depends(get_db)) -> dict[str, Any]:
    """Run conditions on pasted text or on a device's uploaded configuration. Nothing is saved."""
    conds = _conditions(body.conditions)
    text, vendor, source = body.text, body.vendor, "sample"
    if body.device_id:
        d = db.get(Device, body.device_id)
        if not d or not d.model:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Device not found.")
        cf = db.get(ConfigFile, d.config_file_id)
        text, vendor, source = (decode(unseal(cf.content)) if cf else ""), DeviceFacts.model_validate(d.model).vendor, d.hostname
    if not text.strip():
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Paste a configuration or choose a device to test against.")
    total, met, devs = bl.evaluate(cc.to_rules(body.scope.strip(), conds), text, vendor)
    return {"source": source, "passed": not devs, "checked": total, "met": met, "deviations": [x.as_dict() for x in devs]}
