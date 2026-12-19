"""Compliance frameworks: the built-in ones and the organisation's own (built in the app or imported from CSV)."""

import csv
import io
import re
from functools import partial
from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from fastapi.responses import Response
from pydantic import Field
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from ..checks import custom as cc
from ..checks.catalog import FRAMEWORKS
from ..db import get_db
from ..models import Assessment, Check, CheckControlMap, ComplianceControl, ComplianceFramework, CustomFramework, User
from ..schemas import ApiModel
from ..security import audit, client_ip, current_user, require_role

router = APIRouter(prefix="/api/frameworks", tags=["frameworks"])
BUILTIN = {fid for fid, _n, _v in FRAMEWORKS}
MAX_CONTROLS = 2000


@router.get("")
def list_frameworks(_: User = Depends(current_user), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    """Frameworks an assessment can be measured against, with how many controls a configuration audit can test."""
    controls = dict(db.execute(select(ComplianceControl.framework_id, func.count()).group_by(ComplianceControl.framework_id)).all())
    assessable = dict(db.execute(select(ComplianceControl.framework_id, func.count()).where(ComplianceControl.assessable)
                                 .group_by(ComplianceControl.framework_id)).all())
    mapped = dict(db.execute(select(CheckControlMap.framework_id, func.count(func.distinct(CheckControlMap.control_id)))
                             .group_by(CheckControlMap.framework_id)).all())
    custom = {c.id: c for c in db.scalars(select(CustomFramework))}
    order = {fid: i for i, (fid, _n, _v) in enumerate(FRAMEWORKS)}
    rows = sorted(db.scalars(select(ComplianceFramework)), key=lambda f: (f.id not in order, order.get(f.id, 0), f.name))
    return [{"id": f.id, "name": f.name, "version": f.version, "controls": controls.get(f.id, 0), "assessable": assessable.get(f.id, 0),
             "mapped": mapped.get(f.id, 0), "custom": f.id in custom, "description": custom[f.id].description if f.id in custom else ""}
            for f in rows]


@router.get("/{framework_id}/controls")
def framework_controls(framework_id: str, _: User = Depends(current_user), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    if not db.get(ComplianceFramework, framework_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Framework not found.")
    checks: dict[str, list[dict[str, str]]] = {}
    for m, title in db.execute(select(CheckControlMap, Check.title).join(Check, Check.id == CheckControlMap.check_id)
                               .where(CheckControlMap.framework_id == framework_id, Check.enabled)):
        checks.setdefault(m.control_id, []).append({"id": m.check_id, "title": title})
    rows = db.scalars(select(ComplianceControl).where(ComplianceControl.framework_id == framework_id))
    return sorted(({"id": c.control_id, "title": c.title, "section": c.section, "assessable": c.assessable, "checks": checks.get(c.control_id, [])}
                   for c in rows), key=lambda x: _natural(x["id"]))


def _natural(s: str) -> list[Any]:
    return [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", s)]


class ControlIn(ApiModel):
    id: str = Field(min_length=1, max_length=32)
    title: str = Field(min_length=1, max_length=300)
    section: str = Field(default="", max_length=200)
    assessable: bool = True
    checks: list[str] = Field(default_factory=list, max_length=200)


class FrameworkIn(ApiModel):
    name: str = Field(min_length=2, max_length=120)
    version: str = Field(default="", max_length=40)
    description: str = Field(default="", max_length=2000)
    short_name: str = Field(default="", max_length=12)
    controls: list[ControlIn] = Field(min_length=1, max_length=MAX_CONTROLS)


def _new_id(db: Session, body: FrameworkIn) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", (body.short_name or body.name).lower()).strip("-")[:12] or "fw"
    fid, n = f"x-{base}", 2
    while db.get(ComplianceFramework, fid):
        fid = f"x-{base[:10]}-{n}"
        n += 1
    return fid


def _controls(db: Session, body: FrameworkIn) -> tuple[list[dict[str, Any]], list[str]]:
    known = {c for (c,) in db.execute(select(Check.id))}
    seen, out, warnings = set(), [], []
    for c in body.controls:
        cid = c.id.strip()
        if cid in seen:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"Control {cid} appears twice.")
        seen.add(cid)
        unknown = [x for x in c.checks if x not in known]
        if unknown:
            warnings.append(f"{cid}: unknown check{'s' if len(unknown) > 1 else ''} {', '.join(unknown)} left out")
        out.append({"id": cid, "title": c.title.strip(), "section": c.section.strip(), "assessable": c.assessable,
                    "checks": [x for x in dict.fromkeys(c.checks) if x in known]})
    return out, warnings


def _publish(db: Session, row: CustomFramework) -> None:
    """Write the framework into the compliance tables used by assessments and reports, and tell other processes."""
    fw = db.get(ComplianceFramework, row.id)
    if fw is None:
        db.add(ComplianceFramework(id=row.id, name=row.name, version=row.version or "custom"))
    else:
        fw.name, fw.version = row.name, row.version or "custom"
    db.execute(delete(ComplianceControl).where(ComplianceControl.framework_id == row.id))  # mappings cascade
    db.flush()
    for c in row.controls:
        db.add(ComplianceControl(framework_id=row.id, control_id=c["id"], title=c["title"], section=c["section"] or "Controls",
                                 assessable=c["assessable"]))
    db.flush()
    for c in row.controls:
        for chk in c["checks"]:
            db.add(CheckControlMap(check_id=chk, framework_id=row.id, control_id=c["id"]))
    cc.bump(db)  # reloads the compliance catalogue in every process


def _out(row: CustomFramework, warnings: list[str] | None = None) -> dict[str, Any]:
    return {"id": row.id, "name": row.name, "version": row.version, "description": row.description, "controls": row.controls,
            "warnings": warnings or []}


@router.post("/custom", status_code=status.HTTP_201_CREATED)
def create_framework(body: FrameworkIn, request: Request, user: User = Depends(require_role("auditor")), db: Session = Depends(get_db)) -> dict[str, Any]:
    controls, warnings = _controls(db, body)
    row = CustomFramework(id=_new_id(db, body), name=body.name.strip(), version=body.version.strip(), description=body.description.strip(),
                          controls=controls, created_by=user.id)
    db.add(row)
    _publish(db, row)
    audit(db, "framework_created", user, target_type="framework", target_id=row.id, detail={"name": row.name, "controls": len(controls)},
          ip=client_ip(request))
    db.commit()
    return _out(row, warnings)


@router.get("/custom/{framework_id}")
def get_framework(framework_id: str, _: User = Depends(current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    row = db.get(CustomFramework, framework_id)
    if not row:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Custom framework not found.")
    return _out(row)


@router.put("/custom/{framework_id}")
def update_framework(framework_id: str, body: FrameworkIn, request: Request, user: User = Depends(require_role("auditor")),
                     db: Session = Depends(get_db)) -> dict[str, Any]:
    row = db.get(CustomFramework, framework_id)
    if not row:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Custom framework not found.")
    controls, warnings = _controls(db, body)
    row.name, row.version, row.description, row.controls = body.name.strip(), body.version.strip(), body.description.strip(), controls
    _publish(db, row)
    audit(db, "framework_updated", user, target_type="framework", target_id=row.id, detail={"controls": len(controls)}, ip=client_ip(request))
    db.commit()
    return _out(row, warnings)


@router.delete("/custom/{framework_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_framework(framework_id: str, request: Request, user: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> Response:
    row = db.get(CustomFramework, framework_id)
    if not row:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Custom framework not found.")
    for a in db.scalars(select(Assessment)):
        if framework_id in a.frameworks:
            a.frameworks = [f for f in a.frameworks if f != framework_id] or ["cis"]
    fw = db.get(ComplianceFramework, framework_id)
    if fw:
        db.delete(fw)
    db.delete(row)
    cc.bump(db)
    audit(db, "framework_deleted", user, target_type="framework", target_id=framework_id, detail={"name": row.name}, ip=client_ip(request))
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/parse-csv")
async def parse_csv(file: Annotated[UploadFile, File()], _: User = Depends(require_role("auditor"))) -> dict[str, Any]:
    """Read controls from a CSV with a header row: id, title, and optionally section, checks (separated by ; or spaces), assessable."""
    raw = await file.read(5 * 1024 * 1024 + 1)
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Save the CSV as UTF-8 and try again.") from None
    rows = list(csv.reader(io.StringIO(text)))
    if not rows:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "The file is empty.")
    head = [h.strip().lower() for h in rows[0]]
    col = {name: next((i for i, h in enumerate(head) if h in alts), None) for name, alts in {
        "id": ("id", "control", "control id", "control_id", "ref", "reference"), "title": ("title", "name", "control title", "description"),
        "section": ("section", "domain", "category", "family"), "checks": ("checks", "check", "check ids", "mapped checks"),
        "assessable": ("assessable", "config", "testable")}.items()}
    if col["id"] is None or col["title"] is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "The first row must name the columns, with at least 'id' and 'title'.")
    out, skipped = [], 0
    def cell(r: list[str], k: str) -> str:
        i = col[k]
        return r[i].strip() if i is not None and i < len(r) else ""

    for r in rows[1:MAX_CONTROLS + 1]:
        get = partial(cell, r)
        if not get("id") or not get("title"):
            skipped += 1
            continue
        flag = get("assessable").lower()
        out.append({"id": get("id")[:32], "title": get("title")[:300], "section": get("section")[:200],
                    "checks": [x for x in re.split(r"[;,\s]+", get("checks")) if x], "assessable": flag not in ("no", "false", "0", "n")})
    return {"controls": out, "skipped": skipped, "truncated": len(rows) - 1 > MAX_CONTROLS}


@router.get("/custom/{framework_id}/export.csv")
def export_csv(framework_id: str, _: User = Depends(current_user), db: Session = Depends(get_db)) -> Response:
    row = db.get(CustomFramework, framework_id)
    if not row:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Custom framework not found.")
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "title", "section", "checks", "assessable"])
    for c in row.controls:
        w.writerow([c["id"], c["title"], c["section"], "; ".join(c["checks"]), "yes" if c["assessable"] else "no"])
    return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="ABH2-framework_{row.id}.csv"'})
