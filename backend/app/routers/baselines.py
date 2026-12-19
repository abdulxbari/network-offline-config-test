"""Hardening baselines: build them from a golden configuration, manage them, and see how each device deviates."""

import csv
import io
import json
import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from fastapi.responses import Response, StreamingResponse
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import baselines as bl
from ..crypto import unseal
from ..db import get_db
from ..models import Assessment, Baseline, ConfigFile, Device, User
from ..parsing import MAX_BYTES, parse_config
from ..parsing.detect import decode
from ..parsing.model import DeviceFacts
from ..schemas import ApiModel
from ..security import audit, client_ip, current_user, require_role

router = APIRouter(tags=["baselines"])
FORMAT = "abh2-baseline/1"
ROLES = ("firewall", "router", "switch", "wireless")


class RuleIn(ApiModel):
    id: str = Field(default="", max_length=40)
    kind: Literal["required", "forbidden", "value"]
    pattern: str = Field(min_length=1, max_length=500)
    scope: str = Field(default="", max_length=200)
    regex: bool = False
    op: Literal["le", "ge", "eq"] | None = None
    value: int | None = Field(default=None, ge=0, le=10_000_000)
    zero_unlimited: bool = Field(default=False, alias="zeroUnlimited")
    title: str = Field(default="", max_length=200)


class BaselineIn(ApiModel):
    name: str = Field(min_length=2, max_length=120)
    description: str = Field(default="", max_length=2000)
    platform: str = Field(min_length=2, max_length=40)
    roles: list[Literal["firewall", "router", "switch", "wireless"]] = Field(default_factory=list)
    hostname_pattern: str = Field(default="*", min_length=1, max_length=120)
    enabled: bool = True
    rules: list[RuleIn] = Field(min_length=1, max_length=2000)


def _clean_rules(rules: list[RuleIn]) -> list[dict[str, Any]]:
    out, ids = [], set()
    for n, r in enumerate(rules, 1):
        d = {"id": r.id or f"r{n}", "kind": r.kind, "pattern": r.pattern.strip(), "scope": r.scope.strip(), "regex": r.regex, "title": r.title.strip()}
        if r.kind == "value":
            d.update(op=r.op, value=r.value, zeroUnlimited=r.zero_unlimited)
        while d["id"] in ids:
            d["id"] += "x"
        ids.add(d["id"])
        problem = bl.validate_rule(d)
        if problem:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"Rule {n}: {problem}")
        out.append(d)
    return out


def _counts(rules: list[dict[str, Any]]) -> dict[str, int]:
    return {k: sum(1 for r in rules if r["kind"] == k) for k in ("required", "forbidden", "value")}


def _summary(b: Baseline, names: dict[uuid.UUID, str]) -> dict[str, Any]:
    return {"id": str(b.id), "name": b.name, "description": b.description, "platform": b.platform, "roles": b.roles,
            "hostnamePattern": b.hostname_pattern, "source": b.source, "enabled": b.enabled, "version": b.version,
            "ruleCounts": _counts(b.rules), "createdBy": names.get(b.created_by) if b.created_by else None,
            "updatedAt": b.updated_at.isoformat()}


def _get(db: Session, baseline_id: uuid.UUID) -> Baseline:
    b = db.get(Baseline, baseline_id)
    if not b:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Baseline not found.")
    return b


@router.get("/api/baselines")
def list_baselines(_: User = Depends(current_user), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    names = {u.id: u.name for u in db.scalars(select(User))}
    return [_summary(b, names) for b in db.scalars(select(Baseline).order_by(Baseline.platform, Baseline.name))]


@router.get("/api/baselines/{baseline_id}")
def get_baseline(baseline_id: uuid.UUID, _: User = Depends(current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    b = _get(db, baseline_id)
    return {**_summary(b, {u.id: u.name for u in db.scalars(select(User))}), "rules": b.rules}


@router.post("/api/baselines/suggest")
async def suggest(file: Annotated[UploadFile, File()], _: User = Depends(require_role("auditor"))) -> dict[str, Any]:
    """Read a golden configuration and propose rules. Nothing is stored until the baseline is saved."""
    data = await file.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, f"File is larger than {MAX_BYTES // (1024 * 1024)} MB.")
    out = parse_config(data)
    if out.facts is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, out.message)
    text = decode(data)
    if text.lstrip().startswith(("<?xml", "<config")):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "PAN-OS XML isn't line-based. Export the configuration in 'set' format for a baseline.")
    return {"platform": out.facts.os, "vendor": out.facts.vendor, "role": out.facts.role, "hostname": out.facts.hostname,
            "fileName": file.filename, "lines": bl.suggest(text)}


@router.post("/api/baselines", status_code=status.HTTP_201_CREATED)
def create_baseline(body: BaselineIn, request: Request, user: User = Depends(require_role("auditor")), db: Session = Depends(get_db),
                    source: str = "golden") -> dict[str, Any]:
    b = Baseline(name=body.name.strip(), description=body.description.strip(), platform=body.platform, roles=list(body.roles),
                 hostname_pattern=body.hostname_pattern.strip(), enabled=body.enabled, rules=_clean_rules(body.rules),
                 source=source if source in ("golden", "imported") else "golden", created_by=user.id)
    db.add(b)
    db.flush()
    audit(db, "baseline_created", user, target_type="baseline", target_id=str(b.id), detail={"name": b.name, "rules": len(b.rules)},
          ip=client_ip(request))
    db.commit()
    return get_baseline(b.id, user, db)


@router.put("/api/baselines/{baseline_id}")
def update_baseline(baseline_id: uuid.UUID, body: BaselineIn, request: Request, user: User = Depends(require_role("auditor")),
                    db: Session = Depends(get_db)) -> dict[str, Any]:
    b = _get(db, baseline_id)
    b.name, b.description, b.platform = body.name.strip(), body.description.strip(), body.platform
    b.roles, b.hostname_pattern, b.enabled = list(body.roles), body.hostname_pattern.strip(), body.enabled
    b.rules = _clean_rules(body.rules)
    b.version += 1
    audit(db, "baseline_updated", user, target_type="baseline", target_id=str(b.id), detail={"version": b.version, "rules": len(b.rules)},
          ip=client_ip(request))
    db.commit()
    return get_baseline(b.id, user, db)


@router.delete("/api/baselines/{baseline_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_baseline(baseline_id: uuid.UUID, request: Request, user: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> Response:
    b = _get(db, baseline_id)
    audit(db, "baseline_deleted", user, target_type="baseline", target_id=str(b.id), detail={"name": b.name}, ip=client_ip(request))
    db.delete(b)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/api/baselines/{baseline_id}/export")
def export_baseline(baseline_id: uuid.UUID, _: User = Depends(current_user), db: Session = Depends(get_db)) -> Response:
    b = _get(db, baseline_id)
    body = {"format": FORMAT, "name": b.name, "description": b.description, "platform": b.platform, "roles": b.roles,
            "hostnamePattern": b.hostname_pattern, "version": b.version, "rules": b.rules}
    safe = "".join(c if c.isalnum() or c in "-_" else "-" for c in b.name)[:60]
    return Response(json.dumps(body, indent=2), media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="ABH2-baseline_{safe}_v{b.version}.json"'})


@router.post("/api/baselines/import", status_code=status.HTTP_201_CREATED)
async def import_baseline(file: Annotated[UploadFile, File()], request: Request, user: User = Depends(require_role("auditor")),
                          db: Session = Depends(get_db)) -> dict[str, Any]:
    raw = await file.read(5 * 1024 * 1024 + 1)
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "That isn't a baseline file (JSON).") from None
    if not isinstance(data, dict) or data.get("format") != FORMAT:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"Not an ABH2 baseline file (expected format {FORMAT}).")
    try:
        body = BaselineIn.model_validate({k: data.get(k) for k in ("name", "description", "platform", "roles", "hostnamePattern", "rules") if k in data})
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"The baseline file isn't valid: {e}") from None
    return create_baseline(body, request, user, db, source="imported")


# ---------------------------------------------------------------- results for an assessment
def _device_results(db: Session, assessment_id: str) -> list[dict[str, Any]]:
    out = []
    for d in db.scalars(select(Device).where(Device.assessment_id == assessment_id).order_by(Device.hostname)):
        if not d.model:
            continue
        f = DeviceFacts.model_validate(d.model)
        applicable = bl.baselines_for(db, f.os, f.role, d.hostname)
        results = []
        if applicable:
            cf = db.get(ConfigFile, d.config_file_id)
            text = decode(unseal(cf.content)) if cf else ""
            for b in applicable:
                total, met, devs = bl.evaluate(b.rules, text, f.vendor)
                results.append({"id": str(b.id), "name": b.name, "version": b.version, "total": total, "met": met,
                                "pct": round(100 * met / total) if total else 100, "deviations": [x.as_dict() for x in devs]})
        out.append({"deviceId": str(d.id), "hostname": d.hostname, "os": f.os, "role": f.role, "baselines": results})
    return out


@router.get("/api/assessments/{assessment_id}/baselines")
def assessment_baselines(assessment_id: str, _: User = Depends(current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    if not db.get(Assessment, assessment_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Assessment not found.")
    devices = _device_results(db, assessment_id)
    covered = [d for d in devices if d["baselines"]]
    total = sum(b["total"] for d in covered for b in d["baselines"])
    met = sum(b["met"] for d in covered for b in d["baselines"])
    return {"devices": devices, "covered": len(covered), "uncovered": len(devices) - len(covered),
            "pct": round(100 * met / total) if total else None, "deviations": sum(len(b["deviations"]) for d in covered for b in d["baselines"])}


@router.get("/api/assessments/{assessment_id}/baselines/deviations.csv")
def deviations_csv(assessment_id: str, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> StreamingResponse:
    if not db.get(Assessment, assessment_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Assessment not found.")
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Device", "Baseline", "Version", "Met", "Checked", "Deviation", "Expected", "Found", "Line", "Block", "Fix"])
    for d in _device_results(db, assessment_id):
        for b in d["baselines"]:
            if not b["deviations"]:
                w.writerow([d["hostname"], b["name"], b["version"], b["met"], b["total"], "None", "", "", "", "", ""])
            for x in b["deviations"]:
                w.writerow([d["hostname"], b["name"], b["version"], b["met"], b["total"], bl.KIND_TEXT[x["kind"]], _safe(x["expected"]), _safe(x["found"]),
                            x["line"] or "", _safe(x["scope"]), _safe(x["fix"])])
    audit(db, "baseline_evidence_exported", user, target_type="assessment", target_id=assessment_id, ip=client_ip(request))
    db.commit()
    name = f"ABH2_baseline-deviations_{assessment_id}_{datetime.now(UTC):%Y-%m-%d}.csv"
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="{name}"'})


def _safe(v: str) -> str:
    return "'" + v if v[:1] in ("=", "+", "-", "@") else v
