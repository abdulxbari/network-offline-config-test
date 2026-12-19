"""Change validation: check a proposed config for a device before it is deployed. Usable from a CI pipeline with an API token."""

import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..analysis.validation import validate
from ..crypto import unseal
from ..db import get_db
from ..models import Assessment, ChangeValidation, ConfigFile, Device, User
from ..parsing import MAX_BYTES, parse_config
from ..parsing.detect import decode
from ..parsing.model import DeviceFacts
from ..security import audit, client_ip, current_user, require_role
from .configs import split_contexts

router = APIRouter(prefix="/api/assessments/{assessment_id}", tags=["change validation"])


def _device(db: Session, assessment_id: str, device_id: uuid.UUID) -> Device:
    d = db.get(Device, device_id)
    if not d or d.assessment_id != assessment_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Device not found in this assessment.")
    return d


def _proposed(name: str, data: bytes, device: Device, current: DeviceFacts) -> tuple[DeviceFacts, str]:
    """Parse the proposed file. A multi-VDOM / multi-vsys export is cut down to this device's virtual firewall."""
    context = device.hostname.split("/", 1)[1] if "/" in device.hostname else None
    parts = split_contexts(name, data)
    chosen = next((p for p in parts if p[2] == context), None) if context else None
    if chosen is None:
        if len(parts) > 1:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT,
                                f"The file holds several virtual firewalls ({', '.join(str(p[2]) for p in parts)}); none matches {device.hostname}.")
        chosen = parts[0]
    out = parse_config(chosen[1])
    if out.facts is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"The proposed file couldn't be read: {out.message}")
    if out.facts.vendor != current.vendor:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT,
                            f"The proposed file is a {out.detection.os or out.facts.vendor} config, but {device.hostname} runs {current.os}.")
    if context:
        out.facts.hostname = f"{out.facts.hostname}/{context}"
    return out.facts, decode(chosen[1])


@router.post("/devices/{device_id}/validate")
async def validate_change(
    assessment_id: str,
    device_id: uuid.UUID,
    request: Request,
    file: Annotated[UploadFile | None, File(description="The proposed configuration file")] = None,
    text: Annotated[str | None, Form(description="Or the proposed configuration as text")] = None,
    fail_on: Annotated[Literal["high", "any", "none"], Form(alias="failOn")] = "high",
    user: User = Depends(require_role("auditor")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not db.get(Assessment, assessment_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Assessment not found.")
    device = _device(db, assessment_id, device_id)
    if file is not None:
        data = await file.read(MAX_BYTES + 1)
        name = file.filename or "proposed.conf"
    elif text:
        data, name = text.encode(), "pasted text"
    else:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Upload the proposed configuration file or paste it.")
    if len(data) > MAX_BYTES:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, f"File is larger than {MAX_BYTES // (1024 * 1024)} MB.")
    if not device.model:
        raise HTTPException(status.HTTP_409_CONFLICT, f"{device.hostname} hasn't been parsed, so there is nothing to compare with.")
    cf = db.get(ConfigFile, device.config_file_id)
    current_text = decode(unseal(cf.content)) if cf else ""
    current = DeviceFacts.model_validate(device.model)
    proposed, proposed_text = _proposed(name, data, device, current)

    result = validate(db, device, current, current_text, proposed, proposed_text, fail_on)
    via = "api" if getattr(request.state, "api_token", None) else "web"
    rec = ChangeValidation(assessment_id=assessment_id, device_id=device.id, user_id=user.id, file_name=name[:255], via=via,
                           policy=fail_on, verdict=result["verdict"], counts=result["counts"], reasons=result["reasons"])
    db.add(rec)
    audit(db, "change_validated", user, target_type="device", target_id=str(device.id),
          detail={"verdict": result["verdict"], "policy": fail_on, "file": name[:255], **result["counts"]}, ip=client_ip(request))
    db.commit()
    return {"id": str(rec.id), **result}


@router.get("/validations")
def list_validations(assessment_id: str, _: User = Depends(current_user), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.execute(select(ChangeValidation, Device.hostname, User.name)
                      .join(Device, Device.id == ChangeValidation.device_id)
                      .outerjoin(User, User.id == ChangeValidation.user_id)
                      .where(ChangeValidation.assessment_id == assessment_id)
                      .order_by(ChangeValidation.created_at.desc()).limit(50))
    return [{"id": str(v.id), "deviceId": str(v.device_id), "hostname": host, "user": uname, "fileName": v.file_name, "via": v.via,
             "policy": v.policy, "verdict": v.verdict, "counts": v.counts, "reasons": v.reasons, "createdAt": v.created_at.isoformat()}
            for v, host, uname in rows]
