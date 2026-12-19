"""Organisation security settings (admin): two-factor policy and directory (LDAP) sign-in."""

import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import Field
from sqlalchemy.orm import Session

from ..db import get_db
from ..directory import DirectoryError, get_config, save_config
from ..models import AppSetting, User
from ..schemas import ApiModel
from ..security import audit, client_ip, require_role, revoke_sessions, security_policy

router = APIRouter(tags=["settings"])


class PolicyIn(ApiModel):
    require_mfa_for_admins: bool


class DirectoryIn(ApiModel):
    enabled: bool = False
    url: str = Field(default="", max_length=300)
    start_tls: bool = False
    bind_dn: str = Field(default="", max_length=500)
    bind_password: str | None = Field(default=None, max_length=500)  # empty: keep the stored one
    base_dn: str = Field(default="", max_length=500)
    user_filter: str = Field(default="", max_length=500)
    admin_group: str = Field(default="", max_length=500)
    auditor_group: str = Field(default="", max_length=500)
    viewer_group: str = Field(default="", max_length=500)


@router.get("/api/settings/security")
def read_policy(_: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> dict:
    return security_policy(db)


@router.put("/api/settings/security")
def save_policy(body: PolicyIn, request: Request, user: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> dict:
    if body.require_mfa_for_admins and not user.totp_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "Set up two-factor sign-in for your own account first, or you'd lock yourself out.")
    row = db.get(AppSetting, "security")
    value = {"requireMfaForAdmins": body.require_mfa_for_admins}
    if row is None:
        db.add(AppSetting(key="security", value=value))
    else:
        row.value = value
    audit(db, "security_policy_changed", user, detail=value, ip=client_ip(request))
    db.commit()
    return value


@router.get("/api/settings/directory")
def read_directory(_: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> dict:
    return get_config(db)


@router.put("/api/settings/directory")
def save_directory(body: DirectoryIn, request: Request, user: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> dict:
    cfg = {"enabled": body.enabled, "url": body.url.strip(), "startTls": body.start_tls, "bindDn": body.bind_dn.strip(),
           "baseDn": body.base_dn.strip(), "userFilter": body.user_filter.strip() or None, "adminGroup": body.admin_group.strip(),
           "auditorGroup": body.auditor_group.strip(), "viewerGroup": body.viewer_group.strip()}
    cfg = {k: v for k, v in cfg.items() if v is not None}
    try:
        out = save_config(db, cfg, body.bind_password or None)
    except DirectoryError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from None
    audit(db, "directory_settings_changed", user, detail={k: v for k, v in out.items() if k != "hasBindPassword"}, ip=client_ip(request))
    db.commit()
    return out


@router.post("/api/users/{user_id}/mfa/reset", status_code=status.HTTP_204_NO_CONTENT)
def reset_mfa(user_id: uuid.UUID, request: Request, admin: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> None:
    """For someone who lost their phone and recovery codes. Their sessions end; they set it up again at next sign-in."""
    u = db.get(User, user_id)
    if u is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found.")
    u.totp_enabled, u.totp_secret, u.recovery_codes, u.totp_last_counter = False, None, [], None
    revoke_sessions(db, u.id)
    audit(db, "mfa_reset", admin, target_type="user", target_id=str(u.id), ip=client_ip(request))
    db.commit()
