"""Personal API tokens for scripts and CI pipelines (Authorization: Bearer abh2_…).

A token acts as its owner with the owner's role, or read-only. Only a SHA-256 hash is stored; the token is shown once.
Tokens are created and revoked from a signed-in browser session, never with another token.
"""

import hashlib
import secrets
import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import ApiToken, User
from ..schemas import ApiModel
from ..security import audit, client_ip, current_user, utcnow

router = APIRouter(prefix="/api/tokens", tags=["tokens"])


class TokenIn(ApiModel):
    name: str = Field(min_length=1, max_length=80)
    read_only: bool = True
    expires_in_days: int | None = Field(default=90, ge=1, le=730)


def _out(t: ApiToken) -> dict:
    return {"id": str(t.id), "name": t.name, "prefix": t.prefix, "readOnly": t.read_only, "createdAt": t.created_at.isoformat(),
            "expiresAt": t.expires_at.isoformat() if t.expires_at else None,
            "lastUsedAt": t.last_used_at.isoformat() if t.last_used_at else None, "revoked": t.revoked_at is not None}


def _session_only(request: Request) -> None:
    if getattr(request.state, "api_token", None):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Manage API tokens from the web app, not with another token.")


@router.get("")
def list_tokens(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> list[dict]:
    _session_only(request)
    return [_out(t) for t in db.scalars(select(ApiToken).where(ApiToken.user_id == user.id).order_by(ApiToken.created_at.desc()))]


@router.post("", status_code=status.HTTP_201_CREATED)
def create_token(body: TokenIn, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    _session_only(request)
    raw = "abh2_" + secrets.token_urlsafe(32)
    t = ApiToken(user_id=user.id, name=body.name.strip(), prefix=raw[:12], token_hash=hashlib.sha256(raw.encode()).hexdigest(),
                 read_only=body.read_only, expires_at=utcnow() + timedelta(days=body.expires_in_days) if body.expires_in_days else None)
    db.add(t)
    db.flush()
    audit(db, "api_token_created", user, detail={"token": str(t.id), "name": t.name, "readOnly": t.read_only}, ip=client_ip(request))
    db.commit()
    return {**_out(t), "token": raw}  # shown once


@router.delete("/{token_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_token(token_id: uuid.UUID, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> None:
    _session_only(request)
    t = db.get(ApiToken, token_id)
    if t is None or (t.user_id != user.id and user.role != "admin"):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Token not found.")
    t.revoked_at = utcnow()
    audit(db, "api_token_revoked", user, detail={"token": str(t.id)}, ip=client_ip(request))
    db.commit()
