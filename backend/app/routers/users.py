import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import User
from ..schemas import ApiModel, UserCreateIn, UserOut, UserUpdateIn
from ..security import audit, client_ip, hash_password, require_role, revoke_sessions

router = APIRouter(prefix="/api/users", tags=["users"])
admin_only = require_role("admin")


@router.get("", response_model=list[UserOut])
def list_users(_: User = Depends(admin_only), db: Session = Depends(get_db)) -> list[User]:
    return list(db.scalars(select(User).order_by(User.name)))


@router.post("", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(body: UserCreateIn, request: Request, admin: User = Depends(admin_only), db: Session = Depends(get_db)) -> User:
    try:
        pw = hash_password(body.password, body.email)
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from None
    user = User(email=body.email.lower(), name=body.name.strip(), role=body.role, password_hash=pw)
    db.add(user)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "A user with this email already exists.")
    audit(db, "user_created", admin, target_type="user", target_id=str(user.id), detail={"role": user.role}, ip=client_ip(request))
    db.commit()
    return user


@router.patch("/{user_id}", response_model=UserOut)
def update_user(user_id: uuid.UUID, body: UserUpdateIn, request: Request, admin: User = Depends(admin_only),
                db: Session = Depends(get_db)) -> User:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found.")
    changes = body.model_dump(exclude_unset=True)
    demoting = changes.get("role", "admin") != "admin" or changes.get("is_active") is False
    if user.role == "admin" and demoting:
        admins = db.scalar(select(func.count()).select_from(User).where(User.role == "admin", User.is_active.is_(True)))
        if (admins or 0) <= 1:
            raise HTTPException(status.HTTP_409_CONFLICT, "There must be at least one active admin.")
    for k, v in changes.items():
        setattr(user, k, v)
    if changes.get("is_active") is False or "role" in changes:
        revoke_sessions(db, user.id)  # take effect immediately
    audit(db, "user_updated", admin, target_type="user", target_id=str(user.id), detail=changes, ip=client_ip(request))
    db.commit()
    return user


class PasswordResetIn(ApiModel):
    password: str


@router.post("/{user_id}/password", status_code=status.HTTP_204_NO_CONTENT)
def reset_password(user_id: uuid.UUID, body: PasswordResetIn, request: Request, admin: User = Depends(admin_only),
                   db: Session = Depends(get_db)) -> None:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found.")
    try:
        user.password_hash = hash_password(body.password, user.email)
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from None
    user.failed_logins, user.locked_until = 0, None
    revoke_sessions(db, user.id)
    audit(db, "password_reset", admin, target_type="user", target_id=str(user.id), ip=client_ip(request))
    db.commit()
