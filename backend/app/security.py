"""Passwords, sessions, roles and audit logging."""

import hashlib
import secrets
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Depends, HTTPException, Request, Response, status
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .config import get_settings
from .db import get_db
from .models import AuditLog, User, UserSession

_hasher = PasswordHasher()
# Used to spend the same time on unknown e-mail addresses as on real ones.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))

MIN_PASSWORD_LENGTH = 12
COMMON_PASSWORDS = {"password1234", "passw0rd1234", "123456789012", "qwertyuiop12", "administrator", "changeme1234",
                    "welcome12345", "abh2abh2abh2", "letmein12345", "p@ssw0rd1234"}


def check_password(password: str, email: str = "") -> None:
    """Raise ValueError with a readable reason when a password is too weak."""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
    low = password.lower()
    if low in COMMON_PASSWORDS or len(set(low)) < 5:
        raise ValueError("This password is too easy to guess. Use a longer phrase.")
    local = email.split("@")[0].lower()
    if local and len(local) >= 3 and local in low:
        raise ValueError("The password must not contain the email name.")
ROLE_RANK = {"viewer": 0, "auditor": 1, "admin": 2}


def utcnow() -> datetime:
    return datetime.now(UTC)


def hash_password(password: str, email: str = "") -> str:
    check_password(password, email)
    return _hasher.hash(password)


def revoke_sessions(db: Session, user_id, keep_token_hash: str | None = None) -> None:
    q = delete(UserSession).where(UserSession.user_id == user_id)
    if keep_token_hash:
        q = q.where(UserSession.token_hash != keep_token_hash)
    db.execute(q)


def session_hash(request: Request) -> str | None:
    token = request.cookies.get(get_settings().session_cookie)
    return _token_hash(token) if token else None


# ---------------------------------------------------------------- per-address throttle
_ip_failures: dict[str, list[float]] = {}


def ip_throttled(ip: str | None) -> bool:
    s = get_settings()
    if not ip:
        return False
    cutoff = utcnow().timestamp() - s.ip_window_minutes * 60
    hits = [t for t in _ip_failures.get(ip, []) if t > cutoff]
    _ip_failures[ip] = hits
    return len(hits) >= s.ip_failed_logins


def note_ip_failure(ip: str | None) -> None:
    if ip:
        _ip_failures.setdefault(ip, []).append(utcnow().timestamp())


def verify_password(password_hash: str | None, password: str) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerificationError, InvalidHashError):
        return False


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def audit(db: Session, action: str, user: User | None = None, *, target_type: str | None = None,
          target_id: str | None = None, detail: dict[str, Any] | None = None, ip: str | None = None) -> None:
    db.add(AuditLog(action=action, user_id=user.id if user else None, target_type=target_type,
                    target_id=target_id, detail=detail or {}, ip=ip))


# ---------------------------------------------------------------- sign-in
class LoginError(Exception):
    def __init__(self, message: str, locked: bool = False):
        super().__init__(message)
        self.locked = locked


def _directory_login(db: Session, email: str, password: str, user: User | None) -> User:
    """Sign in through LDAP; create or update the local record so roles follow the directory."""
    from .directory import DirectoryError
    from .directory import authenticate as ldap_auth

    try:
        info = ldap_auth(db, email, password)
    except DirectoryError as e:
        if user:
            user.failed_logins += 1
            if user.failed_logins >= get_settings().max_failed_logins:
                user.locked_until = utcnow() + timedelta(minutes=get_settings().lockout_minutes)
                user.failed_logins = 0
            db.commit()
        raise LoginError(str(e)) from None
    if user is None:
        user = db.scalar(select(User).where(User.email == info["email"]))
    if user is None:
        user = User(email=info["email"], name=info["name"], role=info["role"], password_hash="!directory", auth_source="ldap")
        db.add(user)
        db.flush()
        audit(db, "user_created_from_directory", user, detail={"role": info["role"]})
    elif user.auth_source != "ldap":
        raise LoginError("Email or password is incorrect.")  # a local account with the same email: never merged
    if not user.is_active:
        raise LoginError("Email or password is incorrect.")
    user.name, user.role = info["name"], info["role"]
    user.failed_logins, user.locked_until, user.last_login_at = 0, None, utcnow()
    return user


def authenticate(db: Session, email: str, password: str) -> User:
    s = get_settings()
    user = db.scalar(select(User).where(User.email == email.strip().lower()))
    now = utcnow()
    if user and user.locked_until and user.locked_until > now:
        verify_password(None, password)
        raise LoginError("Too many failed attempts. Try again later.", locked=True)
    if (user and user.auth_source == "ldap") or (user is None and _directory_enabled(db)):
        return _directory_login(db, email, password, user)
    if not user or not user.is_active or not verify_password(user.password_hash if user else None, password):
        if user:
            user.failed_logins += 1
            if user.failed_logins >= s.max_failed_logins:
                user.locked_until = now + timedelta(minutes=s.lockout_minutes)
                user.failed_logins = 0
            db.commit()
        raise LoginError("Email or password is incorrect.")
    if _hasher.check_needs_rehash(user.password_hash):
        user.password_hash = _hasher.hash(password)
    user.failed_logins = 0
    user.locked_until = None
    user.last_login_at = now
    return user


def start_session(db: Session, response: Response, user: User, request: Request) -> None:
    s = get_settings()
    token = secrets.token_urlsafe(32)
    db.add(UserSession(token_hash=_token_hash(token), user_id=user.id, expires_at=utcnow() + timedelta(hours=s.session_hours),
                       ip=client_ip(request), user_agent=(request.headers.get("user-agent") or "")[:300]))
    response.set_cookie(s.session_cookie, token, max_age=s.session_hours * 3600, httponly=True, secure=s.cookie_secure,
                        samesite="lax", path="/")


def end_session(db: Session, response: Response, request: Request) -> None:
    s = get_settings()
    token = request.cookies.get(s.session_cookie)
    if token:
        db.execute(delete(UserSession).where(UserSession.token_hash == _token_hash(token)))
    response.delete_cookie(s.session_cookie, path="/")


# ---------------------------------------------------------------- dependencies
def _directory_enabled(db: Session) -> bool:
    from .models import AppSetting

    row = db.get(AppSetting, "ldap")
    return bool(row and row.value.get("enabled"))


def security_policy(db: Session) -> dict[str, Any]:
    from .models import AppSetting

    row = db.get(AppSetting, "security")
    return {"requireMfaForAdmins": False, **(row.value if row else {})}


MFA_SETUP_PATHS = ("/api/auth/me", "/api/auth/logout", "/api/auth/mfa/")


def _token_user(request: Request, db: Session, raw: str) -> User:
    from .models import ApiToken

    t = db.scalar(select(ApiToken).where(ApiToken.token_hash == hashlib.sha256(raw.encode()).hexdigest()))
    now = utcnow()
    if t is None or t.revoked_at or (t.expires_at and t.expires_at <= now):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "This API token is not valid.")
    user = db.get(User, t.user_id)
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "This API token is not valid.")
    if t.read_only and request.method in UNSAFE_METHODS:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "This API token is read-only.")
    if t.last_used_at is None or now - t.last_used_at > timedelta(minutes=5):
        t.last_used_at = now
        db.commit()
    request.state.api_token = t.id
    return user


def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    s = get_settings()
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return _token_user(request, db, auth[7:].strip())
    token = request.cookies.get(s.session_cookie)
    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Sign in to continue.")
    sess = db.get(UserSession, _token_hash(token))
    now = utcnow()
    if not sess or sess.expires_at <= now or not sess.user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Your session has ended. Sign in again.")
    if (now - sess.last_seen_at) > timedelta(minutes=s.session_idle_minutes):
        db.delete(sess)
        db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "You were signed out after a period of inactivity. Sign in again.")
    if (now - sess.last_seen_at) > timedelta(minutes=5):
        sess.last_seen_at = now
        db.commit()
    user = sess.user
    if (user.role == "admin" and not user.totp_enabled and security_policy(db)["requireMfaForAdmins"]
            and not request.url.path.startswith(MFA_SETUP_PATHS)):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Set up two-factor sign-in before continuing (required for admins).")
    return user


def require_role(minimum: str) -> Callable[..., User]:
    def dep(user: User = Depends(current_user)) -> User:
        if ROLE_RANK[user.role] < ROLE_RANK[minimum]:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "You don't have permission to do this.")
        return user

    return dep


CSRF_HEADER = "x-requested-with"
CSRF_VALUE = "abh2"
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
