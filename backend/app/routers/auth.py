import hashlib
import secrets
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from .. import mfa
from ..crypto import seal, unseal
from ..db import get_db
from ..models import LoginChallenge, User
from ..schemas import LoginIn, MfaChallengeOut, MfaCodeIn, MfaVerifyIn, PasswordChangeIn, UserOut
from ..security import (
    LoginError,
    audit,
    authenticate,
    client_ip,
    current_user,
    end_session,
    hash_password,
    ip_throttled,
    note_ip_failure,
    revoke_sessions,
    security_policy,
    session_hash,
    start_session,
    utcnow,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _ticket_hash(ticket: str) -> str:
    return hashlib.sha256(ticket.encode()).hexdigest()


@router.post("/login", response_model=UserOut | MfaChallengeOut)
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)) -> User | MfaChallengeOut:
    ip = client_ip(request)
    if ip_throttled(ip):
        audit(db, "login_throttled", detail={"email": body.email.strip().lower()[:254]}, ip=ip)
        db.commit()
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many failed sign-ins from this address. Try again later.")
    try:
        user = authenticate(db, body.email, body.password)
    except LoginError as e:
        note_ip_failure(ip)
        audit(db, "login_failed", detail={"email": body.email.strip().lower()[:254], "locked": e.locked}, ip=ip)
        db.commit()
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS if e.locked else status.HTTP_401_UNAUTHORIZED, str(e))
    if user.totp_enabled:
        # Password correct: now the second factor. No session until it is given.
        ticket = secrets.token_urlsafe(32)
        db.add(LoginChallenge(token_hash=_ticket_hash(ticket), user_id=user.id, expires_at=utcnow() + timedelta(minutes=5)))
        audit(db, "login_password_ok_mfa_pending", user, ip=ip)
        db.commit()
        return MfaChallengeOut(ticket=ticket)
    start_session(db, response, user, request)
    audit(db, "login", user, ip=client_ip(request))
    db.commit()
    return user


@router.post("/mfa/verify", response_model=UserOut)
def mfa_verify(body: MfaVerifyIn, request: Request, response: Response, db: Session = Depends(get_db)) -> User:
    """Second sign-in step: a code from the authenticator app, or a one-time recovery code."""
    ip = client_ip(request)
    ch = db.get(LoginChallenge, _ticket_hash(body.ticket))
    if ch is None or ch.expires_at <= utcnow() or ch.attempts >= 5:
        if ch:
            db.delete(ch)
            db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "This sign-in has expired. Enter your email and password again.")
    user = db.get(User, ch.user_id)
    assert user is not None
    ok = False
    step = mfa.verify(unseal(user.totp_secret or b"", b"totp").decode(), body.code, user.totp_last_counter)
    if step is not None:
        user.totp_last_counter, ok = step, True
    elif mfa.hash_code(body.code) in user.recovery_codes:
        user.recovery_codes = [c for c in user.recovery_codes if c != mfa.hash_code(body.code)]
        ok = True
        audit(db, "mfa_recovery_code_used", user, detail={"left": len(user.recovery_codes)}, ip=ip)
    if not ok:
        ch.attempts += 1
        note_ip_failure(ip)
        audit(db, "login_mfa_failed", user, ip=ip)
        db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "That code isn't right. Try the current code from your authenticator app.")
    db.delete(ch)
    start_session(db, response, user, request)
    audit(db, "login", user, detail={"mfa": True}, ip=ip)
    db.commit()
    return user


@router.post("/mfa/setup")
def mfa_setup(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    """Start setting up two-factor sign-in: a new secret to scan. It takes effect only after /mfa/enable."""
    if getattr(request.state, "api_token", None):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Set up two-factor sign-in from the web app, not with an API token.")
    if user.totp_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "Two-factor sign-in is already on. Turn it off first to set it up again.")
    secret = mfa.new_secret()
    user.totp_secret = seal(secret.encode(), b"totp")
    db.commit()
    uri = mfa.otpauth_uri(secret, user.email)
    return {"secret": secret, "uri": uri, "qrSvg": mfa.qr_svg(uri)}


@router.post("/mfa/enable")
def mfa_enable(body: MfaCodeIn, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    if not user.totp_secret:
        raise HTTPException(status.HTTP_409_CONFLICT, "Start the setup first.")
    step = mfa.verify(unseal(user.totp_secret, b"totp").decode(), body.code, None)
    if step is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "That code isn't right. Check the time on your phone and try the current code.")
    codes = mfa.new_recovery_codes()
    user.totp_enabled, user.totp_last_counter, user.recovery_codes = True, step, [mfa.hash_code(c) for c in codes]
    audit(db, "mfa_enabled", user, ip=client_ip(request))
    db.commit()
    return {"recoveryCodes": codes}


@router.post("/mfa/disable", status_code=status.HTTP_204_NO_CONTENT)
def mfa_disable(body: MfaCodeIn, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> None:
    if not user.totp_enabled:
        return
    if user.auth_source == "local" and not verify_password(user.password_hash, body.password):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Your password isn't right.")
    if mfa.verify(unseal(user.totp_secret or b"", b"totp").decode(), body.code, None) is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "That code isn't right.")
    user.totp_enabled, user.totp_secret, user.recovery_codes, user.totp_last_counter = False, None, [], None
    audit(db, "mfa_disabled", user, ip=client_ip(request))
    db.commit()


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(request: Request, response: Response, db: Session = Depends(get_db)) -> Response:
    end_session(db, response, request)
    db.commit()
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(current_user), db: Session = Depends(get_db)) -> UserOut:
    out = UserOut.model_validate(user)
    out.mfa_setup_required = user.role == "admin" and not user.totp_enabled and security_policy(db)["requireMfaForAdmins"]
    return out


@router.post("/password", status_code=status.HTTP_204_NO_CONTENT)
def change_password(body: PasswordChangeIn, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> None:
    db_user = db.merge(user)
    if not verify_password(db_user.password_hash, body.current_password):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Current password is incorrect.")
    try:
        db_user.password_hash = hash_password(body.new_password, db_user.email)
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from None
    revoke_sessions(db, db_user.id, keep_token_hash=session_hash(request))  # sign out other browsers
    audit(db, "password_changed", db_user, ip=client_ip(request))
    db.commit()
