from app import db as appdb
from app.models import AuditLog, UserSession

from .conftest import CSRF, PASSWORD, login, make_user


def test_login_sets_httponly_cookie_and_me_works(client):
    email = make_user("auditor")
    r = client.post("/api/auth/login", json={"email": email.upper(), "password": PASSWORD}, headers=CSRF)
    assert r.status_code == 200
    assert r.json()["role"] == "auditor" and "passwordHash" not in r.json()
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie
    assert client.get("/api/auth/me").json()["email"] == email


def test_session_token_is_stored_hashed(client):
    login(client, "viewer")
    token = client.cookies.get("abh2_session")
    with appdb.session_factory()() as db:
        hashes = [s.token_hash for s in db.query(UserSession)]
    assert len(hashes) == 1 and token not in hashes and len(hashes[0]) == 64


def test_wrong_password_and_unknown_user_give_same_message(client):
    email = make_user("auditor")
    a = client.post("/api/auth/login", json={"email": email, "password": "nope-nope-nope"}, headers=CSRF)
    b = client.post("/api/auth/login", json={"email": "nobody@abh2.test", "password": "nope-nope-nope"}, headers=CSRF)
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()


def test_lockout_after_repeated_failures(client):
    email = make_user("auditor")
    for _ in range(5):
        client.post("/api/auth/login", json={"email": email, "password": "wrong-password!"}, headers=CSRF)
    r = client.post("/api/auth/login", json={"email": email, "password": PASSWORD}, headers=CSRF)
    assert r.status_code == 429
    with appdb.session_factory()() as db:
        assert db.query(AuditLog).filter(AuditLog.action == "login_failed").count() == 6


def test_unsafe_request_without_csrf_header_is_rejected(client):
    email = make_user("auditor")
    r = client.post("/api/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 403


def test_logout_ends_session(client):
    login(client, "auditor")
    assert client.post("/api/auth/logout", headers=CSRF).status_code == 204
    assert client.get("/api/auth/me").status_code == 401


def test_requires_sign_in(client):
    assert client.get("/api/assessments").status_code == 401


def test_change_password(client):
    login(client, "auditor")
    bad = client.post("/api/auth/password", json={"currentPassword": "wrong", "newPassword": "another-long-pass-2"}, headers=CSRF)
    assert bad.status_code == 400
    ok = client.post("/api/auth/password", json={"currentPassword": PASSWORD, "newPassword": "another-long-pass-2"}, headers=CSRF)
    assert ok.status_code == 204


def test_admin_manages_users_and_last_admin_is_protected(client):
    login(client, "admin")
    r = client.post("/api/users", json={"email": "new@abh2.test", "name": "New", "role": "viewer", "password": "orange-river-42"}, headers=CSRF)
    assert r.status_code == 201
    dup = client.post("/api/users", json={"email": "NEW@abh2.test", "name": "Dup", "role": "viewer", "password": "orange-river-42"}, headers=CSRF)
    assert dup.status_code == 409
    short = client.post("/api/users", json={"email": "s@abh2.test", "name": "S", "password": "short"}, headers=CSRF)
    assert short.status_code == 422
    me = client.get("/api/auth/me").json()
    assert client.patch(f"/api/users/{me['id']}", json={"role": "viewer"}, headers=CSRF).status_code == 409


def test_non_admin_cannot_manage_users(client):
    login(client, "auditor")
    assert client.get("/api/users").status_code == 403



def test_password_policy(client):
    login(client, "admin")
    for pw, why in (("x" * 12, "easy"), ("password1234", "easy"), ("newperson-secret", "email name")):
        r = client.post("/api/users", json={"email": "newperson@abh2.test", "name": "N", "password": pw}, headers=CSRF)
        assert r.status_code == 422 and why in r.json()["detail"], (pw, r.json())


def test_idle_sessions_end(client):
    from datetime import timedelta

    from app.security import utcnow

    login(client, "auditor")
    with appdb.session_factory()() as db:
        s = db.query(UserSession).one()
        s.last_seen_at = utcnow() - timedelta(minutes=61)
        db.commit()
    r = client.get("/api/auth/me")
    assert r.status_code == 401 and "inactivity" in r.json()["detail"]


def test_password_change_signs_out_other_browsers(client):
    from fastapi.testclient import TestClient

    from app.main import create_app

    email = make_user("auditor")
    other = TestClient(create_app())
    assert other.post("/api/auth/login", json={"email": email, "password": PASSWORD}, headers=CSRF).status_code == 200
    client.post("/api/auth/login", json={"email": email, "password": PASSWORD}, headers=CSRF)
    r = client.post("/api/auth/password", json={"currentPassword": PASSWORD, "newPassword": "a-brand-new-phrase-9"}, headers=CSRF)
    assert r.status_code == 204
    assert client.get("/api/auth/me").status_code == 200  # this browser stays signed in
    assert other.get("/api/auth/me").status_code == 401


def test_deactivating_a_user_ends_their_sessions(client):
    from fastapi.testclient import TestClient

    from app.main import create_app

    victim = make_user("viewer")
    other = TestClient(create_app())
    other.post("/api/auth/login", json={"email": victim, "password": PASSWORD}, headers=CSRF)
    login(client, "admin")
    vid = next(u["id"] for u in client.get("/api/users").json() if u["email"] == victim)
    client.patch(f"/api/users/{vid}", json={"isActive": False}, headers=CSRF)
    assert other.get("/api/auth/me").status_code == 401
    assert client.post(f"/api/users/{vid}/password", json={"password": "short"}, headers=CSRF).status_code == 422
    assert client.post(f"/api/users/{vid}/password", json={"password": "violet-harbour-77"}, headers=CSRF).status_code == 204


def test_ip_throttle(client, monkeypatch):
    from app import security

    monkeypatch.setattr(security, "_ip_failures", {})
    monkeypatch.setattr(security.get_settings(), "ip_failed_logins", 3)
    for i in range(3):
        client.post("/api/auth/login", json={"email": f"nobody{i}@abh2.test", "password": "wrong-password!"}, headers=CSRF)
    email = make_user("auditor")
    r = client.post("/api/auth/login", json={"email": email, "password": PASSWORD}, headers=CSRF)
    assert r.status_code == 429 and "address" in r.json()["detail"]


def test_audit_log_api(client):
    login(client, "admin")
    client.post("/api/assessments", json={"name": "A", "client": "B"}, headers=CSRF)
    page = client.get("/api/audit?limit=1").json()
    assert page["items"][0]["action"] == "assessment_created" and page["nextBefore"]
    older = client.get(f"/api/audit?before={page['nextBefore']}").json()["items"]
    assert older[0]["action"] == "login"
    assert {"login", "assessment_created"} <= set(client.get("/api/audit/actions").json())
    csv_text = client.get("/api/audit/export").content.decode("utf-8-sig")
    assert csv_text.startswith("id,time (UTC),user") and "assessment_created" in csv_text


def test_audit_log_is_admin_only(client):
    login(client, "auditor")
    assert client.get("/api/audit").status_code == 403
    assert client.get("/api/audit/export").status_code == 403


def test_security_headers(client):
    r = client.get("/api/health")
    assert r.headers["x-frame-options"] == "DENY" and r.headers["cache-control"] == "no-store"
    assert "camera=()" in r.headers["permissions-policy"]


def test_production_mode_hides_docs_and_sends_strict_headers(monkeypatch):
    from fastapi.testclient import TestClient

    from app.config import get_settings
    from app.main import create_app

    monkeypatch.setattr(get_settings(), "env", "production")
    with TestClient(create_app()) as c:
        assert c.get("/api/docs").status_code == 404 and c.get("/api/openapi.json").status_code == 404
        r = c.get("/api/health")
        assert r.headers["strict-transport-security"].startswith("max-age=")
