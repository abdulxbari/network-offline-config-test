"""Two-factor sign-in, directory (LDAP) sign-in and API tokens."""

import time

import pytest

from app import mfa

from .conftest import CSRF, PASSWORD, login, make_user


def enable_mfa(client) -> str:
    setup = client.post("/api/auth/mfa/setup", headers=CSRF).json()
    assert setup["uri"].startswith("otpauth://totp/") and "<svg" in setup["qrSvg"]
    secret = setup["secret"]
    codes = client.post("/api/auth/mfa/enable", json={"code": mfa.code_at(secret, int(time.time() // 30))}, headers=CSRF).json()["recoveryCodes"]
    assert len(codes) == 10
    return secret, codes


def test_two_factor_sign_in(client):
    login(client, "auditor")
    secret, codes = enable_mfa(client)
    client.post("/api/auth/logout", headers=CSRF)
    r = client.post("/api/auth/login", json={"email": "auditor@abh2.test", "password": PASSWORD}, headers=CSRF).json()
    assert r["mfaRequired"] is True and client.get("/api/auth/me").status_code == 401  # no session yet
    assert client.post("/api/auth/mfa/verify", json={"ticket": r["ticket"], "code": "000000"}, headers=CSRF).status_code == 401
    # A recovery code works once.
    ok = client.post("/api/auth/mfa/verify", json={"ticket": r["ticket"], "code": codes[0]}, headers=CSRF)
    assert ok.status_code == 200 and ok.json()["totpEnabled"] is True
    client.post("/api/auth/logout", headers=CSRF)
    r = client.post("/api/auth/login", json={"email": "auditor@abh2.test", "password": PASSWORD}, headers=CSRF).json()
    assert client.post("/api/auth/mfa/verify", json={"ticket": r["ticket"], "code": codes[0]}, headers=CSRF).status_code == 401
    # The current authenticator code works; the same code can't be reused.
    code = mfa.code_at(secret, int(time.time() // 30) + 1)
    assert client.post("/api/auth/mfa/verify", json={"ticket": r["ticket"], "code": code}, headers=CSRF).status_code == 200
    client.post("/api/auth/logout", headers=CSRF)
    r = client.post("/api/auth/login", json={"email": "auditor@abh2.test", "password": PASSWORD}, headers=CSRF).json()
    assert client.post("/api/auth/mfa/verify", json={"ticket": r["ticket"], "code": code}, headers=CSRF).status_code == 401


def test_admin_policy_requires_mfa(client):
    login(client, "admin")
    assert client.put("/api/settings/security", json={"requireMfaForAdmins": True}, headers=CSRF).status_code == 409  # own MFA first
    enable_mfa(client)
    assert client.put("/api/settings/security", json={"requireMfaForAdmins": True}, headers=CSRF).status_code == 200
    client.post("/api/auth/logout", headers=CSRF)
    make_user("admin", "second@abh2.test")
    client.post("/api/auth/login", json={"email": "second@abh2.test", "password": PASSWORD}, headers=CSRF)
    assert client.get("/api/auth/me").json()["mfaSetupRequired"] is True
    assert client.get("/api/assessments").status_code == 403  # blocked until set up
    enable_mfa(client)
    assert client.get("/api/assessments").status_code == 200


def test_api_tokens(client):
    login(client, "auditor")
    ro = client.post("/api/tokens", json={"name": "CI read", "readOnly": True}, headers=CSRF).json()
    rw = client.post("/api/tokens", json={"name": "CI write", "readOnly": False}, headers=CSRF).json()
    assert ro["token"].startswith("abh2_") and "token" not in client.get("/api/tokens").json()[0]
    client.post("/api/auth/logout", headers=CSRF)
    client.cookies.clear()
    h = {"Authorization": f"Bearer {ro['token']}"}
    assert client.get("/api/assessments", headers=h).status_code == 200
    assert client.post("/api/assessments", json={"name": "x", "client": "y"}, headers=h).status_code == 403  # read-only
    w = {"Authorization": f"Bearer {rw['token']}"}
    assert client.post("/api/assessments", json={"name": "From CI", "client": "Acme"}, headers=w).status_code == 201  # no CSRF header needed
    assert client.post("/api/tokens", json={"name": "chain"}, headers=w).status_code == 403  # tokens can't mint tokens
    assert client.get("/api/assessments", headers={"Authorization": "Bearer abh2_nope"}).status_code == 401
    login(client, "auditor")
    client.delete(f"/api/tokens/{ro['id']}", headers=CSRF)
    client.cookies.clear()
    assert client.get("/api/assessments", headers=h).status_code == 401  # revoked


@pytest.fixture
def directory(monkeypatch):
    from ldap3 import MOCK_SYNC, OFFLINE_AD_2012_R2, Connection, Server

    from app import directory as d

    server = Server("fake-ad", get_info=OFFLINE_AD_2012_R2)
    seed = Connection(server, user="cn=svc,dc=acme,dc=test", password="svc-pass", client_strategy=MOCK_SYNC)
    seed.strategy.add_entry("cn=svc,dc=acme,dc=test", {"userPassword": "svc-pass", "sAMAccountName": "svc"})
    seed.strategy.add_entry("cn=Jane Doe,ou=people,dc=acme,dc=test", {
        "userPassword": "Dir-Pass-123!", "sAMAccountName": "jdoe", "mail": "jane@acme.test", "displayName": "Jane Doe",
        "memberOf": ["cn=abh2-auditors,ou=groups,dc=acme,dc=test"], "objectClass": "person"})
    seed.strategy.add_entry("cn=No Group,ou=people,dc=acme,dc=test", {
        "userPassword": "Dir-Pass-123!", "sAMAccountName": "nogroup", "mail": "no@acme.test", "objectClass": "person"})

    def fake_connect(cfg, user, password):
        c = Connection(server, user=user, password=password, client_strategy=MOCK_SYNC)  # entries live on the shared server
        return c if c.bind() else None

    monkeypatch.setattr(d, "_connect", fake_connect)
    return seed


def test_directory_sign_in(client, directory):
    login(client, "admin")
    bad = client.put("/api/settings/directory", json={"enabled": True, "url": "ldap://ad.acme.test", "baseDn": "dc=acme,dc=test",
                                                       "auditorGroup": "cn=abh2-auditors,ou=groups,dc=acme,dc=test"}, headers=CSRF)
    assert bad.status_code == 422  # clear-text LDAP refused
    cfg = {"enabled": True, "url": "ldaps://ad.acme.test", "bindDn": "cn=svc,dc=acme,dc=test", "bindPassword": "svc-pass",
           "baseDn": "dc=acme,dc=test", "userFilter": "(sAMAccountName={username})", "auditorGroup": "cn=abh2-auditors,ou=groups,dc=acme,dc=test"}
    saved = client.put("/api/settings/directory", json=cfg, headers=CSRF).json()
    assert saved["hasBindPassword"] is True and "bindPassword" not in saved
    client.post("/api/auth/logout", headers=CSRF)
    r = client.post("/api/auth/login", json={"email": "jdoe", "password": "Dir-Pass-123!"}, headers=CSRF)
    assert r.status_code == 200 and r.json()["role"] == "auditor" and r.json()["authSource"] == "ldap" and r.json()["email"] == "jane@acme.test"
    client.post("/api/auth/logout", headers=CSRF)
    assert client.post("/api/auth/login", json={"email": "jdoe", "password": "wrong"}, headers=CSRF).status_code == 401
    assert client.post("/api/auth/login", json={"email": "nogroup", "password": "Dir-Pass-123!"}, headers=CSRF).status_code == 401
    assert client.post("/api/auth/login", json={"email": "jdoe", "password": ""}, headers=CSRF).status_code in (401, 422)
    assert client.post("/api/auth/login", json={"email": "*)(objectClass=*", "password": "x"}, headers=CSRF).status_code == 401
