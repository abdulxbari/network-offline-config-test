"""Secrets masked in evidence, source and reports; configs encrypted at rest; retention."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import select

from app import db as appdb
from app.crypto import is_sealed, seal, unseal
from app.models import ConfigFile, Report
from app.redact import redact_line
from app.retention import purge, set_policy

from .conftest import CSRF, PASSWORD, login, make_user

FIX = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize(("line", "expect"), [
    ("enable secret 9 $9$abc$def", "enable secret 9 <removed>"),
    ("username netops privilege 15 password 7 094F471A1A0A", "username netops privilege 15 password 7 <removed>"),
    ("snmp-server community Sup3rS3cret RW 99", "snmp-server community <removed> RW 99"),
    ("snmp-server community public RO", "snmp-server community public RO"),  # a default is the finding itself
    ("crypto isakmp key 6 FakeKey address 198.51.100.2", "crypto isakmp key 6 <removed> address 198.51.100.2"),
    (" tunnel-group X ipsec-attributes ikev1 pre-shared-key S3cr3t", " tunnel-group X ipsec-attributes ikev1 pre-shared-key <removed>"),
    ("    set password ENC SH2abc==", "    set password ENC <removed>"),
    ("set system root-authentication encrypted-password \"$6$x$y\"", "set system root-authentication encrypted-password <removed>"),
    ("<phash>$1$salt$hash</phash>", "<phash><removed></phash>"),
    ("ntp server 10.0.50.5 key 1", "ntp server 10.0.50.5 key 1"),
    ("service password-encryption", "service password-encryption"),
    ("authentication-order [ tacplus password ];", "authentication-order [ tacplus password ];"),
])
def test_redact_line(line, expect):
    assert redact_line(line) == expect


def test_evidence_source_and_reports_are_masked(client):
    login(client, "auditor")
    aid = client.post("/api/assessments", json={"name": "Secrets", "client": "Acme"}, headers=CSRF).json()["id"]
    client.post(f"/api/assessments/{aid}/configs", files={"file": ("r.cfg", (FIX / "ios-xe-router.cfg").read_bytes())}, headers=CSRF)
    findings = client.get(f"/api/assessments/{aid}/findings").json()
    text = "\n".join(e["text"] for f in findings for e in f["evidence"])
    assert "094F471A1A0A" not in text and "Sup3rS3cretRW" not in text and "<removed>" in text
    dev = findings[0]["deviceId"]
    src = client.get(f"/api/assessments/{aid}/devices/{dev}/source").text
    assert "0822455D0A16544541" not in src and "FakeKeyValue" not in src and "hostname" in src
    assert client.get(f"/api/assessments/{aid}/devices/{dev}/source?reveal=true").status_code == 403
    html = client.get(client.post(f"/api/assessments/{aid}/reports", json={"type": "technical", "format": "html", "minSeverity": "info"},
                                  headers=CSRF).json()["downloadUrl"]).text
    assert "094F471A1A0A" not in html and "Sup3rS3cretRW" not in html
    client.post("/api/auth/logout", headers=CSRF)
    make_user("admin", "root@abh2.test")
    client.post("/api/auth/login", json={"email": "root@abh2.test", "password": PASSWORD}, headers=CSRF)
    assert "0822455D0A16544541" in client.get(f"/api/assessments/{aid}/devices/{dev}/source?reveal=true").text
    assert client.get("/api/audit?action=config_secrets_revealed").json()["items"]


def test_configs_encrypted_at_rest(client):
    assert unseal(seal(b"hello")) == b"hello" and is_sealed(seal(b"x"))
    assert unseal(b"legacy plain text") == b"legacy plain text"
    login(client, "auditor")
    aid = client.post("/api/assessments", json={"name": "Enc", "client": "Acme"}, headers=CSRF).json()["id"]
    client.post(f"/api/assessments/{aid}/configs", files={"file": ("a.cfg", (FIX / "asa-firewall.cfg").read_bytes())}, headers=CSRF)
    with appdb.session_factory()() as db:
        cf = db.scalar(select(ConfigFile).where(ConfigFile.assessment_id == aid))
        assert is_sealed(cf.content) and b"ASA Version" not in cf.content
        assert b"ASA Version" in unseal(cf.content)


def test_retention_purges_old_drafts_but_keeps_approved(client):
    login(client, "auditor")
    aid = client.post("/api/assessments", json={"name": "Ret", "client": "Acme"}, headers=CSRF).json()["id"]
    client.post(f"/api/assessments/{aid}/configs", files={"file": ("a.cfg", (FIX / "asa-firewall.cfg").read_bytes())}, headers=CSRF)
    ids = [client.post(f"/api/assessments/{aid}/reports", json={"type": "technical", "format": "html"}, headers=CSRF).json()["id"] for _ in range(2)]
    with appdb.session_factory()() as db:
        for r in db.scalars(select(Report)):
            r.created_at = datetime.now(UTC) - timedelta(days=100)
        db.get(Report, __import__("uuid").UUID(ids[1])).state = "approved"
        set_policy(db, {"reportsDays": 90, "runLogsDays": 0, "archivedDays": 0})
        out = purge(db)
        db.commit()
        assert out["reports"] == 1 and [str(r.id) for r in db.scalars(select(Report))] == [ids[1]]
    # Only admins see or change the policy.
    assert client.get("/api/settings/retention").status_code == 403
