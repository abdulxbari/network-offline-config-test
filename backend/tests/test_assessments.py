import uuid
from decimal import Decimal

from app import db as appdb
from app.models import Check, ConfigFile, Device, Finding, ScoringOverride

from .conftest import CSRF, login


def create(client, name="Q1 review", client_name="Acme", **extra):
    return client.post("/api/assessments", json={"name": name, "client": client_name, **extra}, headers=CSRF)


def test_auditor_creates_and_lists_assessments(client):
    login(client, "auditor")
    r = create(client)
    assert r.status_code == 201
    body = r.json()
    assert body["id"].startswith("asm-") and body["status"] == "draft"
    assert {"deviceCount", "openFindings", "criticalHigh", "compliancePct", "createdAt"} <= body.keys()
    listed = client.get("/api/assessments").json()
    assert [a["id"] for a in listed] == [body["id"]]


def test_viewer_can_read_but_not_create(client):
    login(client, "viewer")
    assert client.get("/api/assessments").status_code == 200
    assert create(client).status_code == 403


def test_validation(client):
    login(client, "auditor")
    assert create(client, name="").status_code == 422
    assert create(client, previousAssessmentId="asm-missing").status_code == 422


def test_update_and_admin_delete(client):
    login(client, "admin")
    a = create(client).json()
    r = client.patch(f"/api/assessments/{a['id']}", json={"status": "in_progress", "name": "  Renamed  "}, headers=CSRF)
    assert r.json()["status"] == "in_progress" and r.json()["name"] == "Renamed"
    assert client.patch(f"/api/assessments/{a['id']}", json={"previousAssessmentId": a["id"]}, headers=CSRF).status_code == 422
    assert client.delete(f"/api/assessments/{a['id']}", headers=CSRF).status_code == 204
    assert client.get(f"/api/assessments/{a['id']}").status_code == 404


def test_auditor_cannot_delete(client):
    login(client, "auditor")
    a = create(client).json()
    assert client.delete(f"/api/assessments/{a['id']}", headers=CSRF).status_code == 403


def test_counts_use_open_findings_and_severity_overrides(client):
    login(client, "auditor")
    a = create(client).json()
    with appdb.session_factory()() as db:
        for cid, sev in (("ABH-T-1", "critical"), ("ABH-T-2", "medium"), ("ABH-T-3", "low")):
            db.add(Check(id=cid, title=cid, severity=sev, cvss=Decimal("5.0"), category="Test", description="", impact=""))
        cf = ConfigFile(assessment_id=a["id"], file_name="r1.cfg", size=1, sha256="0" * 64, content=b"x", parse_status="parsed")
        db.add(cf)
        db.flush()
        dev = Device(assessment_id=a["id"], config_file_id=cf.id, hostname="r1", vendor="cisco", os="IOS", role="router")
        db.add(dev)
        db.flush()
        for cid, sev, status in (("ABH-T-1", "critical", "open"), ("ABH-T-2", "medium", "open"),
                                 ("ABH-T-3", "low", "fixed")):
            db.add(Finding(id=uuid.uuid4(), assessment_id=a["id"], device_id=dev.id, check_id=cid, severity=sev,
                           cvss=Decimal("5.0"), status=status))
        db.add(ScoringOverride(check_id="ABH-T-2", severity="high"))  # medium raised to high
        db.commit()
    got = client.get(f"/api/assessments/{a['id']}").json()
    assert (got["deviceCount"], got["openFindings"], got["criticalHigh"]) == (1, 2, 2)
