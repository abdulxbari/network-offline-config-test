"""The guided assessment: wizard choices, validate-only uploads, identify, and runs with their live log."""

from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path

import pytest

from app import db as appdb
from app import runs
from app.models import Job

from .conftest import CSRF, login

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def inline_runs(monkeypatch):
    # Runs normally go to a background thread; tests run them in the request so results are deterministic.
    from app.routers import runs as router

    monkeypatch.setattr(router, "start_run", partial(runs.start_run, inline=True))


def upload(client, aid, name, analyse=False):
    q = "" if analyse else "?analyse=false"
    return client.post(f"/api/assessments/{aid}/configs{q}", files={"file": (name, (FIX / name).read_bytes())}, headers=CSRF)


def new(client, **body):
    r = client.post("/api/assessments", json={"name": "Wizard", "client": "Acme", **body}, headers=CSRF)
    assert r.status_code == 201, r.text
    return r.json()


def test_choices_are_saved_and_validated(client):
    login(client, "auditor")
    a = new(client, environment=["cisco-asa", "fortinet"], frameworks=["pci"])
    assert a["environment"] == ["cisco-asa", "fortinet"] and a["frameworks"] == ["pci"]
    assert a["lastRun"] is None and a["files"] == 0
    r = client.patch(f"/api/assessments/{a['id']}", json={"frameworks": ["cis", "cis", "iso"]}, headers=CSRF)
    assert r.json()["frameworks"] == ["cis", "iso"]  # duplicates dropped
    assert client.patch(f"/api/assessments/{a['id']}", json={"frameworks": []}, headers=CSRF).status_code == 422
    assert client.patch(f"/api/assessments/{a['id']}", json={"environment": ["cisco-pix"]}, headers=CSRF).status_code == 422
    # Default: all four frameworks.
    assert new(client)["frameworks"] == ["cis", "pci", "nist", "iso"]


def test_identify_stores_nothing(client):
    login(client, "viewer")
    r = client.post("/api/identify", files={"file": ("x.conf", (FIX / "fortigate.conf").read_bytes())}, headers=CSRF)
    body = r.json()
    assert r.status_code == 200 and body["platform"] == "fortinet" and body["role"] == "firewall"
    assert body["hostname"] == "fw-branch-dxb-01" and body["interfaces"] > 0 and body["rules"] > 0
    bad = client.post("/api/identify", files={"file": ("notes.txt", (FIX / "notes.txt").read_bytes())}, headers=CSRF).json()
    assert bad["status"] == "failed" and bad["platform"] is None


def test_validate_only_upload_then_run(client):
    login(client, "auditor")
    a = new(client, frameworks=["pci", "cis"])
    aid = a["id"]
    for n in ("asa-firewall.cfg", "ios-switch.cfg", "notes.txt"):
        assert upload(client, aid, n).status_code == 201
    # Parsed but not checked: no findings yet, and the assessment needs a run.
    assert client.get(f"/api/assessments/{aid}/findings").json() == []
    files = client.get(f"/api/assessments/{aid}/configs").json()
    asa = next(f for f in files if f["fileName"] == "asa-firewall.cfg")
    assert asa["platform"] == "cisco-asa" and asa["role"] == "firewall" and not asa["analysed"] and len(asa["sha256"]) == 64
    a = client.get(f"/api/assessments/{aid}").json()
    assert a["needsRun"] and a["deviceCount"] == 2 and a["files"] == 3

    r = client.post(f"/api/assessments/{aid}/runs", headers=CSRF)
    assert r.status_code == 202, r.text
    run = client.get(f"/api/jobs/{r.json()['id']}").json()
    assert run["status"] == "done" and run["progress"] == 100 and run["phase"] == "done"
    assert run["frameworks"] == ["pci", "cis"] and set(run["frameworkScores"]) == {"pci", "cis"}
    assert {x["type"] for x in run["reports"]} == {"technical", "executive", "compliance", "remediation"}

    events = run["events"]
    assert [e["seq"] for e in events] == list(range(1, len(events) + 1))
    phases = [e["phase"] for e in events]
    assert phases.index("prepare") < phases.index("checks") < phases.index("exposure") < phases.index("compliance") < phases.index("report")
    assert any(e["level"] == "warning" and "notes.txt" in e["message"] for e in events)
    findings = [e for e in events if e["level"] == "finding"]
    assert findings and all(e["data"]["findingId"] for e in findings)
    assert any(e["level"] == "violation" and e["data"]["framework"] in ("pci", "cis") for e in events)
    assert events[-1]["message"].startswith("Assessment complete")

    # The log can be followed incrementally.
    tail = client.get(f"/api/jobs/{run['id']}?after={events[-3]['seq']}").json()["events"]
    assert [e["seq"] for e in tail] == [events[-2]["seq"], events[-1]["seq"]]

    # Results now exist, cover only the chosen frameworks, and the counts match the findings list.
    open_ = [f for f in client.get(f"/api/assessments/{aid}/findings").json() if f["status"] == "open"]
    assert run["findings"] == len(open_) and sum(run["counts"].values()) == len(open_)
    assert {f["id"] for f in client.get(f"/api/assessments/{aid}/compliance").json()} == {"pci", "cis"}
    a = client.get(f"/api/assessments/{aid}").json()
    assert not a["needsRun"] and a["lastRun"]["status"] == "done" and a["lastCompleteRun"]["id"] == run["id"] and a["status"] == "complete"

    # A new file makes the results out of date again.
    upload(client, aid, "fortigate.conf")
    a = client.get(f"/api/assessments/{aid}").json()
    assert a["needsRun"] and a["status"] == "in_progress"


def test_run_rules(client):
    login(client, "auditor")
    aid = new(client)["id"]
    r = client.post(f"/api/assessments/{aid}/runs", headers=CSRF)
    assert r.status_code == 422  # nothing to assess
    upload(client, aid, "asa-firewall.cfg")
    # A run already going is reported, not duplicated.
    with appdb.session_factory()() as db:
        db.add(Job(kind=runs.KIND, assessment_id=aid, status="running", started_at=datetime.now(UTC), heartbeat_at=datetime.now(UTC)))
        db.commit()
    r = client.post(f"/api/assessments/{aid}/runs", headers=CSRF)
    assert r.status_code == 409 and r.json()["detail"]["jobId"]


def test_interrupted_run_is_reported(client):
    login(client, "auditor")
    aid = new(client)["id"]
    upload(client, aid, "asa-firewall.cfg")
    old = datetime.now(UTC) - timedelta(minutes=5)
    with appdb.session_factory()() as db:
        job = Job(kind=runs.KIND, assessment_id=aid, status="running", started_at=old, heartbeat_at=old)
        db.add(job)
        db.commit()
        jid = job.id
    r = client.get(f"/api/jobs/{jid}").json()
    assert r["status"] == "failed" and "interrupted" in r["error"]
    # And a new run can start.
    assert client.post(f"/api/assessments/{aid}/runs", headers=CSRF).status_code == 202


def test_viewers_cannot_run(client):
    login(client, "auditor")
    aid = new(client)["id"]
    upload(client, aid, "asa-firewall.cfg")
    client.post("/api/auth/logout", headers=CSRF)
    login(client, "viewer")
    assert client.post(f"/api/assessments/{aid}/runs", headers=CSRF).status_code == 403
    assert client.get(f"/api/assessments/{aid}/runs").status_code == 200


def test_framework_catalogue(client):
    login(client, "viewer")
    fws = {f["id"]: f for f in client.get("/api/frameworks").json()}
    assert set(fws) == {"cis", "pci", "nist", "iso"} and all(f["controls"] > 0 for f in fws.values())


def test_report_inline_view(client):
    login(client, "auditor")
    aid = new(client)["id"]
    upload(client, aid, "asa-firewall.cfg", analyse=True)
    rep = client.post(f"/api/assessments/{aid}/reports", json={"type": "technical", "format": "html"}, headers=CSRF).json()
    r = client.get(rep["downloadUrl"] + "?inline=true")
    assert r.headers["content-disposition"].startswith("inline") and "sandbox" in r.headers["content-security-policy"]
    assert client.get(rep["downloadUrl"]).headers["content-disposition"].startswith("attachment")
