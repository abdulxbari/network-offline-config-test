"""Backend support for the UI gaps: archive, cancel, compare runs, replace configs, zip upload, bulk triage, search."""

import io
import zipfile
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
    from app.routers import runs as router

    monkeypatch.setattr(router, "start_run", partial(runs.start_run, inline=True))


def new(client, **kw):
    return client.post("/api/assessments", json={"name": "UI", "client": "Acme", **kw}, headers=CSRF).json()["id"]


def upload(client, aid, name, data=None):
    return client.post(f"/api/assessments/{aid}/configs?analyse=false", files={"file": (name, data or (FIX / name).read_bytes())}, headers=CSRF)


def test_archive_hides_from_list(client):
    login(client, "auditor")
    aid = new(client)
    assert client.patch(f"/api/assessments/{aid}", json={"status": "archived", "name": "Renamed"}, headers=CSRF).json()["name"] == "Renamed"
    assert aid not in [a["id"] for a in client.get("/api/assessments").json()]
    assert aid in [a["id"] for a in client.get("/api/assessments?archived=true").json()]


def test_newer_export_replaces_device_and_keeps_status(client):
    login(client, "auditor")
    aid = new(client)
    upload(client, aid, "asa-firewall.cfg")
    run = client.post(f"/api/assessments/{aid}/runs", headers=CSRF).json()
    f = next(x for x in client.get(f"/api/assessments/{aid}/findings").json() if x["checkId"] == "ABH-MGMT-001")
    client.patch(f"/api/findings/{f['id']}", json={"status": "accepted", "comment": "Jump host only"}, headers=CSRF)
    newer = (FIX / "asa-firewall.cfg").read_text() + "\n! exported again\n"
    r = upload(client, aid, "asa-firewall-v2.cfg", newer.encode()).json()
    assert r["replaced"] == "asa-firewall.cfg"
    files = client.get(f"/api/assessments/{aid}/configs").json()
    assert [x["fileName"] for x in files] == ["asa-firewall-v2.cfg"] and files[0]["deviceId"] == f["deviceId"]
    client.post(f"/api/assessments/{aid}/runs", headers=CSRF)
    again = next(x for x in client.get(f"/api/assessments/{aid}/findings").json() if x["id"] == f["id"])
    assert again["status"] == "accepted"
    assert run["id"]


def test_compare_runs(client):
    login(client, "auditor")
    aid = new(client)
    upload(client, aid, "asa-firewall.cfg")
    first = client.post(f"/api/assessments/{aid}/runs", headers=CSRF).json()["id"]
    upload(client, aid, "ios-switch.cfg")
    second = client.post(f"/api/assessments/{aid}/runs", headers=CSRF).json()["id"]
    d = client.get(f"/api/assessments/{aid}/runs/compare?base={first}&target={second}").json()
    assert d["new"] and all(x["hostname"] != "asa-legacy-dmz-01" for x in d["new"]) and d["fixed"] == [] and d["unchanged"] > 0


def test_cancel_run(client):
    login(client, "auditor")
    aid = new(client)
    upload(client, aid, "asa-firewall.cfg")
    with appdb.session_factory()() as db:
        job = Job(kind=runs.KIND, assessment_id=aid, status="queued", cancel_requested=False,
                  payload={"user_id": str(db.scalar(__import__("sqlalchemy").text("select id from users limit 1"))), "frameworks": ["cis"]},
                  result={"progress": 0, "phase": "queued", "counts": {}, "reports": []})
        db.add(job)
        db.commit()
        jid = job.id
    assert client.post(f"/api/jobs/{jid}/cancel", headers=CSRF).json()["status"] == "cancelling"
    runs.execute(jid)
    r = client.get(f"/api/jobs/{jid}").json()
    assert r["status"] == "cancelled" and "cancelled" in r["events"][-1]["message"].lower()
    assert client.post(f"/api/jobs/{jid}/cancel", headers=CSRF).status_code == 409


def test_zip_upload(client):
    login(client, "auditor")
    aid = new(client)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.write(FIX / "asa-firewall.cfg", "exports/site-a/asa-firewall.cfg")
        z.write(FIX / "fortigate.conf", "exports/fortigate.conf")
        z.write(FIX / "notes.txt", "notes.txt")
        z.writestr("__MACOSX/._asa-firewall.cfg", b"junk")
        z.writestr("bomb.txt", b"a" * 5_000_000)
    r = client.post(f"/api/assessments/{aid}/configs/archive", files={"file": ("configs.zip", buf.getvalue())}, headers=CSRF)
    body = r.json()
    assert r.status_code == 201
    assert sorted(x["fileName"] for x in body["imported"]) == ["asa-firewall.cfg", "fortigate.conf", "notes.txt"]
    assert body["skipped"] == [{"file": "bomb.txt", "reason": "Unusually high compression; skipped for safety."}]
    bad = client.post(f"/api/assessments/{aid}/configs/archive", files={"file": ("x.zip", b"not a zip")}, headers=CSRF)
    assert bad.status_code == 422


def test_bulk_status_and_search(client):
    login(client, "auditor")
    aid = new(client)
    upload(client, aid, "asa-firewall.cfg")
    client.post(f"/api/assessments/{aid}/runs", headers=CSRF)
    ids = [f["id"] for f in client.get(f"/api/assessments/{aid}/findings").json()][:3]
    assert client.post(f"/api/assessments/{aid}/findings/status", json={"ids": ids, "status": "accepted"}, headers=CSRF).status_code == 422
    r = client.post(f"/api/assessments/{aid}/findings/status", json={"ids": ids, "status": "accepted", "comment": "Change freeze"}, headers=CSRF)
    assert r.json()["changed"] == 3
    hist = client.get(f"/api/findings/{ids[0]}/history").json()
    assert hist[0]["comment"] == "Change freeze"
    s = client.get(f"/api/assessments/{aid}/search?q=telnet").json()
    assert any(f["checkId"] == "ABH-MGMT-001" for f in s["findings"]) and any(c["framework"] for c in s["controls"])
    assert client.get(f"/api/assessments/{aid}/search?q=asa-legacy").json()["devices"][0]["hostname"] == "asa-legacy-dmz-01"
