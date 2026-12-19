"""Report branding, logo safety, document control (versions, review, approval) and the PDF preview."""

import base64
from pathlib import Path

from .conftest import CSRF, PASSWORD, login, make_user

FIX = Path(__file__).parent / "fixtures"
PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")


def setup(client) -> str:
    aid = client.post("/api/assessments", json={"name": "Doc control", "client": "Acme"}, headers=CSRF).json()["id"]
    client.post(f"/api/assessments/{aid}/configs", files={"file": ("asa-firewall.cfg", (FIX / "asa-firewall.cfg").read_bytes())}, headers=CSRF)
    return aid


def gen(client, aid, **kw):
    r = client.post(f"/api/assessments/{aid}/reports", json={"type": "technical", "format": "html", **kw}, headers=CSRF)
    assert r.status_code == 201, r.text
    return r.json()


def switch(client, role, email):
    client.post("/api/auth/logout", headers=CSRF)
    make_user(role, email)
    assert client.post("/api/auth/login", json={"email": email, "password": PASSWORD}, headers=CSRF).status_code == 200


def test_branding_and_logo_validation(client):
    login(client, "admin")
    assert client.get("/api/settings/branding").json() == {"organisation": "ABH2 Technologies", "hasLogo": False}
    client.put("/api/settings/branding", json={"organisation": "Northwind Security"}, headers=CSRF)
    assert client.post("/api/settings/branding/logo", files={"file": ("l.png", PNG)}, headers=CSRF).json()["hasLogo"] is True
    for bad in (b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
                b'<svg xmlns="http://www.w3.org/2000/svg" onload="x()"/>',
                b'<svg xmlns="http://www.w3.org/2000/svg"><image href="http://evil/x.png"/></svg>',
                b'<?xml version="1.0"?><!DOCTYPE svg [<!ENTITY x SYSTEM "file:///etc/passwd">]><svg>&x;</svg>',
                b"GIF89a....", b"x" * 600_000):
        assert client.post("/api/settings/branding/logo", files={"file": ("l.svg", bad)}, headers=CSRF).status_code in (413, 422)
    ok_svg = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect width="10" height="10" fill="#9e1b32"/></svg>'
    assert client.post("/api/settings/branding/logo", files={"file": ("l.svg", ok_svg)}, headers=CSRF).status_code == 200
    r = client.get("/api/settings/branding/logo")
    assert r.headers["content-type"] == "image/svg+xml" and "sandbox" in r.headers["content-security-policy"]
    aid = setup(client)
    assert client.post(f"/api/assessments/{aid}/logo", files={"file": ("c.png", PNG)}, headers=CSRF).status_code == 204
    html = client.get(gen(client, aid)["downloadUrl"]).text
    assert "Northwind Security" in html and "data:image/svg+xml;base64," in html and "data:image/png;base64," in html
    assert client.get("/api/assessments").json()[0]["hasClientLogo"] is True
    # Word cover carries the PNG client logo.
    docx = client.get(gen(client, aid, format="docx")["downloadUrl"]).content
    assert b"word/media/" in docx


def test_versions_review_and_approval(client):
    login(client, "auditor")
    aid = setup(client)
    first = gen(client, aid)
    assert first["version"] == "0.1" and first["state"] == "draft"
    assert gen(client, aid, format="pdf")["version"] == "0.1"  # same draft, other format
    assert client.get(f"/api/assessments/{aid}/reports/next-version?type=technical").json() == {"version": "0.1"}
    html = client.get(first["downloadUrl"]).text
    assert "DRAFT · NOT FOR ISSUE" in html and "Draft" in html
    # The author can't review or approve their own report.
    assert client.post(f"/api/reports/{first['id']}/review", headers=CSRF).status_code == 403
    switch(client, "auditor", "peer@abh2.test")
    reviewed = client.post(f"/api/reports/{first['id']}/review", headers=CSRF).json()
    assert reviewed["state"] == "reviewed" and reviewed["reviewedBy"] == "Auditor"
    assert client.post(f"/api/reports/{first['id']}/approve", headers=CSRF).status_code == 403  # auditors can't approve
    switch(client, "admin", "boss@abh2.test")
    approved = client.post(f"/api/reports/{first['id']}/approve", headers=CSRF).json()
    assert approved["version"] == "1.0" and approved["state"] == "approved" and approved["approvedBy"] == "Admin"
    html = client.get(first["downloadUrl"]).text
    assert "Approved by Admin" in html and "DRAFT · NOT FOR ISSUE" not in html and "Reviewed by Auditor" not in html
    # The next draft is 1.1 and shows the history.
    nxt = gen(client, aid)
    assert nxt["version"] == "1.1"
    html = client.get(nxt["downloadUrl"]).text
    assert "Approved by Admin" in html and ">1.1<" in html
    # Approved reports: only admins delete; CSV can't be approved.
    switch(client, "auditor", "third@abh2.test")
    assert client.delete(f"/api/reports/{first['id']}", headers=CSRF).status_code == 403
    csv_rep = gen(client, aid, format="csv")
    switch(client, "admin", "boss@abh2.test")
    assert client.post(f"/api/reports/{csv_rep['id']}/approve", headers=CSRF).status_code == 422


def test_pdf_preview(client):
    login(client, "auditor")
    aid = setup(client)
    r = client.get(f"/api/assessments/{aid}/reports/preview?type=executive&format=pdf&frameworks=cis")
    assert r.status_code == 200 and r.content[:4] == b"%PDF" and r.headers["content-disposition"].startswith("inline")
    assert client.get(f"/api/assessments/{aid}/reports").json() == []


def test_device_and_changes_reports(client, monkeypatch):
    from functools import partial

    from app import runs
    from app.routers import runs as router

    monkeypatch.setattr(router, "start_run", partial(runs.start_run, inline=True))
    login(client, "auditor")
    aid = client.post("/api/assessments", json={"name": "Changes", "client": "Acme"}, headers=CSRF).json()["id"]
    up = lambda n: client.post(f"/api/assessments/{aid}/configs?analyse=false", files={"file": (n, (FIX / n).read_bytes())}, headers=CSRF)
    up("asa-firewall.cfg")
    client.post(f"/api/assessments/{aid}/runs", headers=CSRF)
    # One run only: the changes report says there's nothing to compare with yet.
    html = client.get(gen(client, aid, type="changes")["downloadUrl"]).text
    assert "nothing to compare with yet" in html
    up("fortigate.conf")
    run = client.post(f"/api/assessments/{aid}/runs", headers=CSRF).json()
    assert "changes" in {r["type"] for r in client.get(f"/api/jobs/{run['id']}").json()["reports"]}  # generated by the run once comparable
    html = client.get(gen(client, aid, type="changes")["downloadUrl"]).text
    assert "New findings" in html and "fw-branch-dxb-01" in html and "Fixed findings" in html
    devices = client.get(f"/api/assessments/{aid}/devices").json()
    asa = next(d for d in devices if d["hostname"] == "asa-legacy-dmz-01")
    html = client.get(gen(client, aid, type="device", deviceIds=[asa["id"]])["downloadUrl"]).text
    assert "Check results" in html and "asa-legacy-dmz-01" in html and "fw-branch-dxb-01" not in html and "<svg" in html
    assert client.get(gen(client, aid, type="device", format="docx")["downloadUrl"]).content[:2] == b"PK"
