import csv
import io
import json
from pathlib import Path

import pytest

from app import db as appdb
from app.models import AuditLog

from .conftest import CSRF, login

FIX = Path(__file__).parent / "fixtures"


def setup(client) -> str:
    aid = client.post("/api/assessments", json={"name": "Q4 review", "client": "Acme & Co"}, headers=CSRF).json()["id"]
    for n in ("asa-firewall.cfg", "ios-xe-router.cfg"):
        client.post(f"/api/assessments/{aid}/configs", files={"file": (n, (FIX / n).read_bytes())}, headers=CSRF)
    return aid


def generate(client, aid, **body):
    return client.post(f"/api/assessments/{aid}/reports", json={"type": "technical", "format": "pdf", **body}, headers=CSRF)


@pytest.mark.parametrize(("fmt", "magic", "mime"), [
    ("pdf", b"%PDF", "application/pdf"),
    ("docx", b"PK", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
    ("html", b"<!doctype html>", "text/html"),
    ("csv", "﻿Ref".encode(), "text/csv"),
    ("json", b"{", "application/json"),
])
def test_every_format_downloads(client, fmt, magic, mime):
    login(client, "auditor")
    aid = setup(client)
    r = generate(client, aid, format=fmt)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["status"] == "done" and body["size"] > 0
    assert body["fileName"] == f"ABH2_Acme-Co_Q4-review_technical_{body['createdAt'][:10]}.{fmt}"
    d = client.get(body["downloadUrl"])
    assert d.status_code == 200 and d.content.startswith(magic) and d.headers["content-type"].startswith(mime)
    assert body["fileName"] in d.headers["content-disposition"]


def test_content_follows_options(client):
    login(client, "auditor")
    aid = setup(client)
    data = json.loads(client.get(generate(client, aid, format="json", minSeverity="critical", frameworks=["pci"],
                                          clientName="Acme Bank").json()["downloadUrl"]).content)
    assert {f["severity"] for f in data["findings"]} == {"critical"}
    assert [f["id"] for f in data["frameworks"]] == ["pci"]
    assert data["meta"]["client"] == "Acme Bank" and data["meta"]["generatedBy"] == "Auditor"
    rows = list(csv.reader(io.StringIO(client.get(generate(client, aid, format="csv", minSeverity="low").json()["downloadUrl"])
                                       .content.decode("utf-8-sig"))))
    assert rows[0][:3] == ["Ref", "Severity", "CVSS"] and len(rows) > 20


def test_accepted_risk_appears_with_reason(client):
    login(client, "auditor")
    aid = setup(client)
    f = next(x for x in client.get(f"/api/assessments/{aid}/findings").json() if x["checkId"] == "ABH-SYS-002")
    client.patch(f"/api/findings/{f['id']}", json={"status": "accepted", "comment": "NTP keys due Q2"}, headers=CSRF)
    data = json.loads(client.get(generate(client, aid, format="json").json()["downloadUrl"]).content)
    assert data["decisions"][0]["comment"] == "NTP keys due Q2" and data["decisions"][0]["by"] == "Auditor"
    html = client.get(generate(client, aid, format="html").json()["downloadUrl"]).text
    assert "NTP keys due Q2" in html and "Risk acceptances and exceptions" in html


def test_history_delete_and_audit(client):
    login(client, "auditor")
    aid = setup(client)
    first = generate(client, aid, format="csv").json()
    generate(client, aid, format="json")
    assert len(client.get(f"/api/assessments/{aid}/reports").json()) == 2
    client.get(first["downloadUrl"])
    assert client.delete(f"/api/reports/{first['id']}", headers=CSRF).status_code == 204
    assert client.get(first["downloadUrl"]).status_code == 404
    with appdb.session_factory()() as db:
        actions = {a.action for a in db.query(AuditLog)}
    assert {"report_generated", "report_downloaded", "report_deleted"} <= actions


def test_viewer_can_generate_but_not_delete(client):
    login(client, "admin")
    aid = setup(client)
    client.post("/api/auth/logout", headers=CSRF)
    login(client, "viewer")
    r = generate(client, aid, format="csv")
    assert r.status_code == 201
    assert client.delete(f"/api/reports/{r.json()['id']}", headers=CSRF).status_code == 403


def test_bad_options_are_rejected(client):
    login(client, "auditor")
    aid = setup(client)
    assert generate(client, aid, format="exe").status_code == 422
    assert generate(client, aid, type="other").status_code == 422


def test_csv_neutralises_formulas():
    from app.reports.render import _cell

    assert _cell("=HYPERLINK(\"x\")") == "'=HYPERLINK(\"x\")" and _cell("permit ip any any") == "permit ip any any"


@pytest.mark.parametrize(("kind", "must"), [
    ("technical", ["Document control", "Scope and methodology", "Risk rating method", "Summary of findings", "Detailed findings",
                   "Evidence register", "Tests performed", "F-001"]),
    ("executive", ["Overall risk rating", "Key findings and business impact", "Strategic recommendations", "Remediation roadmap"]),
    ("compliance", ["Statement of assessment", "not a certification", "Gap remediation", "PCI DSS"]),
    ("remediation", ["Action register", "Change plan by device", "Verification and closure", "A-01"]),
])
def test_templates_have_audit_structure(client, kind, must):
    login(client, "auditor")
    aid = setup(client)
    html = client.get(generate(client, aid, type=kind, format="html", frameworks=["pci"], version="0.9", reviewedBy="R. Viewer").json()["downloadUrl"]).text
    for text in must:
        assert text in html, (kind, text)
    assert "DRAFT · NOT FOR ISSUE" in html and ">0.9<" in html and "R. Viewer" in html and "CONFIDENTIAL" in html
    # Every template is available as Word too.
    assert client.get(generate(client, aid, type=kind, format="docx").json()["downloadUrl"]).content[:2] == b"PK"


def test_template_csv_exports(client):
    login(client, "auditor")
    aid = setup(client)
    rem = list(csv.reader(io.StringIO(client.get(generate(client, aid, type="remediation", format="csv").json()["downloadUrl"]).content.decode("utf-8-sig"))))
    assert rem[0][:3] == ["Action", "Priority", "Severity"] and rem[1][0] == "A-01" and rem[1][1] == "P1"
    comp = list(csv.reader(io.StringIO(client.get(generate(client, aid, type="compliance", format="csv", frameworks=["cis"]).json()["downloadUrl"]).content.decode("utf-8-sig"))))
    assert comp[0][:4] == ["Framework", "Version", "Section", "Control"] and {r[0] for r in comp[1:]} == {"CIS Benchmarks (network devices)"}


def test_preview_is_sandboxed_and_stores_nothing(client):
    login(client, "viewer")
    from app.models import Report

    login(client, "auditor")
    aid = setup(client)
    r = client.get(f"/api/assessments/{aid}/reports/preview?type=compliance&frameworks=pci,cis")
    assert r.status_code == 200 and "Statement of assessment" in r.text
    assert "sandbox" in r.headers["content-security-policy"] and r.headers["x-frame-options"] == "SAMEORIGIN"
    assert client.get(f"/api/assessments/{aid}/reports/preview?type=bogus").status_code == 422
    with appdb.session_factory()() as db:
        assert db.query(Report).count() == 0
