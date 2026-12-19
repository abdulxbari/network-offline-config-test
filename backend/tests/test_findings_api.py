from pathlib import Path

from .conftest import CSRF, login

FIX = Path(__file__).parent / "fixtures"


def setup_asa(client) -> str:
    aid = client.post("/api/assessments", json={"name": "Findings", "client": "Acme"}, headers=CSRF).json()["id"]
    r = client.post(f"/api/assessments/{aid}/configs", files={"file": ("asa.cfg", (FIX / "asa-firewall.cfg").read_bytes())}, headers=CSRF)
    from .test_checks import EXPECTED

    assert r.status_code == 201 and r.json()["findings"] == len(EXPECTED["asa-firewall.cfg"])
    return aid


def find(client, aid, check, key=None):
    rows = client.get(f"/api/assessments/{aid}/findings").json()
    return next(f for f in rows if f["checkId"] == check and (key is None or key in f["detail"]))


def test_findings_carry_evidence_fix_and_compliance(client):
    login(client, "auditor")
    aid = setup_asa(client)
    f = find(client, aid, "ABH-FW-001")
    assert f["severity"] == "critical" and f["status"] == "open" and f["hostname"] == "asa-legacy-dmz-01"
    assert f["evidence"] == [{"line": 67, "text": "access-list OUTSIDE_IN extended permit ip any any"}]
    assert "access-list" in f["remediation"]["cli"]  # ASA commands, not IOS
    assert {"framework": "pci", "control": "1.3.1"} in f["compliance"]
    seg = find(client, aid, "ABH-SEG-002", "SSH")
    assert seg["remediation"]["cli"] == "no ssh 0.0.0.0 0.0.0.0 outside"  # instance-specific fix


def test_status_workflow_requires_reason_and_keeps_history(client):
    login(client, "auditor")
    aid = setup_asa(client)
    f = find(client, aid, "ABH-SYS-002")
    bad = client.patch(f"/api/findings/{f['id']}", json={"status": "accepted"}, headers=CSRF)
    assert bad.status_code == 422
    ok = client.patch(f"/api/findings/{f['id']}", json={"status": "accepted", "comment": "NTP keys arrive in Q2"}, headers=CSRF)
    assert ok.status_code == 200 and ok.json()["status"] == "accepted"
    assert client.patch(f"/api/findings/{f['id']}", json={"status": "fixed"}, headers=CSRF).json()["status"] == "fixed"
    hist = client.get(f"/api/findings/{f['id']}/history").json()
    assert [(h["fromStatus"], h["toStatus"]) for h in hist] == [("accepted", "fixed"), ("open", "accepted")]
    assert hist[1]["comment"] == "NTP keys arrive in Q2" and hist[1]["userName"] == "Auditor"


def test_reanalysis_keeps_status(client, monkeypatch):
    from functools import partial

    from app import runs
    from app.routers import runs as router

    monkeypatch.setattr(router, "start_run", partial(runs.start_run, inline=True))
    login(client, "auditor")
    aid = setup_asa(client)
    f = find(client, aid, "ABH-FW-003")
    client.patch(f"/api/findings/{f['id']}", json={"status": "false_positive", "comment": "Kept for change ticket 123"}, headers=CSRF)
    r = client.post(f"/api/assessments/{aid}/reanalyse", headers=CSRF)
    from .test_checks import EXPECTED

    # Re-analysis is a regular run now (log, reports), not a separate code path.
    assert r.status_code == 202 and client.get(f"/api/jobs/{r.json()['id']}").json()["status"] == "done"
    assert len(client.get(f"/api/assessments/{aid}/findings").json()) == len(EXPECTED["asa-firewall.cfg"])
    again = find(client, aid, "ABH-FW-003")
    assert again["id"] == f["id"] and again["status"] == "false_positive"


def test_severity_override_changes_effective_severity_and_counts(client):
    login(client, "admin")
    aid = setup_asa(client)
    before = client.get(f"/api/assessments/{aid}").json()["criticalHigh"]
    rows = client.get("/api/settings/scoring").json()
    body = [{"checkId": r["checkId"], "severity": "critical" if r["checkId"] == "ABH-SYS-002" else r["severity"]} for r in rows]
    assert client.put("/api/settings/scoring", json=body, headers=CSRF).status_code == 200
    f = find(client, aid, "ABH-SYS-002")
    assert (f["severity"], f["defaultSeverity"]) == ("critical", "low")
    assert client.get(f"/api/assessments/{aid}").json()["criticalHigh"] == before + 1
    assert next(r for r in client.get("/api/settings/scoring").json() if r["checkId"] == "ABH-SYS-002")["severity"] == "critical"


def test_permissions(client):
    login(client, "admin")
    aid = setup_asa(client)
    client.post("/api/auth/logout", headers=CSRF)
    login(client, "viewer")
    f = find(client, aid, "ABH-FW-001")
    assert client.patch(f"/api/findings/{f['id']}", json={"status": "fixed"}, headers=CSRF).status_code == 403
    assert client.post(f"/api/assessments/{aid}/reanalyse", headers=CSRF).status_code == 403
    assert client.put("/api/settings/scoring", json=[], headers=CSRF).status_code == 403
    assert client.get("/api/settings/scoring").status_code == 200


def test_unknown_check_in_scoring_is_rejected(client):
    login(client, "admin")
    r = client.put("/api/settings/scoring", json=[{"checkId": "NOPE", "severity": "low"}], headers=CSRF)
    assert r.status_code == 422


def test_deleting_the_file_removes_findings(client):
    login(client, "auditor")
    aid = setup_asa(client)
    cid = client.get(f"/api/assessments/{aid}/configs").json()[0]["id"]
    client.delete(f"/api/configs/{cid}", headers=CSRF)
    assert client.get(f"/api/assessments/{aid}/findings").json() == []
