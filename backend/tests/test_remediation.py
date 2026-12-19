"""Remediation tracking: owners, due dates, progress, verified fixes and evidence export."""

from datetime import UTC, date, datetime, timedelta

from .conftest import login, make_user
from .test_network import EDGE

CSRF = {"X-Requested-With": "abh2"}
TELNET = EDGE.replace(b"end\n", b"line vty 0 4\n transport input telnet ssh\n!\nend\n")


def _setup(client) -> tuple[str, dict]:
    login(client, "auditor")
    aid = client.post("/api/assessments", json={"name": "Rem", "client": "Acme"}, headers=CSRF).json()["id"]
    assert client.post(f"/api/assessments/{aid}/configs", files={"file": ("edge.cfg", TELNET)}, headers=CSRF).status_code == 201
    r = client.get(f"/api/assessments/{aid}/remediation").json()
    telnet = next(i for i in r["items"] if i["checkId"] == "ABH-MGMT-001")
    return aid, telnet


def test_assign_due_progress_and_timeline(client):
    aid, t = _setup(client)
    r = client.get(f"/api/assessments/{aid}/remediation").json()
    me = next(u for u in r["users"] if u["name"] == "Auditor")
    # Default due date: first seen + the rule for its severity (critical: 7 days).
    assert t["dueSource"] == "rule" and t["severity"] == "critical"
    assert date.fromisoformat(t["dueDate"]) == date.fromisoformat(t["firstSeen"][:10]) + timedelta(days=7)
    assert r["summary"]["unassigned"] == len([i for i in r["items"] if i["state"] in ("todo", "in_progress", "ready")])

    past = (datetime.now(UTC).date() - timedelta(days=3)).isoformat()
    u = client.patch(f"/api/findings/{t['id']}/remediation", json={"ownerId": me["id"], "dueDate": past, "workState": "in_progress",
                                                                  "note": "Change CHG-1042 raised"}, headers=CSRF).json()
    assert u["owner"]["name"] == "Auditor" and u["state"] == "in_progress" and u["overdue"] and u["dueSource"] == "set"
    r = client.get(f"/api/assessments/{aid}/remediation").json()
    assert r["summary"]["overdue"] >= 1
    assert next(o for o in r["owners"] if o["name"] == "Auditor")["overdue"] == 1
    kinds = [e["kind"] for e in client.get(f"/api/findings/{t['id']}/timeline").json()]
    assert kinds[0] == "found" and {"assigned", "due", "progress", "note"} <= set(kinds)
    # Clearing the due date goes back to the rule.
    u = client.patch(f"/api/findings/{t['id']}/remediation", json={"dueDate": None}, headers=CSRF).json()
    assert u["dueSource"] == "rule"


def test_bulk_and_permissions(client):
    aid, _t = _setup(client)
    r = client.get(f"/api/assessments/{aid}/remediation").json()
    ids = [i["id"] for i in r["items"] if i["state"] == "todo"][:3]
    me = next(u for u in r["users"] if u["name"] == "Auditor")
    assert client.post(f"/api/assessments/{aid}/remediation/bulk", json={"ids": ids, "ownerId": me["id"]}, headers=CSRF).json()["changed"] == 3
    make_user("viewer")
    assert "Viewer" not in {u["name"] for u in client.get(f"/api/assessments/{aid}/remediation").json()["users"]}  # viewers can't own fixes
    bad = client.post(f"/api/assessments/{aid}/remediation/bulk", json={"ids": ids, "ownerId": "00000000-0000-0000-0000-000000000000"}, headers=CSRF)
    assert bad.status_code == 422
    login(client, "viewer")
    assert client.patch(f"/api/findings/{ids[0]}/remediation", json={"workState": "ready"}, headers=CSRF).status_code == 403
    assert client.get(f"/api/assessments/{aid}/remediation").status_code == 200


def test_fix_is_verified_by_a_rerun_and_reopened_if_it_returns(client):
    aid, t = _setup(client)
    client.patch(f"/api/findings/{t['id']}/remediation", json={"workState": "ready"}, headers=CSRF)
    # The fixed configuration is uploaded: Telnet is gone.
    assert client.post(f"/api/assessments/{aid}/configs", files={"file": ("edge.cfg", EDGE)}, headers=CSRF).status_code == 201
    r = client.get(f"/api/assessments/{aid}/remediation").json()
    v = next(i for i in r["items"] if i["id"] == t["id"])
    assert v["state"] == "verified" and v["verifiedAt"] and v["status"] == "fixed" and v["evidence"]
    assert r["summary"]["verified"] >= 1
    assert "verified" in [e["kind"] for e in client.get(f"/api/findings/{t['id']}/timeline").json()]
    # Telnet comes back in a later export: the same finding is reopened, with its history.
    client.post(f"/api/assessments/{aid}/configs", files={"file": ("edge.cfg", TELNET)}, headers=CSRF)
    again = next(i for i in client.get(f"/api/assessments/{aid}/remediation").json()["items"] if i["id"] == t["id"])
    assert again["state"] == "todo" and again["status"] == "open" and again["verifiedAt"] is None
    assert "reopened" in [e["kind"] for e in client.get(f"/api/findings/{t['id']}/timeline").json()]


def test_rules_and_evidence_export(client):
    aid, _t = _setup(client)
    assert client.put("/api/settings/remediation", json={"critical": 3, "high": 14, "medium": 60, "low": 120, "info": 365}, headers=CSRF).status_code == 403
    login(client, "admin")
    assert client.put("/api/settings/remediation", json={"critical": 3, "high": 14, "medium": 60, "low": 120, "info": 365}, headers=CSRF).status_code == 200
    t = next(i for i in client.get(f"/api/assessments/{aid}/remediation").json()["items"] if i["checkId"] == "ABH-MGMT-001")
    assert date.fromisoformat(t["dueDate"]) == date.fromisoformat(t["firstSeen"][:10]) + timedelta(days=3)
    r = client.get(f"/api/assessments/{aid}/remediation/evidence.csv")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    lines = r.text.splitlines()
    assert lines[0].startswith("Device,Check,Finding") and any("ABH-MGMT-001" in ln for ln in lines[1:])
