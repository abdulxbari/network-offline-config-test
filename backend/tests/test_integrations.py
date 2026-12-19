"""Integrations: Jira / ServiceNow tickets with a fake server, and SIEM forwarding to a local syslog listener."""

import base64
import json
import socket
import threading

import pytest

from app import integrations as ig
from app.db import session_factory

from .conftest import login
from .test_network import EDGE

CSRF = {"X-Requested-With": "abh2"}
TELNET = EDGE.replace(b"end\n", b"line vty 0 4\n transport input telnet ssh\n!\nend\n")
JIRA = {"enabled": True, "url": "https://jira.example.internal", "project": "NET", "user": "svc-abh2", "minSeverity": "critical"}
SNOW = {"enabled": True, "url": "https://acme.service-now.example", "user": "svc", "assignmentGroup": "Network"}


class FakeRemote:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict, object]] = []
        self.status = "In Progress"
        self.category = "indeterminate"
        self.n = 0

    def __call__(self, method, url, headers, body, ctx):
        self.calls.append((method, url, headers, body))
        if url.endswith("/rest/api/2/myself"):
            return 200, {"displayName": "ABH2 service"}
        if "/rest/api/2/project/" in url:
            return 200, {"key": "NET", "name": "Network"}
        if url.endswith("/rest/api/2/issue") and method == "POST":
            self.n += 1
            return 201, {"key": f"NET-{self.n}"}
        if "/rest/api/2/issue/" in url:
            return 200, {"fields": {"status": {"name": self.status, "statusCategory": {"key": self.category}}}}
        if "/api/now/table/incident" in url and method == "POST":
            return 201, {"result": {"sys_id": "abc123", "number": "INC0010001"}}
        if "/api/now/table/incident/abc123" in url:
            return 200, {"result": {"state": "6"}}
        if "/api/now/table/incident" in url:
            return 200, {"result": []}
        return 404, {"errorMessages": ["not found"]}


@pytest.fixture
def remote(monkeypatch):
    fake = FakeRemote()
    monkeypatch.setattr(ig, "TRANSPORT", fake)
    return fake


def _setup(client) -> tuple[str, str]:
    login(client, "admin")
    r = client.put("/api/integrations", json={"jira": JIRA, "servicenow": SNOW, "jiraToken": "jira-secret-token", "servicenowPassword": "pw"},
                   headers=CSRF)
    assert r.status_code == 200, r.text
    aid = client.post("/api/assessments", json={"name": "Int", "client": "Acme"}, headers=CSRF).json()["id"]
    client.post(f"/api/assessments/{aid}/configs", files={"file": ("edge.cfg", TELNET)}, headers=CSRF)
    fid = next(f["id"] for f in client.get(f"/api/assessments/{aid}/findings").json() if f["checkId"] == "ABH-MGMT-001")
    return aid, fid


def test_settings_hide_secrets_and_require_https(client, remote):
    _setup(client)
    cfg = client.get("/api/integrations").json()
    assert cfg["jira"]["tokenSet"] and "jira-secret-token" not in json.dumps(cfg)
    bad = client.put("/api/integrations", json={"jira": {**JIRA, "url": "http://jira.example.internal"}}, headers=CSRF)
    assert bad.status_code == 422 and "https" in bad.text
    ok = client.put("/api/integrations", json={"jira": {**JIRA, "url": "http://jira.example.internal"}, "servicenow": SNOW,
                                               "tls": {"allowInsecureHttp": True}}, headers=CSRF)
    assert ok.status_code == 200 and ok.json()["jira"]["tokenSet"]  # an unchanged secret is kept
    assert client.post("/api/integrations/test", json={"system": "jira"}, headers=CSRF).json()["ok"]
    login(client, "auditor")
    assert client.get("/api/integrations").status_code == 403
    assert client.get("/api/integrations/status").json() == {"jira": True, "servicenow": True, "siem": False}


def test_jira_ticket_and_status_sync(client, remote):
    aid, fid = _setup(client)
    t = client.post(f"/api/findings/{fid}/tickets", json={"system": "jira"}, headers=CSRF).json()
    assert t["key"] == "NET-1" and t["url"] == "https://jira.example.internal/browse/NET-1"
    _method, _url, headers, body = remote.calls[-1]
    assert headers["Authorization"] == "Basic " + base64.b64encode(b"svc-abh2:jira-secret-token").decode()
    assert body["fields"]["project"]["key"] == "NET" and body["fields"]["priority"]["name"] == "Highest"
    assert "transport input telnet" in body["fields"]["description"]
    again = client.post(f"/api/findings/{fid}/tickets", json={"system": "jira"}, headers=CSRF).json()
    assert again["key"] == "NET-1" and remote.n == 1  # one ticket per finding and system
    remote.status, remote.category = "Done", "done"
    assert client.post("/api/integrations/sync", headers=CSRF).json()["closed"] == 1
    item = next(i for i in client.get(f"/api/assessments/{aid}/remediation").json()["items"] if i["id"] == fid)
    assert item["state"] == "ready" and item["tickets"][0]["key"] == "NET-1" and item["tickets"][0]["done"]


def test_servicenow_bulk_and_auto(client, remote):
    aid, fid = _setup(client)
    r = client.post(f"/api/assessments/{aid}/tickets", json={"system": "servicenow", "ids": [fid]}, headers=CSRF).json()
    assert r["created"][0]["key"] == "INC0010001" and r["error"] is None
    assert remote.calls[-1][3]["assignment_group"] == "Network" and remote.calls[-1][3]["urgency"] == "1"
    client.put("/api/integrations", json={"jira": {**JIRA, "auto": True}, "servicenow": SNOW}, headers=CSRF)
    with session_factory()() as db:
        out = ig.auto_tickets(db, aid)
        db.commit()
    crit = [f for f in client.get(f"/api/assessments/{aid}/findings").json() if f["severity"] == "critical"]
    assert out["jira"]["created"] == len(crit) >= 1
    links = client.get(f"/api/assessments/{aid}/tickets").json()
    assert all(any(x["system"] == "jira" for x in links.get(f["id"], [])) for f in crit)


def test_cef_format():
    line = ig.format_event(ig._event("finding|x", "New finding", 8, {"msg": "a=b\nc", "dvchost": "edge"}), "cef")
    assert line.startswith("CEF:0|ABH2 Technologies|Offline Network Test Tool|1.1|finding\\|x|New finding|8|")
    assert "msg=a\\=b c" in line and "dvchost=edge" in line


def test_siem_forwarding_over_tcp(client):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    got: list[bytes] = []

    def accept():
        conn, _ = srv.accept()
        with conn:
            while chunk := conn.recv(65536):
                got.append(chunk)

    th = threading.Thread(target=accept, daemon=True)
    th.start()
    login(client, "admin")
    r = client.put("/api/integrations", json={"siem": {"enabled": True, "host": "127.0.0.1", "port": port, "protocol": "tcp", "format": "json"}},
                   headers=CSRF)
    assert r.status_code == 200
    with session_factory()() as db:
        n = ig.forward_siem(db)
        db.commit()
    th.join(timeout=10)
    srv.close()
    data = b"".join(got).decode()
    assert n >= 1 and "integrations_changed" in data and '"vendor": "ABH2 Technologies"' in data
    assert data.split(" ", 1)[0].isdigit()  # RFC 6587 octet counting
    with session_factory()() as db:
        assert ig.forward_siem(db) == 0  # already sent: the cursor moved
