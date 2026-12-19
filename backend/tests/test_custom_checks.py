"""Check builder: custom checks join the catalogue and run in every analysis."""

from .conftest import login
from .test_network import EDGE

CSRF = {"X-Requested-With": "abh2"}
CFG = EDGE.replace(b"end\n", b"snmp-server community s3cretRO RO\nline vty 0 4\n exec-timeout 30 0\n transport input ssh\n!\nend\n")
CHECK = {
    "title": "No SNMP v1/v2c communities",
    "description": "Our standard: SNMPv3 only.",
    "fix": "Remove the community and configure SNMPv3.",
    "severity": "high",
    "platforms": [],
    "roles": [],
    "conditions": [{"kind": "not_regex", "pattern": r"^snmp-server community "}],
    "compliance": [["nist", "CM-6"]],
}
TIMEOUT = {
    "title": "VTY sessions time out within 10 minutes",
    "severity": "medium",
    "scope": "line vty",
    "conditions": [{"kind": "value", "pattern": "exec-timeout {n} 0", "op": "le", "value": 10, "zeroUnlimited": True}],
}


def _setup(client) -> tuple[str, str, str]:
    login(client, "auditor")
    a = client.post("/api/checks/custom", json=CHECK, headers=CSRF)
    assert a.status_code == 201, a.text
    b = client.post("/api/checks/custom", json=TIMEOUT, headers=CSRF).json()
    aid = client.post("/api/assessments", json={"name": "Custom", "client": "Acme"}, headers=CSRF).json()["id"]
    assert client.post(f"/api/assessments/{aid}/configs", files={"file": ("edge.cfg", CFG)}, headers=CSRF).status_code == 201
    return aid, a.json()["id"], b["id"]


def test_custom_checks_create_findings(client):
    aid, snmp, timeout = _setup(client)
    assert snmp == "CUS-001" and timeout == "CUS-002"
    findings = {f["checkId"]: f for f in client.get(f"/api/assessments/{aid}/findings").json()}
    assert findings[snmp]["severity"] == "high" and findings[snmp]["category"] == "Custom checks"
    assert "s3cretRO" not in str(findings[snmp]["evidence"])  # evidence is masked like any finding
    assert "line vty 0 4" in findings[timeout]["detail"]
    cat = {c["id"]: c for c in client.get("/api/checks").json()}
    assert cat[snmp]["source"] == "custom" and cat["ABH-MGMT-001"]["source"] == "abh2" and "nist CM-6" in cat[snmp]["frameworks"]
    # The control mapping shows in compliance.
    ctl = client.get(f"/api/assessments/{aid}/compliance/nist").json()
    cm6 = next(c for c in ctl if c["id"] == "CM-6")
    assert cm6["result"] == "fail" and any(f["checkId"] == snmp for f in cm6["findings"])


def test_test_endpoint_on_text_and_device(client):
    aid, _s, _t = _setup(client)
    r = client.post("/api/checks/test", json={"scope": "line vty", "conditions": TIMEOUT["conditions"],
                                              "text": "line vty 0 4\n exec-timeout 5 0\n"}, headers=CSRF).json()
    assert r["passed"] and r["checked"] == 1
    dev = client.get(f"/api/assessments/{aid}/devices").json()[0]
    r = client.post("/api/checks/test", json={"conditions": CHECK["conditions"], "deviceId": dev["id"]}, headers=CSRF).json()
    assert not r["passed"] and r["source"] == "edge-rtr-01" and r["deviations"][0]["line"]
    bad = client.post("/api/checks/test", json={"conditions": [{"kind": "regex", "pattern": "snmp(("}], "text": "x"}, headers=CSRF)
    assert bad.status_code == 422


def test_disable_edit_and_delete(client):
    aid, snmp, timeout = _setup(client)
    full = client.get(f"/api/checks/custom/{timeout}").json()
    full["enabled"] = False
    assert client.put(f"/api/checks/custom/{timeout}", json=full, headers=CSRF).json()["version"] == 2
    # A newer export is analysed: the turned-off check's findings go away and are not counted as fixed.
    newer = CFG.replace(b"end\n", b"! newer export\nend\n")
    assert client.post(f"/api/assessments/{aid}/configs", files={"file": ("edge.cfg", newer)}, headers=CSRF).status_code == 201
    all_f = client.get(f"/api/assessments/{aid}/findings?status=all").json()
    assert not any(f["checkId"] == timeout for f in all_f)
    assert next(c for c in client.get("/api/checks").json() if c["id"] == timeout)["enabled"] is False
    assert client.delete(f"/api/checks/custom/{snmp}", headers=CSRF).status_code == 403
    login(client, "admin")
    assert client.delete(f"/api/checks/custom/{snmp}", headers=CSRF).status_code == 204
    assert not any(f["checkId"] == snmp for f in client.get(f"/api/assessments/{aid}/findings?status=all").json())


def test_pack_export_import_and_validation(client):
    _setup(client)
    pack = client.get("/api/checks/custom/export")
    assert pack.json()["format"] == "abh2-checks/1" and len(pack.json()["checks"]) == 2
    r = client.post("/api/checks/custom/import", files={"file": ("p.json", pack.content)}, headers=CSRF).json()
    assert r["added"] == ["CUS-003", "CUS-004"] and not r["skipped"]
    bad = dict(CHECK, conditions=[{"kind": "value", "pattern": "exec-timeout 5", "op": "le", "value": 5}])
    assert client.post("/api/checks/custom", json=bad, headers=CSRF).status_code == 422
    assert client.post("/api/checks/custom", json=dict(CHECK, compliance=[["nist", "XX-99"]]), headers=CSRF).status_code == 422
    assert client.post("/api/checks/custom", json=dict(CHECK, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), headers=CSRF).json()["severity"] == "critical"
