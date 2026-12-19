"""Custom compliance frameworks: built in the app or from CSV, used by assessments like built-in ones."""

from .conftest import login
from .test_network import EDGE

CSRF = {"X-Requested-With": "abh2"}
TELNET = EDGE.replace(b"end\n", b"snmp-server community public RO\nline vty 0 4\n transport input telnet ssh\n!\nend\n")
CSV = b"""Control ID,Title,Section,Checks,Assessable
NET-1,Secure remote administration,Network,ABH-MGMT-001; ABH-MGMT-003,yes
NET-2,No default SNMP communities,Network,ABH-SNMP-001 NOPE-999,yes
GOV-1,Network security policy approved,Governance,,no
,missing id row,,,
"""


def test_builtin_list(client):
    login(client, "viewer")
    fws = {f["id"]: f for f in client.get("/api/frameworks").json()}
    assert {"cis", "pci", "nist", "iso"} <= set(fws) and not fws["pci"]["custom"]
    assert fws["pci"]["mapped"] > 0 and fws["pci"]["controls"] >= fws["pci"]["mapped"]
    ctl = client.get("/api/frameworks/pci/controls").json()
    assert any(c["checks"] for c in ctl)


def _make(client) -> dict:
    login(client, "auditor")
    parsed = client.post("/api/frameworks/parse-csv", files={"file": ("f.csv", CSV)}, headers=CSRF).json()
    assert [c["id"] for c in parsed["controls"]] == ["NET-1", "NET-2", "GOV-1"] and parsed["skipped"] == 1
    assert parsed["controls"][2]["assessable"] is False and parsed["controls"][1]["checks"] == ["ABH-SNMP-001", "NOPE-999"]
    r = client.post("/api/frameworks/custom", json={"name": "Group network standard", "version": "2027", "shortName": "GNS",
                                                    "controls": parsed["controls"]}, headers=CSRF)
    assert r.status_code == 201, r.text
    return r.json()


def test_custom_framework_in_an_assessment(client):
    fw = _make(client)
    assert fw["id"] == "x-gns" and any("NOPE-999" in w for w in fw["warnings"])
    listed = {f["id"]: f for f in client.get("/api/frameworks").json()}["x-gns"]
    assert listed["custom"] and listed["controls"] == 3 and listed["mapped"] == 2 and listed["assessable"] == 2
    aid = client.post("/api/assessments", json={"name": "GNS", "client": "Acme", "frameworks": ["cis", "x-gns"]}, headers=CSRF).json()["id"]
    assert client.post(f"/api/assessments/{aid}/configs", files={"file": ("edge.cfg", TELNET)}, headers=CSRF).status_code == 201
    summary = {f["id"]: f for f in client.get(f"/api/assessments/{aid}/compliance").json()}
    assert "x-gns" in summary
    controls = {c["id"]: c for c in client.get(f"/api/assessments/{aid}/compliance/x-gns").json()}
    assert controls["NET-1"]["result"] == "fail" and controls["NET-2"]["result"] == "fail"
    assert controls["GOV-1"]["result"] != "fail"  # procedural: a config audit can't prove it either way
    bad = client.post("/api/assessments", json={"name": "X", "client": "Acme", "frameworks": ["x-nope"]}, headers=CSRF)
    assert bad.status_code == 422


def test_edit_export_delete(client):
    fw = _make(client)
    controls = fw["controls"][:1]
    r = client.put(f"/api/frameworks/custom/{fw['id']}", json={"name": "Group network standard", "version": "2028", "controls": controls}, headers=CSRF)
    assert r.status_code == 200 and len(r.json()["controls"]) == 1
    exp = client.get(f"/api/frameworks/custom/{fw['id']}/export.csv").text.splitlines()
    assert exp[0] == "id,title,section,checks,assessable" and exp[1].startswith("NET-1,")
    aid = client.post("/api/assessments", json={"name": "Del", "client": "Acme", "frameworks": ["x-gns"]}, headers=CSRF).json()["id"]
    assert client.delete(f"/api/frameworks/custom/{fw['id']}", headers=CSRF).status_code == 403
    login(client, "admin")
    assert client.delete(f"/api/frameworks/custom/{fw['id']}", headers=CSRF).status_code == 204
    assert "x-gns" not in {f["id"] for f in client.get("/api/frameworks").json()}
    assert client.get(f"/api/assessments/{aid}").json()["frameworks"] == ["cis"]
