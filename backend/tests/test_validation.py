"""Change validation: a proposed config checked against the current one before deployment."""

from .conftest import login
from .test_network import CORE, EDGE

CSRF = {"X-Requested-With": "abh2"}

# The proposal adds Telnet management and opens SMB from the internet (the core lets it through), and drops the BGP neighbour.
RISKY = EDGE.replace(b" 20 permit tcp any host 10.30.0.10 eq 443\n",
                     b" 20 permit tcp any host 10.30.0.10 eq 443\n 25 permit tcp any 10.30.0.0 0.0.0.255 eq 445\n") \
            .replace(b"router bgp 65010\n neighbor 203.0.113.1 remote-as 64500\n!\n", b"") \
            .replace(b"end\n", b"line vty 0 4\n transport input telnet ssh\n!\nend\n")


def _setup(client) -> tuple[str, dict[str, str]]:
    login(client, "auditor")
    aid = client.post("/api/assessments", json={"name": "CV", "client": "Acme"}, headers=CSRF).json()["id"]
    for name, txt in (("edge.cfg", EDGE), ("core.cfg", CORE)):
        assert client.post(f"/api/assessments/{aid}/configs", files={"file": (name, txt)}, headers=CSRF).status_code == 201
    devs = {d["hostname"]: d["id"] for d in client.get(f"/api/assessments/{aid}/devices").json()}
    return aid, devs


def test_risky_change_fails_the_gate(client):
    aid, devs = _setup(client)
    r = client.post(f"/api/assessments/{aid}/devices/{devs['edge-rtr-01']}/validate", files={"file": ("candidate.cfg", RISKY)},
                    data={"failOn": "high"}, headers=CSRF)
    assert r.status_code == 200, r.text
    v = r.json()
    assert v["verdict"] == "fail" and v["exitCode"] == 1 and v["reasons"]
    assert "ABH-MGMT-001" in {f["checkId"] for f in v["newFindings"]}  # Telnet
    # Internet -> servers was already allowed (HTTPS only); now SMB gets through end to end, which makes the flow risky.
    ch = v["flows"]["changed"]
    assert any(f["to"].startswith("Vlan30") and f["risky"] and not f["riskyBefore"] for f in ch)
    added = [d for d in v["diff"] if d["kind"] == "add"]
    assert any("eq 445" in d["text"] for d in added)
    assert any("telnet" in d["text"] and d.get("risk") for d in added)
    assert any(d["kind"] == "del" and "neighbor" in d["text"] for d in v["diff"])
    hist = client.get(f"/api/assessments/{aid}/validations").json()
    assert hist[0]["verdict"] == "fail" and hist[0]["hostname"] == "edge-rtr-01" and hist[0]["fileName"] == "candidate.cfg"


def test_report_only_and_clean_change(client):
    aid, devs = _setup(client)
    v = client.post(f"/api/assessments/{aid}/devices/{devs['edge-rtr-01']}/validate", data={"text": RISKY.decode(), "failOn": "none"},
                    headers=CSRF).json()
    assert v["verdict"] == "report" and v["exitCode"] == 0 and v["counts"]["new"] >= 1
    # The same config again: nothing changes, the gate passes.
    same = client.post(f"/api/assessments/{aid}/devices/{devs['core-sw-01']}/validate", data={"text": CORE.decode(), "failOn": "any"},
                       headers=CSRF).json()
    assert same["verdict"] == "pass" and same["counts"]["new"] == 0 and same["counts"]["opened"] == 0 and not same["diff"]


def test_resolved_findings_and_errors(client):
    aid, devs = _setup(client)
    fixed = EDGE.replace(b"router bgp 65010\n neighbor 203.0.113.1 remote-as 64500\n", b"router bgp 65010\n neighbor 203.0.113.1 remote-as 64500\n neighbor 203.0.113.1 password 7 0822455D0A16\n")
    v = client.post(f"/api/assessments/{aid}/devices/{devs['edge-rtr-01']}/validate", data={"text": fixed.decode()}, headers=CSRF).json()
    assert v["verdict"] == "pass"
    assert all("0822455D0A16" not in d["text"] for d in v["diff"])  # secrets masked in the diff
    fort = "config system global\n    set hostname \"fw-x\"\nend\n"
    bad = client.post(f"/api/assessments/{aid}/devices/{devs['edge-rtr-01']}/validate", data={"text": fort}, headers=CSRF)
    assert bad.status_code == 422
    assert client.post(f"/api/assessments/{aid}/devices/{devs['edge-rtr-01']}/validate", data={}, headers=CSRF).status_code == 422
    login(client, "viewer")
    assert client.post(f"/api/assessments/{aid}/devices/{devs['edge-rtr-01']}/validate", data={"text": "x"}, headers=CSRF).status_code == 403


SNMP_EDGE = EDGE.replace(b"ip route 0.0.0.0", b"snmp-server community public RO\nip route 0.0.0.0")


def test_moved_lines_are_not_new_findings(client):
    aid, devs = _setup(client)
    client.post(f"/api/assessments/{aid}/configs", files={"file": ("edge.cfg", SNMP_EDGE)}, headers=CSRF)
    shifted = SNMP_EDGE.replace(b"hostname edge-rtr-01\n", b"hostname edge-rtr-01\n!\nservice timestamps log datetime msec\n")
    v = client.post(f"/api/assessments/{aid}/devices/{devs['edge-rtr-01']}/validate", data={"text": shifted.decode()}, headers=CSRF).json()
    assert "ABH-SNMP-001" not in {f["checkId"] for f in v["newFindings"]}
    assert "ABH-SNMP-001" not in {f["checkId"] for f in v["resolvedFindings"]}


def test_status_survives_a_reupload_where_lines_moved(client):
    aid, _devs = _setup(client)
    client.post(f"/api/assessments/{aid}/configs", files={"file": ("edge.cfg", SNMP_EDGE)}, headers=CSRF)
    snmp = next(f for f in client.get(f"/api/assessments/{aid}/findings?status=all").json() if f["checkId"] == "ABH-SNMP-001")
    assert client.patch(f"/api/findings/{snmp['id']}", json={"status": "accepted", "comment": "Read-only, isolated VLAN"}, headers=CSRF).status_code == 200
    shifted = SNMP_EDGE.replace(b"hostname edge-rtr-01\n", b"hostname edge-rtr-01\n!\nservice timestamps log datetime msec\n")
    assert client.post(f"/api/assessments/{aid}/configs", files={"file": ("edge.cfg", shifted)}, headers=CSRF).status_code == 201
    after = [f for f in client.get(f"/api/assessments/{aid}/findings?status=all").json() if f["checkId"] == "ABH-SNMP-001"]
    assert len(after) == 1 and after[0]["id"] == snmp["id"] and after[0]["status"] == "accepted"


def test_blocked_further_on_is_not_new_traffic(client):
    """Opening RDP on the edge changes nothing: the core still denies it, so no traffic is newly allowed."""
    aid, devs = _setup(client)
    rdp = EDGE.replace(b" 20 permit tcp any host 10.30.0.10 eq 443\n", b" 20 permit tcp any host 10.30.0.10 eq 443\n 25 permit tcp any 10.30.0.0 0.0.0.255 eq 3389\n")
    v = client.post(f"/api/assessments/{aid}/devices/{devs['edge-rtr-01']}/validate", data={"text": rdp.decode()}, headers=CSRF).json()
    assert v["counts"]["opened"] == 0 and not v["flows"]["changed"] and v["verdict"] == "pass"
