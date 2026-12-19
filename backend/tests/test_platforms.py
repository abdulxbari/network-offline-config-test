"""Multi-context firewalls (FortiGate VDOMs, PAN-OS vsys), Junos apply-groups, and outbound ACLs in the exposure model."""

from pathlib import Path

from app.analysis.exposure import matrix_for
from app.parsing import parse_config

from .conftest import CSRF, login

FIX = Path(__file__).parent / "fixtures"


def test_vdoms_become_separate_devices(client):
    login(client, "auditor")
    aid = client.post("/api/assessments", json={"name": "VDOM", "client": "Acme"}, headers=CSRF).json()["id"]
    r = client.post(f"/api/assessments/{aid}/configs", files={"file": ("fw.conf", (FIX / "fortigate-vdom.conf").read_bytes())}, headers=CSRF)
    body = r.json()
    assert r.status_code == 201 and body["contexts"] == ["fw-multi-01/root", "fw-multi-01/customer"]
    devices = {d["hostname"]: d for d in client.get(f"/api/assessments/{aid}/devices").json()}
    assert set(devices) == {"fw-multi-01/root", "fw-multi-01/customer"}
    # Each VDOM sees only its own interfaces and policies.
    cust = client.get(f"/api/assessments/{aid}/devices/{devices['fw-multi-01/customer']['id']}").json()
    ifaces = {i["name"] for i in cust["model"]["interfaces"]}
    assert ifaces == {"port5", "port6"}
    findings = client.get(f"/api/assessments/{aid}/findings").json()
    any_any = [f for f in findings if f["checkId"] == "ABH-FW-001"]
    assert [f["hostname"] for f in any_any] == ["fw-multi-01/customer"]
    # Uploading the same export again is a duplicate.
    again = client.post(f"/api/assessments/{aid}/configs", files={"file": ("fw.conf", (FIX / "fortigate-vdom.conf").read_bytes())}, headers=CSRF)
    assert again.status_code == 409


def test_vsys_become_separate_devices(client):
    login(client, "auditor")
    aid = client.post("/api/assessments", json={"name": "VSYS", "client": "Acme"}, headers=CSRF).json()["id"]
    r = client.post(f"/api/assessments/{aid}/configs", files={"file": ("pa.xml", (FIX / "panos-vsys.xml").read_bytes())}, headers=CSRF).json()
    assert r["contexts"] == ["fw-dc-edge-01/vsys1", "fw-dc-edge-01/vsys2"]
    files = client.get(f"/api/assessments/{aid}/configs").json()
    assert sorted(f["fileName"] for f in files) == ["pa.xml [vsys vsys1]", "pa.xml [vsys vsys2]"]


def test_junos_apply_groups():
    txt = b"""set version 21.4R3-S5.4
set groups GLOBAL system host-name ignored
set groups GLOBAL system services telnet
set groups GLOBAL interfaces <*> mtu 9000
set apply-groups GLOBAL
set system host-name edge-01
"""
    o = parse_config(txt)
    assert o.facts.hostname == "edge-01"  # the main configuration wins
    assert "telnet" in {a.service for a in o.facts.management.access} or any("telnet" in m.transport_input for m in o.facts.management.lines)
    assert any("wildcards" in w for w in o.warnings)


def test_outbound_acl_blocks_what_inbound_allows():
    base = (FIX / "ios-xe-router.cfg").read_text()
    f = parse_config(base.encode()).facts
    zones, m = matrix_for(f)
    outside = next(z for z in zones if z.untrusted)
    inside = next(z for z in zones if z is not outside and z.level == max(x.level for x in zones))
    before = m[outside.name][inside.name].access
    # Add an outbound deny-all on every interface of the inside zone.
    extra = "\nip access-list extended EGRESS-BLOCK\n deny ip any any\n"
    lines = base.splitlines()
    out = []
    for line in lines:
        out.append(line)
        if line.startswith("interface ") and line.split()[1] in inside.interfaces:
            out.append(" ip access-group EGRESS-BLOCK out")
    f2 = parse_config(("\n".join(out) + extra).encode()).facts
    _, m2 = matrix_for(f2)
    assert before in ("allowed", "restricted") and m2[outside.name][inside.name].access == "blocked"
    assert "(out)" in m2[outside.name][inside.name].acl
