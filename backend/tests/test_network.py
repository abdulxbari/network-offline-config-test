"""Network map and path trace, worked out from a small connected network of configs."""

import ipaddress
from pathlib import Path

from app.analysis import topology as topo
from app.parsing import parse_config

from .conftest import login

FIX = Path(__file__).parent / "fixtures"
CSRF = {"X-Requested-With": "abh2"}

EDGE = b"""version 17.9
hostname edge-rtr-01
!
interface GigabitEthernet0/0
 description ISP uplink
 ip address 203.0.113.2 255.255.255.252
 ip access-group EDGE-IN in
!
interface GigabitEthernet0/1
 description to core
 ip address 172.16.0.1 255.255.255.252
!
ip access-list extended EDGE-IN
 10 deny tcp any any eq 22
 20 permit tcp any host 10.30.0.10 eq 443
 30 deny ip any any
!
router bgp 65010
 neighbor 203.0.113.1 remote-as 64500
!
ip route 0.0.0.0 0.0.0.0 203.0.113.1
ip route 10.0.0.0 255.0.0.0 172.16.0.2
!
end
"""

CORE = b"""version 15.2
hostname core-sw-01
!
interface GigabitEthernet1/0/1
 no switchport
 ip address 172.16.0.2 255.255.255.252
!
interface Vlan10
 description Users
 ip address 10.20.0.1 255.255.0.0
!
interface Vlan30
 description Servers
 ip address 10.30.0.1 255.255.255.0
 ip access-group SERVERS-OUT out
!
ip access-list extended SERVERS-OUT
 10 permit tcp 10.20.0.0 0.0.255.255 host 10.30.0.10 eq 443
 20 deny tcp any any eq 3389
 30 permit ip any any
!
ip route 0.0.0.0 0.0.0.0 172.16.0.1
!
end
"""


def _graph() -> topo.Graph:
    items = []
    for i, txt in enumerate((EDGE, CORE)):
        o = parse_config(txt)
        assert o.facts is not None
        items.append((f"d{i}", o.facts.hostname, o.facts, "medium"))
    return topo.build(items)


def _ip(s: str) -> ipaddress.IPv4Address:
    return ipaddress.IPv4Address(s)


def test_topology_links_networks_and_internet():
    g = _graph()
    assert [(lk.a, lk.b, lk.subnet) for lk in g.links] == [("d0", "d1", "172.16.0.0/30")]
    nets = {n.cidr: n for n in g.networks}
    assert set(nets) == {"10.20.0.0/16", "10.30.0.0/24", "0.0.0.0/0"}  # the ISP /30 is folded into "Internet"
    assert nets["0.0.0.0/0"].devices == ["d0"] and nets["0.0.0.0/0"].trust == "untrusted"
    pos, _w, _h = topo.layout(g)
    assert pos["d0"][1] < pos["d1"][1]  # internet-facing device on top
    assert pos["net:internet"][1] < pos["d0"][1]


def test_trace_allowed_inside():
    r = topo.trace(_graph(), _ip("10.20.0.15"), _ip("10.30.0.10"), "tcp", 443)
    assert r["verdict"] == "allowed"
    assert [h["hostname"] for h in r["hops"]] == ["core-sw-01"]
    assert r["decidingRule"]["acl"] == "SERVERS-OUT (out)" and r["decidingRule"]["seq"] == "10"


def test_trace_blocked_by_outbound_acl():
    r = topo.trace(_graph(), _ip("10.20.0.15"), _ip("10.30.0.10"), "tcp", 3389)
    assert r["verdict"] == "blocked" and r["decidingRule"]["seq"] == "20"
    assert "core-sw-01" in r["reason"]


def test_trace_from_internet_blocked_at_edge():
    r = topo.trace(_graph(), _ip("198.51.100.7"), _ip("10.30.0.10"), "tcp", 22)
    assert r["verdict"] == "blocked"
    assert r["hops"][0]["hostname"] == "edge-rtr-01" and r["hops"][0]["in"] == "GigabitEthernet0/0"
    assert r["decidingRule"]["acl"] == "EDGE-IN" and r["decidingRule"]["seq"] == "10"


def test_trace_from_internet_allowed_through_two_devices():
    r = topo.trace(_graph(), _ip("198.51.100.7"), _ip("10.30.0.10"), "tcp", 443)
    assert r["verdict"] == "allowed"
    assert [h["hostname"] for h in r["hops"]] == ["edge-rtr-01", "core-sw-01"]
    assert "static route 10.0.0.0/8" in r["hops"][0]["lookup"]
    assert r["hops"][1]["in"] == "GigabitEthernet1/0/1"


def test_trace_out_to_internet_and_unknown_source():
    g = _graph()
    r = topo.trace(g, _ip("10.20.0.15"), _ip("198.51.100.7"), "tcp", 443)
    assert r["verdict"] == "allowed" and "internet" in r["reason"]
    assert topo.trace(g, _ip("192.168.77.1"), _ip("10.30.0.10"), "tcp", 443)["verdict"] == "unknown"


def test_flows_and_peers():
    g = _graph()
    fl = topo.flows(g)
    pairs = {(f["fromName"], f["toName"]) for f in fl}
    assert ("Internet", "Vlan30 · Servers") in pairs  # HTTPS to the server is published
    web = next(f for f in fl if f["fromName"] == "Internet")
    # Only what gets through every device counts: the core's catch-all permit doesn't widen the edge's HTTPS-only rule.
    assert web["services"] == ["tcp/443"] and not web["risky"]
    edge = parse_config(EDGE).facts
    assert edge is not None
    assert [(p.address, p.remote_as, p.authenticated) for p in edge.peers] == [("203.0.113.1", "64500", False)]


def test_zone_policy_firewall_trace():
    f = parse_config((FIX / "fortigate.conf").read_bytes()).facts
    assert f is not None
    g = topo.build([("fw", f.hostname, f, "high")])
    lans = [n for n in g.networks if n.kind == "lan"]
    assert len(lans) >= 2
    # Every pair of the firewall's networks gets a definite answer with the policy (or default deny) that decides it.
    for a in lans:
        for b in lans:
            if a is b:
                continue
            r = topo.trace(g, topo._probe(a), topo._probe(b), "tcp", 443)
            assert r["verdict"] in ("allowed", "blocked")
            assert r["hops"][0]["decisions"]


def test_network_api(client):
    login(client, "auditor")
    aid = client.post("/api/assessments", json={"name": "Map", "client": "Acme"}, headers=CSRF).json()["id"]
    for name, txt in (("edge.cfg", EDGE), ("core.cfg", CORE)):
        assert client.post(f"/api/assessments/{aid}/configs", files={"file": (name, txt)}, headers=CSRF).status_code == 201
    m = client.get(f"/api/assessments/{aid}/network").json()
    assert {d["hostname"] for d in m["devices"]} == {"edge-rtr-01", "core-sw-01"}
    assert len(m["links"]) == 1 and m["width"] > 0 and m["notes"]
    assert any(f["toName"] == "Vlan30 · Servers" for f in m["flows"])
    t = client.post(f"/api/assessments/{aid}/network/trace",
                    json={"source": "net:internet", "destination": "10.30.0.10", "protocol": "tcp", "port": 22}, headers=CSRF).json()
    assert t["verdict"] == "blocked"
    bad = client.post(f"/api/assessments/{aid}/network/trace", json={"source": "nowhere", "destination": "10.30.0.10", "port": 22}, headers=CSRF)
    assert bad.status_code == 422
    routing = {r["hostname"]: r for r in client.get(f"/api/assessments/{aid}/network/routing").json()}
    assert routing["edge-rtr-01"]["peers"][0]["remoteAs"] == "64500"
    assert client.get("/api/assessments/nope/network").status_code == 404


# ---------------------------------------------------------------- priorities
def test_priority_parts_and_types():
    from app.analysis import priorities as pr

    assert pr.weakness_type("CVE-2023-20198", "Software vulnerabilities") == "services"
    assert pr.weakness_type("ABH-SEG-001", "Segmentation") == "segmentation"
    assert pr.weakness_type("ABH-LOG-001", "Logging & monitoring") == "hygiene"
    assert pr.ease_points("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")[0] == 15
    assert pr.ease_points("CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:L/I:N/A:N")[0] == 3
    ex = pr.DevExposure(internet_facing=True, untrusted_zone=False, mgmt_from_internet=False)
    # Management weaknesses on an internet-facing device count as internal unless management itself is exposed.
    assert pr.exposure_of("ABH-MGMT-001", "services", ex) == "internal"
    assert pr.exposure_of("ABH-FW-001", "access", ex) == "internet"
    assert pr.exposure_of("ABH-MGMT-001", "services", pr.DevExposure(True, False, True)) == "internet"


ASA_OPEN = b"""ASA Version 9.12(4)
hostname fw-open-01
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 203.0.113.10 255.255.255.0
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.20.0.1 255.255.0.0
access-list OUTSIDE_IN extended permit ip any any
access-group OUTSIDE_IN in interface outside
route outside 0.0.0.0 0.0.0.0 203.0.113.1 1
ssh 0.0.0.0 0.0.0.0 outside
"""


def test_priorities_api(client):
    login(client, "auditor")
    aid = client.post("/api/assessments", json={"name": "Prio", "client": "Acme"}, headers=CSRF).json()["id"]
    assert client.post(f"/api/assessments/{aid}/configs", files={"file": ("asa.cfg", ASA_OPEN)}, headers=CSRF).status_code == 201
    r = client.get(f"/api/assessments/{aid}/priorities").json()
    items = r["items"]
    assert r["summary"]["open"] == len(items) > 0 and r["method"]
    assert [i["rank"] for i in items] == list(range(1, len(items) + 1))
    assert all(items[k]["score"] >= items[k + 1]["score"] for k in range(len(items) - 1))
    anyany = next(i for i in items if i["checkId"] == "ABH-FW-001")
    assert anyany["exposure"] == "internet" and anyany["type"] == "access" and anyany["paths"] >= 1
    assert anyany["score"] == sum(anyany["parts"].values())
    # The internet reaches the inside network through the any-any rule: one attack path, that rule is its step.
    flow = next(p for p in r["paths"] if p["kind"] == "flow")
    assert flow["steps"][0]["label"] == "Internet" and flow["steps"][1]["findingId"] == anyany["id"]
    # SSH from anywhere on the outside: management reachable from the internet -> device takeover path.
    assert any(p["kind"] == "takeover" for p in r["paths"])
    logs = [i for i in items if i["type"] == "hygiene"]
    assert all(i["parts"]["exposure"] == 0 for i in logs)
