from pathlib import Path

from .conftest import CSRF, login

FIX = Path(__file__).parent / "fixtures"


def assessment(client, *files: str, previous: str | None = None) -> str:
    body = {"name": "Analysis", "client": "Acme"} | ({"previousAssessmentId": previous} if previous else {})
    aid = client.post("/api/assessments", json=body, headers=CSRF).json()["id"]
    for n in files:
        assert client.post(f"/api/assessments/{aid}/configs", files={"file": (n, (FIX / n).read_bytes())}, headers=CSRF).status_code == 201
    return aid


def control(client, aid, fw, cid):
    return next(c for c in client.get(f"/api/assessments/{aid}/compliance/{fw}").json() if c["id"] == cid)


def test_compliance_results(client):
    login(client, "auditor")
    aid = assessment(client, "asa-firewall.cfg")
    frameworks = {f["id"]: f for f in client.get(f"/api/assessments/{aid}/compliance").json()}
    assert set(frameworks) == {"cis", "pci", "nist", "iso"}
    assert 0 < frameworks["pci"]["score"] < 100  # share of device-control checks passed
    pci = control(client, aid, "pci", "1.3.1")
    assert pci["result"] == "fail" and len(pci["findingIds"]) == 1 and "Any-to-any" in pci["evidence"]
    assert control(client, aid, "pci", "12.5.2")["result"] == "na"  # needs documents, not config
    assert control(client, aid, "nist", "AC-18")["result"] == "na"  # wireless control, no wireless device
    assert control(client, aid, "cis", "1.6.1")["result"] == "pass"  # the ASA has a banner


def test_fixing_and_accepting_change_compliance(client):
    login(client, "auditor")
    aid = assessment(client, "asa-firewall.cfg")
    pci = control(client, aid, "pci", "1.3.1")
    fid = pci["findingIds"][0]
    client.patch(f"/api/findings/{fid}", json={"status": "accepted", "comment": "Temporary for migration"}, headers=CSRF)
    still = control(client, aid, "pci", "1.3.1")
    assert still["result"] == "fail" and "accepted as risk" in still["evidence"]
    client.patch(f"/api/findings/{fid}", json={"status": "fixed"}, headers=CSRF)
    assert control(client, aid, "pci", "1.3.1")["result"] == "pass"


def test_asa_exposure_matrix(client):
    login(client, "auditor")
    aid = assessment(client, "asa-firewall.cfg", "ios-switch.cfg")
    ex = client.get(f"/api/assessments/{aid}/exposure").json()
    assert [d["hostname"] for d in ex["devices"]] == ["asa-legacy-dmz-01"]  # the switch isn't a filtering device
    m = ex["devices"][0]["matrix"]
    assert m["outside"]["inside"]["access"] == "allowed"  # permit ip any any
    assert m["guest"]["inside"]["access"] == "restricted"
    assert m["dmz"]["inside"]["access"] == "blocked"  # no ACL: lower to higher security level
    assert m["inside"]["dmz"]["access"] == "allowed"  # no ACL: higher to lower
    assert m["guest"]["inside"]["services"][0] == "udp/53"
    assert ex["segmentationGaps"] == 3


def test_internet_reachable_services(client):
    login(client, "auditor")
    aid = assessment(client, "asa-firewall.cfg", "ios-xe-router.cfg")
    items = client.get(f"/api/assessments/{aid}/exposure").json()["exposedServices"]
    any_any = next(i for i in items if i["hostname"] == "asa-legacy-dmz-01" and i["line"] == 67)
    assert any_any["severity"] == "critical" and sorted(any_any["reaches"]) == ["dmz", "guest", "inside"]
    web = next(i for i in items if i["line"] == 65)
    assert web["target"] == "WEB-SRV (172.16.10.5), published as 203.0.113.20"
    assert (web["service"], web["severity"]) == ("tcp/80,443", "info")
    mail = next(i for i in items if i["hostname"] == "rtr-wan-core-01" and i["service"] == "tcp/25")
    assert mail["target"] == "10.10.0.25, published as 203.0.113.3"
    assert sum(1 for i in items if i["service"] == "management") == 4  # 2 on the ASA, 2 VTY blocks on the router
    assert items[0]["severity"] == "critical"


def test_dashboard_compares_with_previous(client):
    login(client, "auditor")
    prev = assessment(client, "ios-switch.cfg")
    aid = assessment(client, "ios-switch.cfg", "asa-firewall.cfg", previous=prev)
    d = client.get(f"/api/assessments/{aid}/summary").json()
    assert (d["devices"], d["devicesPrev"]) == (2, 1)
    # Expected counts come from the golden fixture findings and the catalogue's severities.
    from app.checks.catalog import CHECK_BY_ID

    from .test_checks import EXPECTED

    both = EXPECTED["ios-switch.cfg"] + EXPECTED["asa-firewall.cfg"]
    assert d["openFindings"] == len(both) and d["openFindingsPrev"] == len(EXPECTED["ios-switch.cfg"])
    assert d["bySeverity"]["critical"] == sum(1 for c, _ in both if CHECK_BY_ID[c].severity == "critical")
    assert d["criticalHigh"] == d["bySeverity"]["critical"] + d["bySeverity"]["high"]
    assert d["previousAssessmentName"] == "Analysis"
    assert d["riskiestDevices"][0]["hostname"] == "asa-legacy-dmz-01"
    assert len(d["frameworks"]) == 4 and 0 < d["compliancePct"] < 100
    assert d["exposedCount"] >= 3 and d["segmentationGaps"] == 3


def test_device_and_assessment_compliance_figures(client):
    login(client, "auditor")
    aid = assessment(client, "ios-switch.cfg")
    dev = client.get(f"/api/assessments/{aid}/devices").json()[0]
    assert 50 < dev["compliancePct"] < 100
    assert client.get(f"/api/assessments/{aid}").json()["compliancePct"] > 0


def test_empty_assessment(client):
    login(client, "auditor")
    aid = assessment(client)
    d = client.get(f"/api/assessments/{aid}/summary").json()
    assert (d["devices"], d["openFindings"], d["compliancePct"]) == (0, 0, 0)
    assert client.get(f"/api/assessments/{aid}/exposure").json()["devices"] == []
    assert all(c["result"] == "na" for c in client.get(f"/api/assessments/{aid}/compliance/pci").json())


def test_zone_firewall_exposure(client):
    login(client, "auditor")
    aid = assessment(client, "fortigate.conf", "panos.xml")
    ex = client.get(f"/api/assessments/{aid}/exposure").json()
    forti = next(d for d in ex["devices"] if d["hostname"] == "fw-branch-dxb-01")
    m = forti["matrix"]
    assert m["dmz"]["internal"]["access"] == "allowed" and m["dmz"]["internal"]["acl"] == "DMZ-Any"
    assert (m["wan1"]["internal"]["access"], m["wan1"]["internal"]["services"]) == ("restricted", ["tcp/3389"])
    assert m["internal"]["dmz"]["access"] == "blocked" and m["internal"]["dmz"]["acl"] == "default deny"
    assert m["guest"]["internal"]["services"] == ["tcp/139", "tcp/445"]
    rdp = next(i for i in ex["exposedServices"] if i["service"] == "tcp/3389")
    assert rdp["target"] == "VIP-RDP (10.30.0.20), published as 203.0.113.52:3389" and rdp["severity"] == "high"
    assert rdp["rule"] == "rule 3 (RDP-In)" and rdp["reaches"] == ["internal"]
    pan = next(d for d in ex["devices"] if d["hostname"] == "fw-dc-edge-01")["matrix"]
    assert pan["untrust"]["trust"]["access"] == "allowed" and pan["dmz"]["trust"]["services"] == ["tcp/8443"]
