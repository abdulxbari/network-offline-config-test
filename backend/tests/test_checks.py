"""Golden tests for the check rules: each fixture must produce exactly these findings."""

from pathlib import Path

import pytest

from app.advisories import features_of
from app.checks.catalog import CHECK_BY_ID, CHECKS, CONTROLS
from app.checks.rules import _covers, run_rules
from app.parsing import parse_config
from app.parsing.detect import decode
from app.parsing.model import AclEntry, DeviceFacts

FIX = Path(__file__).parent / "fixtures"


def hits(name: str):
    data = (FIX / name).read_bytes()
    f = parse_config(data).facts
    assert f
    f.features = features_of(f, decode(data))  # as the engine does before running the rules
    return [h for h in run_rules(f) if CHECK_BY_ID[h.check_id].applies(f.role, f.os)]


def ids(name: str) -> list[tuple[str, str]]:
    return sorted((h.check_id, h.instance_key) for h in hits(name))


EXPECTED = {
    "ios-xe-router.cfg": [
        ("ABH-AAA-001", ""), ("ABH-AAA-002", "enable"), ("ABH-AAA-002", "user:netops"), ("ABH-AAA-003", ""),
        ("ABH-CRY-001", ""), ("ABH-CRY-002", "ike:ikev1:10"), ("ABH-CRY-002", "ts:TS-LEGACY"),
        ("ABH-FW-001", "OUTSIDE_IN:40"), ("ABH-FW-002", "OUTSIDE_IN:50"), ("ABH-LOG-001", ""),
        ("ABH-MGMT-001", "vty 0 4"), ("ABH-MGMT-003", ""), ("ABH-MGMT-004", "vty 0 4"),
        ("ABH-SEG-002", "vty 0 4"), ("ABH-SEG-002", "vty 5 15"), ("ABH-SNMP-001", "community:113"), ("ABH-SYS-002", ""),
        ("CVE-2023-20198", "CVE-2023-20198"),  # IOS XE 17.6 with the HTTP server on: possibly affected (train only in the config)
        ("ABH-SYS-004", ""),
    ],
    "ios-switch.cfg": [("ABH-AAA-002", "enable"), ("ABH-AAA-002", "user:admin"), ("ABH-MGMT-003", ""), ("ABH-AAA-005", "user:admin"), ("ABH-LOG-004", ""), ("ABH-SYS-004", "")],
    "asa-firewall.cfg": [
        ("ABH-AAA-001", ""), ("ABH-AAA-002", "user:readonly"), ("ABH-CRY-001", ""), ("ABH-CRY-002", "ike:ikev1:10"),
        ("ABH-FW-001", "OUTSIDE_IN:3"), ("ABH-FW-002", "OUTSIDE_IN:5"), ("ABH-FW-003", "OUTSIDE_IN:4"),
        ("ABH-LOG-002", "GUEST_IN"), ("ABH-LOG-002", "OUTSIDE_IN"), ("ABH-MGMT-001", ""), ("ABH-MGMT-004", "console"),
        ("ABH-SEG-001", "GUEST_IN:2"), ("ABH-SEG-002", "https:outside"), ("ABH-SEG-002", "ssh:outside"),
        ("ABH-SNMP-001", "community:105"), ("ABH-SYS-002", ""),
    
        ("ABH-AAA-005", "user:admin"), ("ABH-SYS-004", ""),
    ],
    "c9800-wlc.cfg": [
        ("ABH-AAA-001", ""), ("ABH-MGMT-002", "vty 0 15"), ("ABH-SNMP-002", "community:41"), ("ABH-SYS-001", ""),
        ("ABH-SYS-003", ""), ("ABH-WLS-001", "CORP"), ("ABH-WLS-002", "GUEST"),
        ("CVE-2023-20198", "CVE-2023-20198"),
    
        ("ABH-AAA-005", "user:admin"),
    ],
    "nxos-switch.cfg": [("ABH-AAA-001", ""), ("ABH-MGMT-002", "vty"), ("ABH-SNMP-001", "community:19"), ("ABH-SYS-001", ""), ("ABH-SYS-002", ""), ("ABH-AAA-005", "user:admin"), ("ABH-SYS-004", "")],
    "fortigate.conf": [
        ("ABH-AAA-001", ""), ("ABH-AAA-002", "user:netops"), ("ABH-CRY-001", ""), ("ABH-CRY-002", "ike:ikev1:HQ-VPN"),
        ("ABH-FW-001", "firewall policy:6"), ("ABH-FW-002", "firewall policy:7"), ("ABH-LOG-001", ""), ("ABH-LOG-002", "firewall policy"),
        ("ABH-MGMT-001", ""), ("ABH-MGMT-002", "https:internal"), ("ABH-MGMT-002", "ssh:internal"), ("ABH-MGMT-002", "telnet:internal"),
        ("ABH-MGMT-003", ""), ("ABH-MGMT-004", "admin sessions"), ("ABH-SEG-001", "firewall policy:5"), ("ABH-SEG-002", "http:wan1"),
        ("ABH-SEG-002", "https:wan1"), ("ABH-SEG-002", "ssh:wan1"), ("ABH-SNMP-001", "community:62"), ("ABH-SYS-001", ""), ("ABH-SYS-002", ""),
    
        ("ABH-AAA-005", "user:admin"), ("ABH-SYS-004", ""),
    ],
    "junos-srx.set": [
        ("ABH-AAA-001", ""), ("ABH-AAA-002", "user:ops"), ("ABH-CRY-002", "ike:ikev1:IKE-LEGACY"), ("ABH-CRY-002", "ts:IPSEC-LEGACY"),
        ("ABH-FW-001", "security policies:2"), ("ABH-FW-002", "security policies:4"), ("ABH-LOG-002", "security policies"),
        ("ABH-MGMT-001", ""), ("ABH-MGMT-002", "http:trust"), ("ABH-MGMT-002", "https:trust"), ("ABH-MGMT-002", "ssh:trust"),
        ("ABH-MGMT-002", "telnet:trust"), ("ABH-MGMT-003", ""), ("ABH-MGMT-004", "login class super-user"), ("ABH-SEG-002", "https:untrust"),
        ("ABH-SEG-002", "ssh:untrust"), ("ABH-SNMP-001", "community:20"), ("ABH-SYS-002", ""),
        ("CVE-2023-36845", "CVE-2023-36845"), ("CVE-2025-21590", "CVE-2025-21590"),  # 21.4R3 with J-Web on
        ("ABH-AAA-005", "user:admin"), ("ABH-SYS-004", ""),
    ],
    # A well-configured edge router passes every configuration check; its release (22.2R1) predates the CVE-2025-21590 fix.
    "junos-mx.conf": [("CVE-2025-21590", "CVE-2025-21590"), ("ABH-SYS-004", "")],
    "panos.xml": [
        ("ABH-AAA-001", ""), ("ABH-AAA-002", "user:admin"), ("ABH-CRY-002", "ike:ikev1:legacy"), ("ABH-FW-001", "security rules:2"),
        ("ABH-FW-003", "security rules:4"), ("ABH-LOG-002", "security rules"), ("ABH-MGMT-003", ""), ("ABH-MGMT-004", "admin sessions"),
        ("ABH-SEG-002", "https:ethernet1/1"), ("ABH-SEG-002", "ssh:ethernet1/1"), ("ABH-SNMP-001", "community:49"), ("ABH-SYS-002", ""),
        ("CVE-2024-0012", "CVE-2024-0012"), ("CVE-2024-9474", "CVE-2024-9474"), ("CVE-2025-0108", "CVE-2025-0108"),
    
        ("ABH-AAA-005", "user:admin"), ("ABH-SYS-004", ""),
    ],
}


def test_outbound_allow_all_is_not_an_any_any_finding():
    # LAN -> internet "allow all" is normal; only paths into more-trusted zones count.
    for name in ("fortigate.conf", "junos-srx.set", "panos.xml"):
        keys = {h.detail for h in hits(name) if h.check_id == "ABH-FW-001"}
        assert not any("to wan1" in k or "to untrust" in k for k in keys), (name, keys)


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_fixture_findings(name):
    assert ids(name) == sorted(EXPECTED[name])


def test_every_hit_quotes_real_lines():
    for name in EXPECTED:
        lines = (FIX / name).read_text().splitlines()
        for h in hits(name):
            for n in h.lines:
                assert 0 < n <= len(lines), (name, h.check_id, n)


def test_well_configured_switch_passes_the_access_checks():
    found = {h.check_id for h in hits("ios-switch.cfg")}
    assert not found & {"ABH-MGMT-001", "ABH-MGMT-002", "ABH-SEG-002", "ABH-AAA-001", "ABH-LOG-001", "ABH-SYS-001",
                        "ABH-SYS-002", "ABH-SNMP-001", "ABH-CRY-001"}


def test_inactive_rule_is_ignored():
    asa = {h.instance_key for h in hits("asa-firewall.cfg") if h.check_id.startswith("ABH-FW")}
    assert "GUEST_IN:3" not in asa


def test_guest_dns_to_internal_resolvers_is_allowed():
    assert "GUEST_IN:1" not in {h.instance_key for h in hits("asa-firewall.cfg") if h.check_id == "ABH-SEG-001"}


def _facts(**objects) -> DeviceFacts:
    return DeviceFacts(vendor="cisco", os="ASA", hostname="t", role="firewall", objects=objects)


def e(**kw) -> AclEntry:
    return AclEntry(seq="1", action="permit", **kw)


@pytest.mark.parametrize(
    ("outer", "inner", "covered"),
    [
        (e(protocol="ip"), e(protocol="tcp", destination="10.0.0.1", destination_port="443"), True),
        (e(protocol="tcp", destination="10.0.0.0/8"), e(protocol="tcp", destination="10.1.2.0/24", destination_port="22"), True),
        (e(protocol="tcp", destination="10.1.2.0/24"), e(protocol="tcp", destination="10.0.0.0/8"), False),
        (e(protocol="tcp", destination_port="1-1024"), e(protocol="tcp", destination_port="443"), True),
        (e(protocol="tcp", destination_port="443"), e(protocol="udp", destination_port="443"), False),
        (e(protocol="tcp", destination="NETS"), e(protocol="tcp", destination="10.20.1.5"), True),
        (e(protocol="tcp", destination="NETS"), e(protocol="tcp", destination="10.30.0.1"), False),
        (e(protocol="tcp", destination=">1023"), e(protocol="tcp"), False),
    ],
)
def test_rule_containment(outer, inner, covered):
    assert _covers(_facts(NETS=["10.20.0.0/16"]), outer, inner) is covered


def test_catalogue_is_consistent():
    assert len({c.id for c in CHECKS}) == len(CHECKS)
    for c in CHECKS:
        if c.source:  # known-vulnerability checks: fix text for their own platform, and the advisory they come from
            assert len(c.cli) == 1 and c.source.startswith("https://") and c.vector.startswith("CVSS:3.1/"), c.id
        else:
            assert {"ios", "nxos", "asa", "fortinet", "juniper", "paloalto"} <= set(c.cli), c.id
        for ref in c.compliance:
            assert ref in CONTROLS
