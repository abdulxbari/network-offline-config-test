"""Golden tests: each fixture config must parse into known facts."""

from pathlib import Path

import pytest

from app.parsing import parse_config
from app.parsing.detect import detect
from app.parsing.tree import parse_tree
from app.parsing.view import build_view

FIX = Path(__file__).parent / "fixtures"


def facts(name: str):
    out = parse_config((FIX / name).read_bytes())
    assert out.facts is not None, out.message
    return out.facts


@pytest.mark.parametrize(
    ("name", "vendor", "os", "version", "hostname", "status"),
    [
        ("ios-xe-router.cfg", "cisco", "IOS XE", "17.6", "rtr-wan-core-01", "parsed"),
        ("ios-switch.cfg", "cisco", "IOS", "15.2", "sw-access-hq-fl2-01", "parsed"),
        ("asa-firewall.cfg", "cisco", "ASA", "9.12(4)", "asa-legacy-dmz-01", "parsed"),
        ("c9800-wlc.cfg", "cisco", "IOS XE", "17.9", "wlc-campus-01", "parsed"),
        ("nxos-switch.cfg", "cisco", "NX-OS", "9.3(10)", "sw-dc-core-01", "warnings"),
        ("fortigate.conf", "fortinet", "FortiOS", "7.2.8", "fw-branch-dxb-01", "parsed"),
        ("junos-srx.set", "juniper", "Junos OS", "21.4R3.15", "srx-wan-01", "parsed"),
        ("junos-mx.conf", "juniper", "Junos OS", "22.2R1.9", "mx-isp-edge-01", "parsed"),
        ("panos.xml", "paloalto", "PAN-OS", "10.2.9", "fw-dc-edge-01", "parsed"),
        ("notes.txt", None, None, "", None, "failed"),
    ],
)
def test_detection_and_status(name, vendor, os, version, hostname, status):
    out = parse_config((FIX / name).read_bytes())
    assert (out.detection.vendor, out.detection.os, out.detection.version, out.detection.hostname) == (vendor, os, version, hostname)
    assert out.status == status


def test_empty_and_binary_files_fail_clearly():
    assert parse_config(b"  \n").message == "The file is empty."
    assert "binary" in parse_config(b"\x00\x01\x02hostname x").message


def test_utf16_export_is_decoded():
    text = (FIX / "ios-switch.cfg").read_text()
    out = parse_config(b"\xff\xfe" + text.encode("utf-16-le"))
    assert out.facts and out.facts.hostname == "sw-access-hq-fl2-01"


def test_ios_banner_styles():
    cfg = parse_tree("banner motd ^C\nline one\nline two\n^C\nhostname x\nbanner login #one line#\n")
    assert cfg.banners == [("motd", "line one\nline two", 1), ("login", "one line", 6)]
    assert [n.text for n in cfg.roots] == ["hostname x"]


def test_router_facts():
    f = facts("ios-xe-router.cfg")
    assert f.role == "router" and f.site == "Riyadh DC row 4"
    gi0 = f.interfaces[0]
    assert (gi0.name, gi0.ipv4, gi0.acl_in, gi0.line) == ("GigabitEthernet0/0/0", ["203.0.113.2/29"], "OUTSIDE_IN", 55)
    assert f.interfaces[2].shutdown
    acl = next(a for a in f.acls if a.name == "OUTSIDE_IN")
    first, any_any = acl.entries[0], acl.entries[3]
    assert (first.protocol, first.destination, first.destination_port) == ("tcp", "203.0.113.3", "25")
    assert (any_any.action, any_any.protocol, any_any.source, any_any.destination, any_any.line) == ("permit", "ip", "any", "any", 107)
    assert acl.entries[-1].log
    assert next(a for a in f.acls if a.name == "99").kind == "standard"
    assert [(n.kind, n.translated) for n in f.nat] == [("pat", "interface GigabitEthernet0/0/0"), ("static", "203.0.113.3:25")]
    routes = {(r.prefix, r.protocol) for r in f.routes}
    assert {("0.0.0.0/0", "static"), ("10.255.0.1/32", "ospf"), ("198.51.100.0/24", "bgp"), ("10.10.0.0/24", "connected")} <= routes
    assert next(r for r in f.routes if r.prefix == "172.16.0.0/16").metric == 200
    vty = next(ml for ml in f.management.lines if ml.name == "vty 0 4")
    assert vty.transport_input == ["telnet", "ssh"] and vty.exec_timeout_minutes == 0 and vty.access_class is None
    assert f.management.http_server and f.management.https_server and f.management.ssh_version == "1"
    assert not f.aaa.new_model and f.aaa.enable_hash == "type7"
    assert [(u.name, u.privilege, u.hash_type) for u in f.aaa.local_users] == [("netops", 15, "type7"), ("backup", 1, "scrypt")]
    assert f.aaa.banners[0].text == "Authorised access only."
    assert f.logging.hosts == [] and f.logging.trap_level == "informational" and not f.logging.ntp_authenticate
    assert [(c.display, c.is_default, c.access, c.acl) for c in f.snmp.communities] == [
        ("public", True, "ro", None), ("custom (hidden)", False, "rw", "99")]
    ike = f.crypto.ike_policies[0]
    assert (ike.encryption, ike.hash, ike.group) == (["3des"], ["md5"], ["2"])
    assert f.crypto.transform_sets[0].transforms == ["esp-3des", "esp-md5-hmac"]


def test_secrets_never_reach_the_model():
    for name in ("ios-xe-router.cfg", "ios-switch.cfg", "asa-firewall.cfg", "c9800-wlc.cfg", "nxos-switch.cfg",
                 "fortigate.conf", "junos-srx.set", "junos-mx.conf", "panos.xml"):
        dumped = facts(name).model_dump_json()
        for secret in ("Sup3rS3cretRW", "094F471A1A0A", "0822455D0A16544541", "FakeKeyValue", "FakeKeyMaterial",
                       "$9$", "$1$", "$5$", "$6$", "$sha512$", "2KFQnbNIdI", "monitorRO", "01300F175804575D72",
                       "SH2nlSGFake", "AK1FakeOld", "FakeEncryptedPsk", "FakeSecretValue", "FakeNtpKey", "Md5CryptFakeHash"):
            assert secret not in dumped, (name, secret)


def test_switch_facts():
    f = facts("ios-switch.cfg")
    assert f.role == "switch"
    assert sum(1 for i in f.interfaces if i.switchport_mode == "access") == 4
    assert f.aaa.new_model and f.aaa.login_methods == ["default: group tacacs+ local"]
    assert [(s.protocol, s.address) for s in f.aaa.servers] == [("tacacs+", "10.0.50.10")]
    assert f.aaa.password_encryption and f.aaa.enable_hash == "md5"
    assert all(ml.access_class == "MGMT-ONLY" for ml in f.management.lines if ml.name.startswith("vty"))
    assert f.management.ssh_ciphers == ["aes256-ctr", "aes192-ctr", "aes128-ctr"]
    assert f.logging.ntp_authenticate and f.logging.ntp_servers[0].key == "1"
    assert [(u.name, u.level) for u in f.snmp.v3_users] == [("monitor", "priv")]
    assert ("0.0.0.0/0", "10.0.99.1") in {(r.prefix, r.next_hop) for r in f.routes}


def test_asa_facts():
    f = facts("asa-firewall.cfg")
    assert f.role == "firewall"
    named = {i.nameif: i for i in f.interfaces if i.nameif}
    assert named["outside"].security_level == 0 and named["inside"].security_level == 100
    assert named["management"].management_only and named["guest"].acl_in == "GUEST_IN"
    assert f.objects["DNS-SERVERS"] == ["10.20.0.53", "10.20.0.54"]
    out = next(a for a in f.acls if a.name == "OUTSIDE_IN")
    assert (out.entries[0].destination, out.entries[0].destination_port, out.entries[0].log) == ("WEB-SRV", "WEB-PORTS", True)
    guest = next(a for a in f.acls if a.name == "GUEST_IN")
    assert guest.entries[2].inactive and guest.entries[0].destination_port == "53"
    assert [(n.kind, n.translated) for n in f.nat] == [("static", "203.0.113.20"), ("static", "203.0.113.21"), ("pat", "interface")]
    assert {(a.service, a.source, a.interface) for a in f.management.access} >= {("ssh", "any", "outside"), ("https", "any", "outside"),
                                                                                  ("telnet", "10.20.0.0/24", "inside")}
    assert next(ml for ml in f.management.lines if ml.name == "console").exec_timeout_minutes == 0
    assert [(u.name, u.hash_type) for u in f.aaa.local_users] == [("admin", "asa-pbkdf2"), ("readonly", "asa-md5")]
    assert f.aaa.banners[0].text == "Authorised access only.\nDisconnect now if you are not authorised."
    assert [(p.version, p.encryption) for p in f.crypto.ike_policies] == [("ikev1", ["3des"]), ("ikev2", ["aes-256"])]
    assert f.logging.hosts[0].interface == "inside"


def test_wireless_facts():
    f = facts("c9800-wlc.cfg")
    assert f.role == "wireless"
    assert [(w.ssid, w.security) for w in f.wlans] == [("CORP", ["wpa2-psk"]), ("GUEST", ["open", "web-auth"])]


def test_view_has_the_shape_the_screen_expects():
    for name in ("ios-xe-router.cfg", "asa-firewall.cfg", "ios-switch.cfg", "c9800-wlc.cfg", "nxos-switch.cfg",
                 "fortigate.conf", "junos-srx.set", "junos-mx.conf", "panos.xml"):
        v = build_view(facts(name))
        assert set(v) == {"interfaces", "zones", "rules", "nat", "routes", "management", "aaa", "logging", "snmp", "crypto"}
        for r in v["rules"]:
            assert {"id", "name", "from", "to", "source", "destination", "service", "action", "log", "flags", "line"} <= set(r)
    asa = build_view(facts("asa-firewall.cfg"))
    assert {z["name"]: z["trust"] for z in asa["zones"]}["outside"] == "untrusted"
    assert asa["rules"][0]["destination"] == "WEB-SRV (172.16.10.5)"


def test_detect_does_not_mistake_plain_text_for_cisco():
    assert detect("hostname is the name of a computer\n").vendor is None


def test_fortios_facts():
    f = facts("fortigate.conf")
    assert (f.role, f.site) == ("firewall", "Dubai branch comms room")
    assert {(a.service, a.interface) for a in f.management.access} >= {("http", "wan1"), ("telnet", "internal")}
    assert [(u.name, u.hash_type) for u in f.aaa.local_users] == [("admin", "sha256"), ("netops", "sha1")]
    pol = [e for e in f.acls[0].entries if e.seq == "2"]
    assert [(e.from_zone, e.to_zone, e.destination, e.destination_port) for e in pol] == [("wan1", "dmz", "VIP-WEB", "443"), ("wan1", "dmz", "VIP-WEB", "80")]
    assert next(e for e in f.acls[0].entries if e.seq == "7").action == "deny"  # FortiOS default action
    assert next(e for e in f.acls[0].entries if e.seq == "8").inactive
    assert f.nat[1].translated == "203.0.113.52:3389" and f.objects["VIP-RDP"] == ["10.30.0.20"]
    assert f.interfaces[-1].shutdown and not f.logging.hosts
    assert f.crypto.ike_policies[0].group == ["5", "2"]


def test_junos_set_facts():
    f = facts("junos-srx.set")
    assert f.role == "firewall"
    assert {i.name: i.zone for i in f.interfaces} == {"ge-0/0/0.0": "untrust", "ge-0/0/1.0": "trust", "ge-0/0/2.0": "dmz"}
    allow = next(e for e in f.acls[0].entries if e.name == "ALLOW-ALL")
    assert (allow.from_zone, allow.to_zone, allow.action, allow.line) == ("untrust", "trust", "permit", 40)
    assert [(n.original, n.translated) for n in f.nat] == [("WEB-01 (172.16.40.10)", "203.0.113.70")]
    assert {(a.service, a.interface) for a in f.management.access} == {("ssh", "untrust"), ("https", "untrust"), ("ssh", "trust"),
                                                                       ("telnet", "trust"), ("http", "trust"), ("https", "trust")}
    assert [(u.name, u.hash_type) for u in f.aaa.local_users] == [("root", "sha512"), ("admin", "sha512"), ("ops", "md5")]


def test_junos_hierarchical_keeps_line_numbers():
    f = facts("junos-mx.conf")
    lines = (FIX / "junos-mx.conf").read_text().splitlines()
    assert f.role == "router" and f.aaa.new_model and [s.address for s in f.aaa.servers] == ["10.0.50.10"]
    assert "10.0.50.5 key 1" in lines[f.logging.ntp_servers[0].line - 1] and f.logging.ntp_authenticate
    assert [(u.name, u.level) for u in f.snmp.v3_users] == [("monitor", "priv")]
    assert f.management.access[0].source == "filter PROTECT-RE"
    assert next(ml for ml in f.management.lines).exec_timeout_minutes == 10


def test_panos_facts_and_safe_xml():
    f = facts("panos.xml")
    assert {i.name: i.zone for i in f.interfaces} == {"ethernet1/1": "untrust", "ethernet1/2": "trust", "ethernet1/3": "dmz"}
    web = [e for e in f.acls[0].entries if e.name == "Web-In"]
    assert [(e.protocol, e.destination_port) for e in web] == [("tcp", "443"), ("tcp", "80")]
    assert next(e for e in f.acls[0].entries if e.name == "Disabled-Test").inactive
    assert {(a.service, a.interface, a.source) for a in f.management.access} >= {("ssh", "ethernet1/1", "any"), ("http", "management port", "10.0.99.0/24")}
    evil = (b'<?xml version="1.0"?><!DOCTYPE c [<!ENTITY x SYSTEM "file:///etc/passwd">]><config version="10.2.0"><devices>'
            b'<entry name="l"><deviceconfig><system><hostname>&x;</hostname></system></deviceconfig></entry></devices></config>')
    out = parse_config(evil)
    assert "root:" not in (out.facts.hostname if out.facts else "")


def test_broken_xml_fails_cleanly():
    out = parse_config(b'<?xml version="1.0"?><config version="10.2.0"><devices><entry name="x"><broken></config>')
    assert out.status == "failed" and "parser hit an error" in out.message
