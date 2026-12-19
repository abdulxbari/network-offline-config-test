"""Parser for Palo Alto Networks PAN-OS XML configuration exports (running-config.xml or a named snapshot)."""

import ipaddress

from lxml import etree

from .cisco_common import as_cidr, community
from .detect import Detection
from .model import (
    AaaServer,
    Acl,
    AclBinding,
    AclEntry,
    Banner,
    DeviceFacts,
    HashType,
    IkePolicy,
    Interface,
    LocalUser,
    LogHost,
    MgmtAccess,
    MgmtLine,
    NatRule,
    NtpServer,
    Route,
    SnmpV3,
    TransformSet,
)

# App-ID -> (protocol, port) for "application-default" services.
APPS: dict[str, tuple[str, str]] = {
    "ssl": ("tcp", "443"), "web-browsing": ("tcp", "80"), "ssh": ("tcp", "22"), "telnet": ("tcp", "23"), "ms-rdp": ("tcp", "3389"),
    "dns": ("udp", "53"), "smtp": ("tcp", "25"), "ms-ds-smb": ("tcp", "445"), "snmp": ("udp", "161"), "ftp": ("tcp", "21"),
    "ntp": ("udp", "123"), "mysql": ("tcp", "3306"), "mssql-db": ("tcp", "1433"), "ldap": ("tcp", "389"), "ping": ("icmp", ""),
    "icmp": ("icmp", ""), "vnc": ("tcp", "5900"), "oracle": ("tcp", "1521"), "imap": ("tcp", "143"), "pop3": ("tcp", "110"),
}
SERVICES = {"service-http": [("tcp", "80")], "service-https": [("tcp", "443")]}


def _safe_parser() -> etree.XMLParser:
    # No entity expansion, no DTDs, no network: a hostile export can't read files or blow up memory.
    return etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, dtd_validation=False, huge_tree=False,
                           remove_comments=True, remove_pis=True)


def _t(el: etree._Element | None, path: str, default: str = "") -> str:
    if el is None:
        return default
    x = el.find(path)
    return (x.text or "").strip() if x is not None and x.text else default


def _members(el: etree._Element | None, path: str) -> list[str]:
    if el is None:
        return []
    x = el.find(path)
    return [(m.text or "").strip() for m in x.findall("member")] if x is not None else []


def _entries(el: etree._Element | None, path: str) -> list[etree._Element]:
    if el is None:
        return []
    x = el.find(path)
    return x.findall("entry") if x is not None else []


def _hash(h: str) -> HashType:
    return {"$1$": "md5", "$5$": "sha256", "$6$": "sha512"}.get(h[:3], "unknown")  # type: ignore[return-value]


def parse_panos(text: str, det: Detection) -> DeviceFacts:
    root = etree.fromstring(text.encode(), parser=_safe_parser())
    dev = root.find("devices/entry")
    system = dev.find("deviceconfig/system") if dev is not None else None
    f = DeviceFacts(vendor="paloalto", os="PAN-OS", version=det.version or root.get("version", ""), role="firewall",
                    hostname=_t(system, "hostname") or det.hostname or "unknown")
    vsyses = dev.findall("vsys/entry") if dev is not None else []
    if root.find("devices/entry/template") is not None or root.find("readonly") is not None:
        f.warnings.append("This looks like a Panorama export; device-level settings pushed from Panorama may be missing.")
    network = dev.find("network") if dev is not None else None
    shared = root.find("shared")

    # interfaces and zones
    zone_of: dict[str, str] = {}
    for v in vsyses:
        for z in _entries(v, "zone"):
            for m in _members(z, "network/layer3"):
                zone_of[m] = z.get("name")
    profiles = {p.get("name"): p for p in _entries(network, "profiles/interface-management-profile")}
    for e in network.iter("entry") if network is not None else []:
        l3 = e.find("layer3")
        if l3 is None or e.getparent() is None or e.getparent().tag not in ("ethernet", "units", "aggregate-ethernet"):
            continue
        name = e.get("name")
        it = Interface(name=name, line=e.sourceline or 0, zone=zone_of.get(name), description=_t(e, "comment"))
        it.ipv4 = [ip.get("name") for ip in _entries(l3, "ip") if "/" in (ip.get("name") or "")]
        f.interfaces.append(it)
        prof = profiles.get(_t(l3, "interface-management-profile"))
        if prof is not None:
            permitted = [p.get("name") for p in _entries(prof, "permitted-ip")]
            for svc in ("ssh", "https", "http", "telnet"):
                if _t(prof, svc) == "yes":
                    f.management.access.append(MgmtAccess(service=svc, source=", ".join(permitted) or "any", interface=name,  # type: ignore[arg-type]
                                                          line=prof.find(svc).sourceline or 0))
    # the dedicated management port
    permitted = [p.get("name") for p in _entries(system, "permitted-ip")]
    svc_el = system.find("service") if system is not None else None
    mgmt_source = ", ".join(permitted) or "any"
    mgmt_line = (system.find("permitted-ip").sourceline if system is not None and system.find("permitted-ip") is not None
                 else (system.sourceline if system is not None else 0))
    for svc, flag in (("ssh", "disable-ssh"), ("https", "disable-https"), ("telnet", "disable-telnet"), ("http", "disable-http")):
        if _t(svc_el, flag, "no" if svc in ("ssh", "https") else "yes") != "yes":
            line = svc_el.find(flag).sourceline if svc_el is not None and svc_el.find(flag) is not None else mgmt_line
            f.management.access.append(MgmtAccess(service=svc, source=mgmt_source, interface="management port", line=line or 0))  # type: ignore[arg-type]
    f.management.http_server = next((a.line for a in f.management.access if a.service == "http"), 0)
    f.management.https_server = next((a.line for a in f.management.access if a.service == "https"), 0)
    f.management.ssh_version = "2"

    # objects
    for scope in [shared, *vsyses]:
        for a in _entries(scope, "address"):
            for k in ("ip-netmask", "ip-range", "fqdn"):
                if _t(a, k):
                    f.objects[a.get("name")] = [_t(a, k).removesuffix("/32") if k == "ip-netmask" else _t(a, k)]
        for g in _entries(scope, "address-group"):
            f.objects[g.get("name")] = [f"group {m}" for m in _members(g, "static")]
    services = dict(SERVICES)
    for scope in [shared, *vsyses]:
        for s in _entries(scope, "service"):
            for proto in ("tcp", "udp"):
                port = _t(s, f"protocol/{proto}/port")
                if port:
                    services[s.get("name")] = [(proto, p) for p in port.split(",")]
        for g in _entries(scope, "service-group"):
            services[g.get("name")] = [x for m in _members(g, "members") for x in services.get(m, [("ip", "")])]

    def token(members: list[str]) -> str:
        if not members or "any" in members:
            return "any"
        if len(members) == 1:
            return members[0]
        key = ", ".join(members)
        f.objects.setdefault(key, [f"group {m}" for m in members])
        return key

    acl = Acl(name="security rules", kind="extended")
    for v in vsyses:
        rules = _entries(v, "rulebase/security/rules")
        acl.line = acl.line or (rules[0].sourceline if rules else 0)
        for r in rules:
            apps, svcs = _members(r, "application") or ["any"], _members(r, "service") or ["any"]
            if "any" in svcs or "application-default" in svcs:
                pairs = [("ip", "")] if "any" in apps else [APPS.get(a, ("tcp", a)) for a in apps]
            else:
                pairs = [x for s in svcs for x in services.get(s, [("tcp", s)])]
            action = "permit" if _t(r, "action") == "allow" else "deny"
            for fz in _members(r, "from") or ["any"]:
                for tz in _members(r, "to") or ["any"]:
                    for proto, port in dict.fromkeys(pairs):
                        acl.entries.append(AclEntry(
                            seq=str(len({e.name for e in acl.entries} | {r.get("name")})), name=r.get("name"), action=action,
                            protocol=proto, source=token(_members(r, "source")), destination=token(_members(r, "destination")),
                            destination_port=port, log=_t(r, "log-end", "yes") == "yes", inactive=_t(r, "disabled") == "yes",
                            from_zone=fz, to_zone=tz, line=r.sourceline or 0, text=f"security rule {r.get('name')}"))
        for r in _entries(v, "rulebase/nat/rules"):
            inside = _t(r, "destination-translation/translated-address")
            public = (_members(r, "destination") or [""])[0]
            if inside and public:
                ip = (f.objects.get(inside) or [inside])[0]
                f.nat.append(NatRule(kind="static", original=f"{inside} ({ip})" if inside != ip else ip, translated=public,
                                     interface=", ".join(_members(r, "to")), line=r.sourceline or 0))
    if acl.entries:
        f.acls.append(acl)
        f.acl_bindings.append(AclBinding(acl=acl.name, target="zone policies", direction="in", line=acl.line))

    for vr in _entries(network, "virtual-router"):
        for sr in _entries(vr, "routing-table/ip/static-route"):
            hop, iface = _t(sr, "nexthop/ip-address"), _t(sr, "interface")
            f.routes.append(Route(prefix=as_cidr(_t(sr, "destination")), next_hop=f"{hop} ({iface})" if hop and iface else hop or iface,
                                  protocol="static", metric=int(_t(sr, "metric", "10") or 10), line=sr.sourceline or 0))
    for it in f.interfaces:
        for c in it.ipv4:
            try:
                f.routes.append(Route(prefix=str(ipaddress.IPv4Interface(c).network), next_hop=it.name, protocol="connected", line=it.line))
            except ValueError:
                pass

    # accounts and authentication
    for u in root.findall("mgt-config/users/entry"):
        ph = _t(u, "phash")
        role = u.find("permissions/role-based")
        priv = 15 if role is not None and role.find("superuser") is not None else 1
        f.aaa.local_users.append(LocalUser(name=u.get("name"), privilege=priv, hash_type=_hash(ph) if ph else "unknown",
                                           line=(u.find("phash").sourceline if u.find("phash") is not None else u.sourceline) or 0))
    for scope in [shared, dev.find("deviceconfig") if dev is not None else None]:
        for proto, tag in (("tacacs+", "tacplus"), ("radius", "radius"), ("ldap", "ldap")):
            for prof in _entries(scope, f"server-profile/{tag}"):
                for s in _entries(prof, "server"):
                    addr = _t(s, "address") or _t(s, "server")
                    if addr:
                        f.aaa.servers.append(AaaServer(protocol=proto, address=addr, name=prof.get("name"), line=s.sourceline or 0))  # type: ignore[arg-type]
    auth_profile = _t(system, "authentication-profile")
    f.aaa.new_model = bool(auth_profile) and bool(f.aaa.servers)
    f.aaa.login_methods = [f"authentication profile {auth_profile}"] if auth_profile else []
    if _t(system, "login-banner"):
        f.aaa.banners.append(Banner(kind="login", text=_t(system, "login-banner"), line=system.find("login-banner").sourceline or 0))
    idle = dev.find("deviceconfig/setting/management/idle-timeout") if dev is not None else None
    f.management.lines.append(MgmtLine(name="admin sessions", transport_input=["ssh"], transport_explicit=True,
                                       exec_timeout_minutes=float(idle.text) if idle is not None and (idle.text or "").isdigit() else 60.0,
                                       line=idle.sourceline if idle is not None else 0,
                                       exec_timeout_line=idle.sourceline if idle is not None else 0))

    # logging, time, SNMP
    for prof in _entries(shared, "log-settings/syslog") + [e for v in vsyses for e in _entries(v, "log-settings/syslog")]:
        for s in _entries(prof, "server"):
            if _t(s, "server"):
                f.logging.hosts.append(LogHost(address=_t(s, "server"), line=s.sourceline or 0))
    for which in ("primary-ntp-server", "secondary-ntp-server"):
        el = system.find(f"ntp-servers/{which}") if system is not None else None
        if el is not None and _t(el, "ntp-server-address"):
            keyed = el.find("authentication-type/symmetric-key") is not None or el.find("authentication-type/autokey") is not None
            f.logging.ntp_servers.append(NtpServer(address=_t(el, "ntp-server-address"), key="symmetric" if keyed else None,
                                                   line=el.sourceline or 0))
    f.logging.ntp_authenticate = bool(f.logging.ntp_servers) and all(n.key for n in f.logging.ntp_servers)
    snmp = system.find("snmp-setting") if system is not None else None
    if snmp is not None:
        for c in snmp.iter("snmp-community-string"):
            if c.text:
                f.snmp.communities.append(community(c.text.strip(), "RO", None, c.sourceline or 0))
        for u in snmp.iter("users"):
            for e in u.findall("entry"):
                f.snmp.v3_users.append(SnmpV3(name=e.get("name"), level="priv" if e.find("privpwd") is not None else "auth",
                                              line=e.sourceline or 0))
        f.snmp.location, f.snmp.contact = _t(snmp, "snmp-system/location"), _t(snmp, "snmp-system/contact")
    f.site = f.snmp.location

    for p in _entries(network, "ike/crypto-profiles/ike-crypto-profiles"):
        f.crypto.ike_policies.append(IkePolicy(version="ikev1", name=p.get("name"), line=p.sourceline or 0, encryption=_members(p, "encryption"),
                                               hash=_members(p, "hash"), group=[g.replace("group", "") for g in _members(p, "dh-group")]))
    for p in _entries(network, "ike/crypto-profiles/ipsec-crypto-profiles"):
        enc, auth = _members(p, "esp/encryption"), _members(p, "esp/authentication")
        f.crypto.transform_sets.append(TransformSet(name=p.get("name"), line=p.sourceline or 0, transforms=[
            {"3des": "esp-3des", "des": "esp-des"}.get(e, f"esp-{e}") for e in enc] + ["esp-md5-hmac" if a == "md5" else f"esp-{a}" for a in auth]))
    return f
