"""Parser for Fortinet FortiOS (FortiGate) full-configuration backups."""

import ipaddress
import shlex
from dataclasses import dataclass, field

from .cisco_common import as_cidr, community, mask_to_prefix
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
    TransformSet,
)

# FortiOS predefined services -> (protocol, port). "ALL" means any.
SERVICES: dict[str, list[tuple[str, str]]] = {
    "ALL": [("ip", "")], "ALL_TCP": [("tcp", "")], "ALL_UDP": [("udp", "")], "ALL_ICMP": [("icmp", "")], "PING": [("icmp", "")],
    "HTTP": [("tcp", "80")], "HTTPS": [("tcp", "443")], "SSH": [("tcp", "22")], "TELNET": [("tcp", "23")], "FTP": [("tcp", "21")],
    "SMTP": [("tcp", "25")], "SMTPS": [("tcp", "465")], "DNS": [("udp", "53"), ("tcp", "53")], "NTP": [("udp", "123")],
    "RDP": [("tcp", "3389")], "SAMBA": [("tcp", "139"), ("tcp", "445")], "SMB": [("tcp", "445")], "SNMP": [("udp", "161")],
    "MYSQL": [("tcp", "3306")], "MS-SQL": [("tcp", "1433")], "LDAP": [("tcp", "389")], "IMAP": [("tcp", "143")],
    "IMAPS": [("tcp", "993")], "POP3": [("tcp", "110")], "SYSLOG": [("udp", "514")], "VNC": [("tcp", "5900")],
    "KERBEROS": [("tcp", "88")], "DHCP": [("udp", "67")], "TFTP": [("udp", "69")], "IKE": [("udp", "500"), ("udp", "4500")],
}


@dataclass
class FNode:
    kind: str  # config | edit | root
    name: str
    line: int
    settings: dict[str, tuple[list[str], int]] = field(default_factory=dict)
    children: list["FNode"] = field(default_factory=list)

    def get(self, key: str, default: str = "") -> str:
        v = self.settings.get(key)
        return " ".join(v[0]) if v else default

    def vals(self, key: str) -> list[str]:
        v = self.settings.get(key)
        return v[0] if v else []

    def line_of(self, key: str) -> int:
        v = self.settings.get(key)
        return v[1] if v else self.line

    def sub(self, name: str) -> "FNode | None":
        return next((c for c in self.children if c.kind == "config" and c.name == name), None)

    def edits(self) -> list["FNode"]:
        return [c for c in self.children if c.kind == "edit"]


def _split(rest: str) -> list[str]:
    try:
        return shlex.split(rest)
    except ValueError:
        return rest.replace('"', "").split()


def parse_tree(text: str) -> FNode:
    root = FNode("root", "", 0)
    stack = [root]
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        word, _, rest = line.partition(" ")
        if word == "config":
            node = FNode("config", rest.strip(), n)
            stack[-1].children.append(node)
            stack.append(node)
        elif word == "edit":
            node = FNode("edit", (_split(rest) or [""])[0], n)
            stack[-1].children.append(node)
            stack.append(node)
        elif word in ("next", "end"):
            if len(stack) > 1:
                stack.pop()
        elif word in ("set", "unset", "append"):
            key, _, value = rest.partition(" ")
            if word == "set":
                stack[-1].settings[key] = (_split(value), n)
            elif word == "append" and key in stack[-1].settings:
                vals, ln = stack[-1].settings[key]
                stack[-1].settings[key] = (vals + _split(value), ln)
    return root


def _prefix(vals: list[str]) -> str | None:
    if len(vals) >= 2:
        return mask_to_prefix(vals[0], vals[1])
    if len(vals) == 1 and "/" in vals[0]:
        return vals[0]
    return None


def _token(f: DeviceFacts, members: list[str]) -> str:
    members = ["any" if m in ("all", "any", "ALL") else m for m in members]
    if not members or "any" in members:
        return "any"
    if len(members) == 1:
        return members[0]
    key = ", ".join(members)
    f.objects.setdefault(key, [f"group {m}" for m in members])
    return key


def parse_fortios(text: str, det: Detection) -> DeviceFacts:
    root = parse_tree(text)
    cfg = {c.name: c for c in root.children if c.kind == "config"}
    glob = cfg.get("system global") or FNode("config", "", 0)
    f = DeviceFacts(vendor="fortinet", os="FortiOS", version=det.version, role="firewall",
                    hostname=glob.get("hostname") or det.hostname or "unknown")

    # admins first: their trusted hosts restrict every management service
    trust: list[str] = []
    all_restricted = True
    remote_auth = False
    for e in (cfg.get("system admin") or FNode("", "", 0)).edits():
        hosts = [p for k in sorted(e.settings) if k.startswith("trusthost") and (p := _prefix(e.vals(k))) and p != "0.0.0.0/0"]
        trust += hosts
        all_restricted &= bool(hosts)
        enc = e.vals("password")
        hash_type: HashType = "sha256" if len(enc) > 1 and enc[1].startswith("SH2") else "sha1" if len(enc) > 1 and enc[1].startswith("AK1") else (
            "plaintext" if enc and enc[0] != "ENC" else "unknown")
        priv = 15 if e.get("accprofile") in ("super_admin", "prof_admin") else 1
        f.aaa.local_users.append(LocalUser(name=e.name, privilege=priv, hash_type=hash_type, line=e.line_of("password") if enc else e.line))
        remote_auth |= e.get("remote-auth") == "enable" or e.get("wildcard") == "enable"
    mgmt_source = ", ".join(dict.fromkeys(trust)) if trust and all_restricted else "any"

    zones: dict[str, str] = {}
    for z in (cfg.get("system zone") or FNode("", "", 0)).edits():
        for i in z.vals("interface"):
            zones[i] = z.name
    for e in (cfg.get("system interface") or FNode("", "", 0)).edits():
        it = Interface(name=e.name, description=e.get("alias") or e.get("description"), line=e.line,
                       shutdown=e.get("status") == "down", zone=zones.get(e.name, e.name))
        ip = e.vals("ip")
        if len(ip) >= 2 and ip[0] != "0.0.0.0":
            try:
                it.ipv4.append(str(ipaddress.IPv4Interface(f"{ip[0]}/{ip[1]}")))
            except ValueError:
                pass
        if e.get("type") == "vlan" and e.get("vlanid").isdigit():
            it.vlan = int(e.get("vlanid"))
        f.interfaces.append(it)
        if not it.shutdown:
            for svc in e.vals("allowaccess"):
                if svc in ("ssh", "https", "http", "telnet"):
                    f.management.access.append(MgmtAccess(service=svc, source=mgmt_source, interface=e.name, line=e.line_of("allowaccess")))  # type: ignore[arg-type]

    # objects
    for e in (cfg.get("firewall address") or FNode("", "", 0)).edits():
        if e.name == "all":
            continue
        if p := _prefix(e.vals("subnet")):
            f.objects[e.name] = [p]
        elif e.get("start-ip"):
            f.objects[e.name] = [f"{e.get('start-ip')}-{e.get('end-ip') or e.get('start-ip')}"]
        elif e.get("fqdn"):
            f.objects[e.name] = [e.get("fqdn")]
    for e in (cfg.get("firewall addrgrp") or FNode("", "", 0)).edits():
        f.objects[e.name] = [f"group {m}" for m in e.vals("member")]
    for e in (cfg.get("firewall vip") or FNode("", "", 0)).edits():
        mapped = (e.vals("mappedip") or [""])[0].split("-")[0]
        if mapped:
            f.objects[e.name] = [mapped]
            ext = e.get("extip") + (f":{e.get('extport')}" if e.get("portforward") == "enable" and e.get("extport") else "")
            f.nat.append(NatRule(kind="static", original=f"{e.name} ({mapped})", translated=ext, interface=e.get("extintf"), line=e.line))

    services = dict(SERVICES)
    for e in (cfg.get("firewall service custom") or FNode("", "", 0)).edits():
        entries = [("tcp", p.split(":")[0]) for p in e.vals("tcp-portrange")] + [("udp", p.split(":")[0]) for p in e.vals("udp-portrange")]
        if e.get("protocol") == "IP" and not entries:
            entries = [("ip", "")]
        if entries:
            services[e.name] = entries
    for e in (cfg.get("firewall service group") or FNode("", "", 0)).edits():
        services[e.name] = [x for m in e.vals("member") for x in services.get(m, [("ip", "")])]

    # policies: one entry per zone pair and service
    acl = Acl(name="firewall policy", kind="extended", line=(cfg.get("firewall policy") or FNode("", "", 0)).line)
    for e in (cfg.get("firewall policy") or FNode("", "", 0)).edits():
        action = "permit" if e.get("action") == "accept" else "deny"  # FortiOS default action is deny
        src, dst = _token(f, e.vals("srcaddr")), _token(f, e.vals("dstaddr"))
        svcs = [x for s in (e.vals("service") or ["ALL"]) for x in services.get(s, [("ip", "")])]
        for si in e.vals("srcintf") or ["any"]:
            for di in e.vals("dstintf") or ["any"]:
                for proto, port in dict.fromkeys(svcs):
                    acl.entries.append(AclEntry(
                        seq=e.name, name=e.get("name") or f"policy {e.name}", action=action, protocol=proto, source=src,
                        destination=dst, destination_port=port, log=e.get("logtraffic") == "all", inactive=e.get("status") == "disable",
                        from_zone=zones.get(si, si), to_zone=zones.get(di, di), line=e.line,
                        text=f"policy {e.name} {e.get('name')}".strip()))
    if acl.entries:
        f.acls.append(acl)
        f.acl_bindings.append(AclBinding(acl=acl.name, target="zone policies", direction="in", line=acl.line))

    for e in (cfg.get("router static") or FNode("", "", 0)).edits():
        prefix = _prefix(e.vals("dst")) or "0.0.0.0/0"
        gw, dev = e.get("gateway"), e.get("device")
        f.routes.append(Route(prefix=as_cidr(prefix), next_hop=f"{gw} ({dev})" if gw else dev, protocol="static",
                              metric=int(e.get("distance") or 10), line=e.line))
    for it in f.interfaces:
        for c in it.ipv4:
            if not it.shutdown:
                f.routes.append(Route(prefix=str(ipaddress.IPv4Interface(c).network), next_hop=it.name, protocol="connected", line=it.line))

    # authentication servers
    for section, proto in (("user tacacs+", "tacacs+"), ("user radius", "radius"), ("user ldap", "ldap")):
        for e in (cfg.get(section) or FNode("", "", 0)).edits():
            if e.get("server"):
                f.aaa.servers.append(AaaServer(protocol=proto, address=e.get("server"), name=e.name, line=e.line))  # type: ignore[arg-type]
    f.aaa.new_model = bool(f.aaa.servers) and remote_auth

    if glob.get("pre-login-banner") == "enable":
        f.aaa.banners.append(Banner(kind="login", text="Pre-login banner (replacement message)", line=glob.line_of("pre-login-banner")))
    timeout = int(glob.get("admintimeout") or 5)
    f.management.lines.append(MgmtLine(name="admin sessions", transport_input=["ssh"], transport_explicit=True, exec_timeout_minutes=timeout,
                                       line=glob.line_of("admintimeout"), exec_timeout_line=glob.line_of("admintimeout") if glob.get("admintimeout") else 0))
    f.management.ssh_version, f.management.ssh_version_line = "2", 0
    if glob.get("strong-crypto") == "disable" or glob.get("ssh-cbc-cipher") == "enable":
        key = "strong-crypto" if glob.get("strong-crypto") == "disable" else "ssh-cbc-cipher"
        f.management.ssh_ciphers, f.management.ssh_ciphers_line = ["3des-cbc and other cbc ciphers allowed"], glob.line_of(key)
    f.management.https_server = next((a.line for a in f.management.access if a.service == "https"), 0)
    f.management.http_server = next((a.line for a in f.management.access if a.service == "http"), 0)

    sl = cfg.get("log syslogd setting")
    f.logging.enabled = True
    if sl and sl.get("status") == "enable" and sl.get("server"):
        f.logging.hosts.append(LogHost(address=sl.get("server"), line=sl.line_of("server")))
    for name in ("log syslogd2 setting", "log syslogd3 setting", "log syslogd4 setting"):
        s2 = cfg.get(name)
        if s2 and s2.get("status") == "enable" and s2.get("server"):
            f.logging.hosts.append(LogHost(address=s2.get("server"), line=s2.line_of("server")))
    ntp = cfg.get("system ntp")
    if ntp and ntp.get("ntpsync", "enable") == "enable":
        if ntp.get("type", "fortiguard") == "fortiguard":
            f.logging.ntp_servers.append(NtpServer(address="FortiGuard NTP", line=ntp.line))
        servers = ntp.sub("ntpserver")
        for e in servers.edits() if servers else []:
            f.logging.ntp_servers.append(NtpServer(address=e.get("server"), key=e.get("key-id") or None, line=e.line_of("server")))
        f.logging.ntp_authenticate = ntp.get("authentication") == "enable"

    for e in (cfg.get("system snmp community") or FNode("", "", 0)).edits():
        hosts = e.sub("hosts")
        c = community(e.get("name"), "RO", "hosts list" if hosts and hosts.edits() else None, e.line_of("name"))
        f.snmp.communities.append(c)
    if (si := cfg.get("system snmp sysinfo")) is not None:
        f.snmp.location, f.snmp.contact = si.get("location"), si.get("contact-info")
    f.site = f.snmp.location

    for section, version in (("vpn ipsec phase1-interface", None), ("vpn ipsec phase1", None)):
        for e in (cfg.get(section) or FNode("", "", 0)).edits():
            props = e.vals("proposal")
            p = IkePolicy(version="ikev2" if e.get("ike-version") == "2" else "ikev1", name=e.name, line=e.line_of("proposal"),
                          encryption=[x.split("-")[0] for x in props], hash=[x.split("-", 1)[1] for x in props if "-" in x],
                          group=e.vals("dhgrp") or ["14", "5"])  # FortiOS default DH groups when unset
            f.crypto.ike_policies.append(p)
    for section in ("vpn ipsec phase2-interface", "vpn ipsec phase2"):
        for e in (cfg.get(section) or FNode("", "", 0)).edits():
            props = e.vals("proposal")
            if props:
                f.crypto.transform_sets.append(TransformSet(name=e.name, line=e.line_of("proposal"), transforms=[
                    t for x in props for t in (["esp-3des"] if x.startswith("3des") else ["esp-des"] if x.startswith("des-") else [f"esp-{x}"])]
                    + (["esp-md5-hmac"] if any(x.endswith("md5") for x in props) else [])))
    return f
