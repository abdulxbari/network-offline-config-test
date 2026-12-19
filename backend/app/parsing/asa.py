"""Parser for Cisco ASA (and ASA-syntax FTD exports)."""

import ipaddress

from .cisco_common import as_cidr, community, interface_cidr, is_ipv4, mask_to_prefix, parse_ace
from .detect import Detection
from .model import (
    AaaServer,
    Acl,
    AclBinding,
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
)
from .tree import Config, parse_tree


def parse_asa(text: str, det: Detection) -> DeviceFacts:
    cfg = parse_tree(text, asa=True, comment_prefixes=("!", ":"))
    f = DeviceFacts(vendor="cisco", os="ASA", version=det.version, hostname=det.hostname or "unknown", role="firewall")
    _interfaces(cfg, f)
    service_groups = _objects(cfg, f)
    _acls(cfg, f, service_groups)
    _nat(cfg, f)
    _routes(cfg, f)
    _management(cfg, f)
    _aaa(cfg, f)
    _logging(cfg, f)
    _snmp(cfg, f)
    _crypto(cfg, f)
    f.site = f.snmp.location
    return f


def _interfaces(cfg: Config, f: DeviceFacts) -> None:
    for node in cfg.find("interface "):
        it = Interface(name=node.text.split(maxsplit=1)[1], line=node.line)
        for c in node.children:
            w = c.words
            if w[0] == "nameif" and len(w) >= 2:
                it.nameif = w[1]
            elif w[0] == "security-level" and len(w) >= 2 and w[1].isdigit():
                it.security_level = int(w[1])
            elif w[:2] == ["ip", "address"] and len(w) >= 4 and is_ipv4(w[2]):
                it.ipv4.append(interface_cidr(w[2], w[3]))
            elif w == ["shutdown"]:
                it.shutdown = True
            elif w == ["management-only"]:
                it.management_only = True
            elif w[0] == "description":
                it.description = c.text.split(maxsplit=1)[1] if len(w) > 1 else ""
            elif w[0] == "vlan" and len(w) >= 2 and w[1].isdigit():
                it.vlan = int(w[1])
        it.zone = it.nameif
        f.interfaces.append(it)


def _objects(cfg: Config, f: DeviceFacts) -> set[str]:
    """Network and service objects. Returns the names of service groups (they can stand in for a port in ACEs)."""
    service_groups: set[str] = set()
    for node in cfg.roots:
        w = node.words
        if w[0] == "object" and len(w) >= 3 and w[1] in ("network", "service"):
            members = f.objects.setdefault(w[2], [])
            for c in node.children:
                cw = c.words
                if cw[0] == "host" and len(cw) >= 2:
                    members.append(cw[1])
                elif cw[0] == "subnet" and len(cw) >= 3:
                    members.append(mask_to_prefix(cw[1], cw[2]))
                elif cw[0] == "range" and len(cw) >= 3:
                    members.append(f"{cw[1]}-{cw[2]}")
                elif cw[0] == "fqdn" and len(cw) >= 2:
                    members.append(cw[-1])
                elif cw[0] == "service" and len(cw) >= 2:
                    members.append(" ".join(cw[1:]))
        elif w[0] == "object-group" and len(w) >= 3:
            members = f.objects.setdefault(w[2], [])
            if w[1] in ("service", "protocol", "icmp-type"):
                service_groups.add(w[2])
            for c in node.children:
                cw = c.words
                if cw[0] == "network-object" and len(cw) >= 3:
                    members.append(cw[2] if cw[1] in ("host", "object") else mask_to_prefix(cw[1], cw[2]))
                elif cw[0] == "port-object" and len(cw) >= 3 or cw[0] in ("service-object", "protocol-object", "icmp-object") and len(cw) >= 2:
                    members.append(" ".join(cw[1:]))
                elif cw[0] == "group-object" and len(cw) >= 2:
                    members.append(f"group {cw[1]}")
    return service_groups


def _acls(cfg: Config, f: DeviceFacts, service_groups: set[str]) -> None:
    by_name: dict[str, Acl] = {}
    for node in cfg.find("access-list "):
        w = node.words
        if len(w) < 4 or w[2] in ("remark", "webtype", "ethertype"):
            continue
        name = w[1]
        rest = w[2:]
        if rest[0] == "line" and len(rest) >= 3:
            rest = rest[2:]
        kind = "standard" if rest[0] == "standard" else "extended"
        if rest[0] in ("extended", "standard"):
            rest = rest[1:]
        acl = by_name.setdefault(name, Acl(name=name, kind=kind, line=node.line))
        ace = parse_ace(str(len(acl.entries) + 1), rest, wildcard=False, standard=kind == "standard",
                        service_groups=service_groups, line=node.line, text=node.text)
        if ace:
            acl.entries.append(ace)
    f.acls = list(by_name.values())

    for node in cfg.find("access-group "):
        w = node.words
        if len(w) >= 3 and w[2] == "global":
            f.acl_bindings.append(AclBinding(acl=w[1], target="global", direction="in", line=node.line))
        elif len(w) >= 5 and w[3] == "interface":
            f.acl_bindings.append(AclBinding(acl=w[1], target=w[4], direction="in" if w[2] == "in" else "out", line=node.line))
            for it in f.interfaces:
                if it.nameif == w[4]:
                    if w[2] == "in":
                        it.acl_in = w[1]
                    else:
                        it.acl_out = w[1]


def _nat(cfg: Config, f: DeviceFacts) -> None:
    # Object NAT: inside "object network X" blocks.
    for node in cfg.find("object network "):
        obj = node.words[2]
        for c in node.children_with("nat "):
            w = c.words
            if len(w) >= 4:
                kind = w[2]
                mapped = w[3]
                f.nat.append(NatRule(kind="pat" if mapped == "interface" else "static" if kind == "static" else "dynamic",
                                     original=f"{obj} ({', '.join(f.objects.get(obj, [])) or '?'})", translated=mapped,
                                     interface=w[1], line=c.line))
    # Twice NAT: "nat (inside,outside) [after-auto] source static|dynamic REAL MAPPED ..."
    for node in cfg.find("nat ("):
        w = node.words
        if "source" not in w:
            continue
        i = w.index("source")
        if len(w) < i + 4:
            continue
        kind, real, mapped = w[i + 1], w[i + 2], w[i + 3]
        f.nat.append(NatRule(kind="pat" if mapped == "interface" else "static" if kind == "static" else "dynamic",
                             original=real, translated=mapped, interface=w[1], line=node.line))


def _routes(cfg: Config, f: DeviceFacts) -> None:
    for it in f.interfaces:
        if it.shutdown:
            continue
        for cidr in it.ipv4:
            try:
                f.routes.append(Route(prefix=str(ipaddress.IPv4Interface(cidr).network), next_hop=it.nameif or it.name,
                                      protocol="connected", line=it.line))
            except ValueError:
                pass
    for node in cfg.find("route "):
        w = node.words
        if len(w) >= 5 and is_ipv4(w[2]):
            metric = int(w[5]) if len(w) >= 6 and w[5].isdigit() else 1
            f.routes.append(Route(prefix=as_cidr(mask_to_prefix(w[2], w[3])), next_hop=f"{w[4]} ({w[1]})",
                                  protocol="static", metric=metric, line=node.line))


def _management(cfg: Config, f: DeviceFacts) -> None:
    m = f.management
    timeouts: dict[str, tuple[float, int]] = {}
    for node in cfg.roots:
        w = node.words
        if w[0] in ("ssh", "http", "telnet") and len(w) >= 4 and is_ipv4(w[1]) and is_ipv4(w[2]):
            m.access.append(MgmtAccess(service="https" if w[0] == "http" else w[0], source=mask_to_prefix(w[1], w[2]) if w[1] != "0.0.0.0" else "any",
                                       interface=w[3], line=node.line))
        elif w[:3] == ["http", "server", "enable"]:
            m.https_server = node.line  # ASDM is HTTPS-only
        elif w[:2] == ["ssh", "version"] and len(w) >= 3:
            m.ssh_version, m.ssh_version_line = w[2], node.line
        elif w[:3] == ["ssh", "cipher", "encryption"] and len(w) >= 4:
            m.ssh_ciphers, m.ssh_ciphers_line = [" ".join(w[3:]).strip('"')], node.line
        elif w[0] in ("ssh", "telnet", "console") and len(w) >= 3 and w[1] == "timeout" and w[2].isdigit():
            timeouts[w[0]] = (float(w[2]), node.line)
    if any(a.service == "ssh" for a in m.access):
        t = timeouts.get("ssh", (5.0, 0))  # ASA default 5 minutes
        m.lines.append(MgmtLine(name="ssh", transport_input=["ssh"], transport_explicit=True, exec_timeout_minutes=t[0], line=t[1], exec_timeout_line=t[1]))
    if any(a.service == "telnet" for a in m.access):
        t = timeouts.get("telnet", (5.0, 0))
        m.lines.append(MgmtLine(name="telnet", transport_input=["telnet"], transport_explicit=True, exec_timeout_minutes=t[0], line=t[1], exec_timeout_line=t[1]))
    if "console" in timeouts:
        t = timeouts["console"]
        m.lines.append(MgmtLine(name="console", exec_timeout_minutes=t[0], line=t[1], exec_timeout_line=t[1]))


def _hash(w: list[str]) -> HashType:
    if "pbkdf2" in w:
        return "asa-pbkdf2"
    if "encrypted" in w or "nt-encrypted" in w:
        return "asa-md5"
    return "unknown"


def _aaa(cfg: Config, f: DeviceFacts) -> None:
    a = f.aaa
    groups: dict[str, str] = {}
    for node in cfg.roots:
        w = node.words
        if w[0] == "aaa-server" and len(w) >= 4 and w[2] == "protocol":
            groups[w[1]] = w[3]
        elif w[0] == "aaa-server" and len(w) >= 5 and w[3] == "host":
            proto = groups.get(w[1], "other")
            a.servers.append(AaaServer(protocol=proto if proto in ("tacacs+", "radius", "ldap") else "other",  # type: ignore[arg-type]
                                       address=w[4], name=w[1], line=node.line))
        elif w[:2] == ["aaa", "authentication"] and len(w) >= 5:
            a.login_methods.append(f"{w[2]}: {' '.join(w[4:])}")
            if any(g in groups for g in w[4:]):
                a.new_model, a.new_model_line = True, node.line
        elif w[0] == "username" and len(w) >= 3:
            priv = int(w[w.index("privilege") + 1]) if "privilege" in w and w.index("privilege") + 1 < len(w) else 2
            a.local_users.append(LocalUser(name=w[1], privilege=priv, hash_type=_hash(w) if "password" in w else "unknown", line=node.line))
        elif w[:2] == ["enable", "password"]:
            a.enable_hash, a.enable_line = _hash(w), node.line
    # ASA prints one banner line per command; join consecutive lines of the same kind.
    merged: list[Banner] = []
    for kind, text, line in cfg.banners:
        if merged and merged[-1].kind == kind:
            merged[-1].text += "\n" + text
        else:
            merged.append(Banner(kind=kind, text=text, line=line))
    a.banners = merged


def _logging(cfg: Config, f: DeviceFacts) -> None:
    lg = f.logging
    lg.enabled = bool(cfg.first("logging enable"))
    for node in cfg.find("logging "):
        w = node.words
        if w[1] == "host" and len(w) >= 4:
            lg.hosts.append(LogHost(address=w[3], interface=w[2], line=node.line))
        elif w[1] == "trap" and len(w) >= 3:
            lg.trap_level = w[2]
        elif w[1] == "buffered" and len(w) >= 3:
            lg.buffered = w[2]
        elif w[1] == "timestamp":
            lg.timestamps = True
    for node in cfg.find("ntp "):
        w = node.words
        if w[1] == "server" and len(w) >= 3:
            key = w[w.index("key") + 1] if "key" in w and w.index("key") + 1 < len(w) else None
            lg.ntp_servers.append(NtpServer(address=w[2], key=key, line=node.line))
        elif w[1] == "authenticate":
            lg.ntp_authenticate = True


def _snmp(cfg: Config, f: DeviceFacts) -> None:
    s = f.snmp
    for node in cfg.find("snmp-server "):
        w = node.words
        if w[1] == "community" and len(w) >= 3:
            c = community(w[2], "RO", None, node.line)  # ASA communities are read-only
            if set(w[2]) == {"*"}:
                c.display = "hidden (masked in export)"
            s.communities.append(c)
        elif w[1] == "host" and len(w) >= 4:
            s.hosts.append(w[3])
            if "community" in w:
                name = w[w.index("community") + 1] if w.index("community") + 1 < len(w) else ""
                if name and set(name) != {"*"} and not any(c.display == name for c in s.communities):
                    s.communities.append(community(name, "RO", None, node.line))
        elif w[1] == "group" and len(w) >= 5 and w[3] == "v3":
            lvl = w[4] if w[4] in ("noauth", "auth", "priv") else "unknown"
            s.v3_groups.append(SnmpV3(name=w[2], level=lvl, line=node.line))  # type: ignore[arg-type]
        elif w[1] == "user" and len(w) >= 4:
            level = "priv" if "priv" in w else "auth" if "auth" in w else "unknown"
            s.v3_users.append(SnmpV3(name=w[2], level=level, line=node.line))  # type: ignore[arg-type]
        elif w[1] == "location" and len(w) >= 3:
            s.location = node.text.split(maxsplit=2)[2]
        elif w[1] == "contact" and len(w) >= 3:
            s.contact = node.text.split(maxsplit=2)[2]


def _crypto(cfg: Config, f: DeviceFacts) -> None:
    for node in cfg.roots:
        w = node.words
        if w[0] == "crypto" and len(w) >= 4 and w[1] in ("ikev1", "ikev2") and w[2] == "policy":
            p = IkePolicy(version=w[1], name=w[3], line=node.line)  # type: ignore[arg-type]
            for c in node.children:
                cw = c.words
                if cw[0] == "encryption":
                    p.encryption += cw[1:]
                elif cw[0] in ("hash", "integrity", "prf"):
                    p.hash += cw[1:]
                elif cw[0] == "group":
                    p.group += cw[1:]
            f.crypto.ike_policies.append(p)
