"""Parser for Cisco IOS, IOS XE (including Catalyst 9800 wireless) and, partially, NX-OS."""

import ipaddress
import re

from .cisco_common import (
    as_cidr,
    community,
    interface_cidr,
    ios_hash_type,
    is_ipv4,
    mask_to_prefix,
    parse_ace,
    wildcard_to_prefix,
)
from .detect import Detection
from .model import (
    AaaServer,
    Acl,
    AclBinding,
    Banner,
    DeviceFacts,
    IkePolicy,
    Interface,
    LocalUser,
    LogHost,
    MgmtLine,
    NatRule,
    NtpServer,
    Route,
    SnmpV3,
    TransformSet,
    Wlan,
)
from .tree import Config, Node, parse_tree

STANDARD_NUMBERS = set(range(1, 100)) | set(range(1300, 2000))


def parse_ios(text: str, det: Detection) -> DeviceFacts:
    nxos = det.os == "NX-OS"
    cfg = parse_tree(text)
    f = DeviceFacts(vendor="cisco", os=det.os or "IOS", version=det.version, hostname=det.hostname or "unknown", role="router")
    if nxos:
        f.warnings.append("NX-OS support is partial: interfaces, ACLs, routes, AAA, logging and SNMP are read; "
                          "VPC, VDC and policy maps are not yet analysed.")

    _interfaces(cfg, f, nxos)
    _acls(cfg, f, nxos)
    _nat(cfg, f)
    _routes(cfg, f)
    _management(cfg, f, nxos)
    _aaa(cfg, f, nxos)
    _logging(cfg, f)
    _snmp(cfg, f, nxos)
    _crypto(cfg, f)
    _wlans(cfg, f)
    _role(cfg, f, nxos)
    f.site = f.snmp.location
    return f


# ---------------------------------------------------------------- interfaces
def _interfaces(cfg: Config, f: DeviceFacts, nxos: bool) -> None:
    for node in cfg.find("interface "):
        name = node.text.split(maxsplit=1)[1]
        it = Interface(name=name, line=node.line)
        m = re.match(r"(?i)vlan(\d+)$", name)
        if m:
            it.vlan = int(m.group(1))
        for c in node.children:
            w = c.words
            if w[0] == "description":
                it.description = c.text.split(maxsplit=1)[1] if len(w) > 1 else ""
            elif w[:2] == ["ip", "address"] and len(w) >= 3:
                if "/" in w[2]:
                    it.ipv4.append(w[2])
                elif len(w) >= 4 and is_ipv4(w[2]):
                    it.ipv4.append(interface_cidr(w[2], w[3]))
            elif w == ["shutdown"]:
                it.shutdown = True
            elif w[:2] == ["ip", "access-group"] and len(w) >= 4:
                if w[3] == "in":
                    it.acl_in = w[2]
                else:
                    it.acl_out = w[2]
                f.acl_bindings.append(AclBinding(acl=w[2], target=name, direction="in" if w[3] == "in" else "out", line=c.line))
            elif w[:2] == ["zone-member", "security"] and len(w) >= 3:
                it.zone = w[2]
            elif w[:2] in (["vrf", "forwarding"], ["vrf", "member"], ["ip", "vrf"]) and len(w) >= 3:
                it.zone = it.zone or f"vrf {w[-1]}"
            elif w[:3] == ["switchport", "access", "vlan"] and len(w) >= 4 and w[3].isdigit():
                it.vlan = int(w[3])
            elif w[:2] == ["switchport", "mode"] and len(w) >= 3:
                it.switchport_mode = w[2]
            elif w == ["switchport"] and not it.switchport_mode:
                it.switchport_mode = "access"
            elif w == ["no", "switchport"]:
                it.switchport_mode = "routed"
        if nxos and name.lower().startswith("mgmt"):
            it.management_only = True
        f.interfaces.append(it)


# ---------------------------------------------------------------- ACLs
def _acls(cfg: Config, f: DeviceFacts, nxos: bool) -> None:
    by_name: dict[str, Acl] = {}

    for node in cfg.roots:
        w = node.words
        # ip access-list standard|extended NAME   /   NX-OS: ip access-list NAME
        if w[:2] == ["ip", "access-list"] and len(w) >= 3:
            if w[2] in ("standard", "extended") and len(w) >= 4:
                kind, name = w[2], w[3]
            elif w[2] in ("logging", "log-update", "role-based", "resequence"):
                continue
            else:
                kind, name = "extended", w[2]
            acl = by_name.setdefault(name, Acl(name=name, kind=kind, line=node.line))
            auto = 0
            for c in node.children:
                cw = c.words
                if cw[0] in ("remark", "statistics"):
                    continue
                if cw[0].isdigit():
                    seq, rest = cw[0], cw[1:]
                else:
                    auto += 10
                    seq, rest = str(auto), cw
                ace = parse_ace(seq, rest, wildcard=not nxos, standard=kind == "standard", line=c.line, text=c.text)
                if ace:
                    acl.entries.append(ace)
        # access-list 101 permit ...   (numbered)
        elif w[0] == "access-list" and len(w) >= 3 and w[1].isdigit() and w[2] in ("permit", "deny"):
            num = int(w[1])
            acl = by_name.setdefault(w[1], Acl(name=w[1], kind="standard" if num in STANDARD_NUMBERS else "extended", line=node.line))
            seq = str((len(acl.entries) + 1) * 10)
            ace = parse_ace(seq, w[2:], wildcard=True, standard=acl.kind == "standard", line=node.line, text=node.text)
            if ace:
                acl.entries.append(ace)
    f.acls = list(by_name.values())


# ---------------------------------------------------------------- NAT
def _nat(cfg: Config, f: DeviceFacts) -> None:
    for node in cfg.find("ip nat "):
        w = node.words
        if len(w) < 5 or w[2] not in ("inside", "outside") or w[3] != "source":
            continue
        if w[4] == "static":
            rest = w[5:]
            proto = ""
            if rest and rest[0] in ("tcp", "udp"):
                proto, rest = rest[0] + " ", rest[1:]
            if proto and len(rest) >= 4:  # tcp|udp local lport global gport
                orig, trans = f"{proto}{rest[0]}:{rest[1]}", f"{rest[2]}:{rest[3]}"
            elif len(rest) >= 2:
                orig, trans = f"{proto}{rest[0]}", rest[1]
            else:
                continue
            f.nat.append(NatRule(kind="static", original=orig.strip(), translated=trans, interface=w[2], line=node.line))
        elif w[4] == "list" and len(w) >= 7:
            acl = w[5]
            overload = "overload" in w
            if w[6] == "interface" and len(w) >= 8:
                trans, iface = f"interface {w[7]}", w[7]
            elif w[6] == "pool" and len(w) >= 8:
                trans, iface = f"pool {w[7]}", ""
            else:
                continue
            f.nat.append(NatRule(kind="pat" if overload else "dynamic", original=f"ACL {acl}", translated=trans, interface=iface, line=node.line))


# ---------------------------------------------------------------- routing
def _routes(cfg: Config, f: DeviceFacts) -> None:
    for it in f.interfaces:
        if it.shutdown:
            continue
        for cidr in it.ipv4:
            try:
                prefix = str(ipaddress.IPv4Interface(cidr).network)
            except ValueError:
                continue
            f.routes.append(Route(prefix=prefix, next_hop=it.name, protocol="connected", line=it.line))

    for node in cfg.find("ip route "):
        w = node.words[2:]
        if w and w[0] == "vrf" and len(w) > 2:
            w = w[2:]
        if not w:
            continue
        if "/" in w[0]:
            prefix, rest = w[0], w[1:]
        elif len(w) >= 2:
            prefix, rest = mask_to_prefix(w[0], w[1]), w[2:]
        else:
            continue
        prefix = as_cidr(prefix)
        hop = next((x for x in rest if is_ipv4(x)), rest[0] if rest else "")
        ad = next((int(x) for x in rest if x.isdigit()), 1)
        f.routes.append(Route(prefix=prefix, next_hop=hop, protocol="static", metric=ad, line=node.line))

    for node in cfg.find("ip default-gateway "):
        f.routes.append(Route(prefix="0.0.0.0/0", next_hop=node.words[2], protocol="static", metric=1, line=node.line))

    for node in cfg.roots:
        w = node.words
        if w[0] != "router" or len(w) < 2:
            continue
        proto = {"ospf": "ospf", "bgp": "bgp", "eigrp": "eigrp", "rip": "rip", "isis": "isis"}.get(w[1])
        if not proto:
            continue
        for c in _walk(node):
            cw = c.words
            if cw[0] != "network" or len(cw) < 2:
                continue
            if proto == "ospf" and len(cw) >= 5 and cw[3] == "area":
                f.routes.append(Route(prefix=as_cidr(wildcard_to_prefix(cw[1], cw[2])), next_hop=f"area {cw[4]}", protocol="ospf", line=c.line))
            elif proto == "bgp":
                prefix = mask_to_prefix(cw[1], cw[3]) if len(cw) >= 4 and cw[2] == "mask" else cw[1]
                f.routes.append(Route(prefix=as_cidr(prefix), next_hop=f"AS {w[2] if len(w) > 2 else '?'} (advertised)", protocol="bgp", line=c.line))
            elif proto in ("eigrp", "rip"):
                prefix = wildcard_to_prefix(cw[1], cw[2]) if len(cw) >= 3 else cw[1]
                f.routes.append(Route(prefix=as_cidr(prefix), next_hop="advertised", protocol=proto, line=c.line))


def _walk(node: Node):
    for c in node.children:
        yield c
        yield from _walk(c)


# ---------------------------------------------------------------- management plane
def _management(cfg: Config, f: DeviceFacts, nxos: bool) -> None:
    m = f.management
    for node in cfg.find("line "):
        name = node.text.split(maxsplit=1)[1]
        ml = MgmtLine(name=name, line=node.line)
        for c in node.children:
            w = c.words
            if w[:2] == ["transport", "input"]:
                ml.transport_input = w[2:]
                ml.transport_line = c.line
                ml.transport_explicit = True
            elif w[0] == "access-class" and len(w) >= 3 or w[:2] == ["ip", "access-class"] and len(w) >= 4:
                acl = w[1] if w[0] == "access-class" else w[2]
                direction = w[-1]
                if direction == "in":
                    ml.access_class = acl
                    ml.access_class_line = c.line
                f.acl_bindings.append(AclBinding(acl=acl, target=f"line {name}", direction="in" if direction == "in" else "out", line=c.line))
            elif w[0] == "exec-timeout" and len(w) >= 2 and w[1].isdigit():
                ml.exec_timeout_minutes = int(w[1]) + (int(w[2]) / 60 if len(w) > 2 and w[2].isdigit() else 0)
                ml.exec_timeout_line = c.line
            elif w[0] == "login":
                ml.login = " ".join(w[1:]) or "line password"
            elif w == ["no", "login"]:
                ml.login = "none"
        if nxos and not ml.transport_explicit:
            ml.transport_input, ml.transport_explicit = ["ssh"], True  # NX-OS has no telnet unless "feature telnet"
        m.lines.append(ml)
    if nxos and cfg.first("feature telnet"):
        for ml in m.lines:
            ml.transport_input = ["ssh", "telnet"]

    for node in cfg.roots:
        w = node.words
        if w[:3] == ["ip", "http", "server"]:
            m.http_server = node.line
        elif w[:3] == ["ip", "http", "secure-server"]:
            m.https_server = node.line
        elif w[:3] == ["ip", "ssh", "version"] and len(w) >= 4:
            m.ssh_version, m.ssh_version_line = w[3], node.line
        elif w[:5] == ["ip", "ssh", "server", "algorithm", "encryption"]:
            m.ssh_ciphers, m.ssh_ciphers_line = w[5:], node.line
        elif nxos and w[:2] == ["feature", "nxapi"]:
            m.https_server = node.line


# ---------------------------------------------------------------- AAA and accounts
def _aaa(cfg: Config, f: DeviceFacts, nxos: bool) -> None:
    a = f.aaa
    if nxos:
        a.new_model = True  # NX-OS always uses AAA
    for node in cfg.roots:
        w = node.words
        if w[:2] == ["aaa", "new-model"]:
            a.new_model, a.new_model_line = True, node.line
        elif w[:3] == ["no", "aaa", "new-model"]:
            a.new_model, a.new_model_line = False, node.line
        elif w[:3] == ["aaa", "authentication", "login"] and len(w) >= 5:
            a.login_methods.append(f"{w[3]}: {' '.join(w[4:])}")
        elif w[0] in ("tacacs", "radius") and len(w) >= 3 and w[1] == "server":
            proto = "tacacs+" if w[0] == "tacacs" else "radius"
            for c in node.children:
                cw = c.words
                if cw[0] == "address" and len(cw) >= 3:
                    a.servers.append(AaaServer(protocol=proto, address=cw[2], name=w[2], line=c.line))
        elif w[0] in ("tacacs-server", "radius-server") and len(w) >= 3 and w[1] == "host":
            a.servers.append(AaaServer(protocol="tacacs+" if w[0].startswith("tacacs") else "radius", address=w[2], line=node.line))
        elif w[0] == "username" and len(w) >= 3:
            a.local_users.append(_user(w, node.line, nxos))
        elif w[0] == "enable" and len(w) >= 3 and w[1] in ("secret", "password"):
            t = w[2] if w[2].isdigit() and len(w) >= 4 else None
            if w[2] == "algorithm-type" and len(w) >= 4:
                a.enable_hash = {"scrypt": "scrypt", "sha256": "pbkdf2", "md5": "md5"}.get(w[3], "unknown")
            else:
                a.enable_hash = ios_hash_type(w[1], t)
            a.enable_line = node.line
        elif w[:2] == ["service", "password-encryption"]:
            a.password_encryption = True
    a.banners = [Banner(kind=k, text=t, line=ln) for k, t, ln in cfg.banners]


def _user(w: list[str], line: int, nxos: bool) -> LocalUser:
    name = w[1]
    priv = None
    if "privilege" in w:
        i = w.index("privilege")
        priv = int(w[i + 1]) if i + 1 < len(w) and w[i + 1].isdigit() else None
    if "role" in w and nxos:
        role = w[w.index("role") + 1] if w.index("role") + 1 < len(w) else ""
        priv = 15 if role == "network-admin" else priv
    hash_type = "unknown"
    for kind in ("secret", "password"):
        if kind in w:
            i = w.index(kind)
            t = w[i + 1] if i + 1 < len(w) and w[i + 1].isdigit() and i + 2 < len(w) else None
            if nxos and kind == "password":
                hash_type = "sha256" if t == "5" else "plaintext" if t in (None, "0") else "unknown"
            else:
                hash_type = ios_hash_type(kind, t)
            if "algorithm-type" in w:
                alg = w[w.index("algorithm-type") + 1]
                hash_type = {"scrypt": "scrypt", "sha256": "pbkdf2", "md5": "md5"}.get(alg, hash_type)
            break
    return LocalUser(name=name, privilege=priv, hash_type=hash_type, line=line)  # type: ignore[arg-type]


# ---------------------------------------------------------------- logging and time
def _logging(cfg: Config, f: DeviceFacts) -> None:
    lg = f.logging
    for node in cfg.roots:
        w = node.words
        if w[0] == "logging" and len(w) >= 2:
            if w[1] == "host" and len(w) >= 3:
                addr = w[3] if w[2] in ("ipv4", "ipv6", "vrf") and len(w) >= 4 else w[2]
                if w[2] == "vrf" and len(w) >= 5:
                    addr = w[4]
                lg.hosts.append(LogHost(address=addr, line=node.line))
            elif w[1] == "server" and len(w) >= 3:
                lg.hosts.append(LogHost(address=w[2], line=node.line))
            elif is_ipv4(w[1]):
                lg.hosts.append(LogHost(address=w[1], line=node.line))
            elif w[1] == "trap" and len(w) >= 3:
                lg.trap_level = w[2]
            elif w[1] == "buffered":
                lg.buffered = " ".join(w[2:]) or "default"
        elif w[:3] == ["no", "logging", "on"]:
            lg.enabled = False
        elif w[:3] == ["service", "timestamps", "log"]:
            lg.timestamps = True
        elif w[:2] == ["ntp", "server"] and len(w) >= 3:
            rest = w[2:]
            if rest[0] == "vrf" and len(rest) >= 3:
                rest = rest[2:]
            key = rest[rest.index("key") + 1] if "key" in rest and rest.index("key") + 1 < len(rest) else None
            lg.ntp_servers.append(NtpServer(address=rest[0], key=key, line=node.line))
        elif w[:2] == ["ntp", "authenticate"]:
            lg.ntp_authenticate = True


# ---------------------------------------------------------------- SNMP
def _snmp(cfg: Config, f: DeviceFacts, nxos: bool) -> None:
    s = f.snmp
    for node in cfg.find("snmp-server "):
        w = node.words
        if w[1] == "community" and len(w) >= 3:
            rest = w[3:]
            if rest[:1] == ["view"] and len(rest) >= 2:
                rest = rest[2:]
            if nxos:
                access = "RW" if "network-admin" in rest else "RO"
                acl = rest[rest.index("use-acl") + 1] if "use-acl" in rest and rest.index("use-acl") + 1 < len(rest) else None
            else:
                access = rest[0] if rest and rest[0].upper() in ("RO", "RW") else "RO"
                tail = rest[1:] if rest and rest[0].upper() in ("RO", "RW") else rest
                acl = tail[0] if tail and tail[0] not in ("ipv6",) else None
            s.communities.append(community(w[2], access, acl, node.line))
        elif w[1] == "group" and len(w) >= 4:
            lvl = w[4] if len(w) >= 5 and w[3] == "v3" else "unknown"
            s.v3_groups.append(SnmpV3(name=w[2], level=lvl if lvl in ("noauth", "auth", "priv") else "unknown", line=node.line))
        elif w[1] == "user" and len(w) >= 3:
            level = "priv" if "priv" in w else "auth" if "auth" in w else "unknown"
            s.v3_users.append(SnmpV3(name=w[2], level=level, line=node.line))  # type: ignore[arg-type]
        elif w[1] == "host" and len(w) >= 3:
            s.hosts.append(w[2])
        elif w[1] == "location":
            s.location = node.text.split(maxsplit=2)[2] if len(w) > 2 else ""
        elif w[1] == "contact":
            s.contact = node.text.split(maxsplit=2)[2] if len(w) > 2 else ""
    # A v3 user inherits its group's security level when the user line doesn't say.
    levels = {g.name: g.level for g in s.v3_groups}
    for u in s.v3_users:
        if u.level == "unknown":
            node = next((n for n in cfg.find("snmp-server user ") if n.line == u.line), None)
            if node and len(node.words) >= 4:
                u.level = levels.get(node.words[3], "unknown")  # type: ignore[assignment]


# ---------------------------------------------------------------- crypto
def _crypto(cfg: Config, f: DeviceFacts) -> None:
    for node in cfg.roots:
        w = node.words
        if w[:3] == ["crypto", "isakmp", "policy"] and len(w) >= 4:
            p = IkePolicy(version="ikev1", name=w[3], line=node.line)
            for c in node.children:
                cw = c.words
                if cw[0] in ("encryption", "encr") and len(cw) >= 2:
                    p.encryption.append(" ".join(cw[1:]))
                elif cw[0] == "hash" and len(cw) >= 2:
                    p.hash.append(cw[1])
                elif cw[0] == "group" and len(cw) >= 2:
                    p.group.append(cw[1])
            if not p.hash:
                p.hash = ["sha"]  # IOS default
            if not p.group:
                p.group = ["1"]  # IOS default
            if not p.encryption:
                p.encryption = ["des"]  # IOS default
            f.crypto.ike_policies.append(p)
        elif w[:3] == ["crypto", "ikev2", "proposal"] and len(w) >= 4:
            p = IkePolicy(version="ikev2", name=w[3], line=node.line)
            for c in node.children:
                cw = c.words
                if cw[0] == "encryption":
                    p.encryption += cw[1:]
                elif cw[0] in ("integrity", "prf"):
                    p.hash += cw[1:]
                elif cw[0] == "group":
                    p.group += cw[1:]
            f.crypto.ike_policies.append(p)
        elif w[:3] == ["crypto", "ipsec", "transform-set"] and len(w) >= 5:
            f.crypto.transform_sets.append(TransformSet(name=w[3], transforms=w[4:], line=node.line))


# ---------------------------------------------------------------- wireless (Catalyst 9800)
def _wlans(cfg: Config, f: DeviceFacts) -> None:
    for node in cfg.find("wlan "):
        w = node.words
        if len(w) < 4:
            continue
        wpa, psk, dot1x, wpa3, webauth, enabled = True, False, True, False, False, True
        for c in node.children:
            t = c.text
            if t == "no security wpa":
                wpa = False
            elif t.startswith("security wpa akm psk"):
                psk = True
            elif t == "no security wpa akm dot1x":
                dot1x = False
            elif t.startswith("security wpa akm dot1x"):
                dot1x = True
            elif t.startswith("security wpa wpa3"):
                wpa3 = True
            elif t.startswith("security web-auth"):
                webauth = True
            elif t == "shutdown":
                enabled = False
        sec: list[str] = []
        if not wpa:
            sec.append("open")
        else:
            gen = "wpa3" if wpa3 else "wpa2"
            if psk:
                sec.append(f"{gen}-psk")
            if dot1x and not psk:
                sec.append(f"{gen}-enterprise")
        if webauth:
            sec.append("web-auth")
        f.wlans.append(Wlan(name=w[1], ssid=w[3], security=sec, enabled=enabled, line=node.line))


# ---------------------------------------------------------------- role
def _role(cfg: Config, f: DeviceFacts, nxos: bool) -> None:
    switchports = sum(1 for i in f.interfaces if i.switchport_mode in ("access", "trunk"))
    if f.wlans or cfg.first("wireless management interface"):
        f.role = "wireless"
    elif nxos or switchports >= 3:
        f.role = "switch"
    else:
        f.role = "router"
