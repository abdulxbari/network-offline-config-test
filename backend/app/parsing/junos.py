"""Parser for Juniper Junos OS (SRX firewalls, MX/EX/QFX), in `display set` or hierarchical format."""

import ipaddress
import re
import shlex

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

APPLICATIONS: dict[str, tuple[str, str]] = {
    "any": ("ip", ""), "junos-http": ("tcp", "80"), "junos-https": ("tcp", "443"), "junos-ssh": ("tcp", "22"),
    "junos-telnet": ("tcp", "23"), "junos-ftp": ("tcp", "21"), "junos-smtp": ("tcp", "25"), "junos-dns-udp": ("udp", "53"),
    "junos-dns-tcp": ("tcp", "53"), "junos-ntp": ("udp", "123"), "junos-rdp": ("tcp", "3389"), "junos-ms-rpc": ("tcp", "135"),
    "junos-smb": ("tcp", "445"), "junos-cifs": ("tcp", "445"), "junos-snmp-agentx": ("udp", "161"), "junos-ldap": ("tcp", "389"),
    "junos-mysql": ("tcp", "3306"), "junos-ms-sql": ("tcp", "1433"), "junos-icmp-all": ("icmp", ""), "junos-icmp-ping": ("icmp", ""),
    "junos-ike": ("udp", "500"), "junos-syslog": ("udp", "514"), "junos-vnc": ("tcp", "5900"), "junos-pop3": ("tcp", "110"),
    "junos-imap": ("tcp", "143"),
}
MGMT_SERVICES = {"ssh": "ssh", "telnet": "telnet", "http": "http", "https": "https"}

Line = tuple[list[str], int]


def _words(s: str) -> list[str]:
    try:
        return shlex.split(s)
    except ValueError:
        return s.replace('"', "").split()


def to_set_lines(text: str) -> list[Line]:
    """Both formats -> [(words after 'set', line number)]. Hierarchical leaves keep their own line numbers."""
    lines = text.splitlines()
    if any(line.startswith("set ") for line in lines[:400]):
        out = []
        for n, raw in enumerate(lines, 1):
            if raw.startswith("set "):
                out.append((_words(raw[4:]), n))
        return out
    out, path = [], []
    for n, raw in enumerate(lines, 1):
        s = re.sub(r"\s*##.*$", "", raw).strip()
        if not s or s.startswith(("#", "/*", "*")):
            continue
        if s.startswith("inactive:"):
            s = s[len("inactive:"):].strip()  # inactive statements are kept but noted below
        if s == "}":
            if path:
                path.pop()
            continue
        if s.endswith("{"):
            path.append(_words(s[:-1].strip()))
            continue
        if s.endswith(";"):
            leaf = s[:-1].strip()
            if leaf.startswith("[") or "[" not in leaf:
                out.append(([w for p in path for w in p] + _words(leaf), n))
            else:
                head, _, rest = leaf.partition("[")
                out.append(([w for p in path for w in p] + _words(head) + ["[" + rest.strip().rstrip("]").strip() + "]"], n))
    return out


def _hash(h: str) -> HashType:
    return {"$1$": "md5", "$5$": "sha256", "$6$": "sha512"}.get(h[:3], "unknown")  # type: ignore[return-value]


def expand_groups(sets: list[Line]) -> tuple[list[Line], list[str]]:
    """Apply top-level 'apply-groups': statements under 'groups <name>' are added after the main configuration
    (main statements win, as on the device). Wildcard group statements (<*>) can't be resolved and are reported."""
    groups: dict[str, list[Line]] = {}
    applied: list[str] = []
    main: list[Line] = []
    nested_apply = False
    for w, n in sets:
        if w[:1] == ["groups"] and len(w) >= 3:
            groups.setdefault(w[1], []).append((w[2:], n))
        elif w[:1] == ["apply-groups"]:
            applied.extend(x for x in w[1:] if x not in ("[", "]"))
        else:
            if "apply-groups" in w:
                nested_apply = True
            main.append((w, n))
    warnings = []
    wildcard = False
    for g in applied:
        for w, n in groups.get(g, []):
            if any("<" in x for x in w):
                wildcard = True
                continue
            main.append((w, n))
    if wildcard:
        warnings.append("Some apply-groups statements use wildcards (<*>) and were not applied.")
    if nested_apply:
        warnings.append("apply-groups below the top level were not applied.")
    return main, warnings


def parse_junos(text: str, det: Detection) -> DeviceFacts:
    sets, group_warnings = expand_groups(to_set_lines(text))

    def find(*prefix: str) -> list[Line]:
        k = len(prefix)
        return [(w, n) for w, n in sets if w[:k] == list(prefix)]

    def first(*prefix: str) -> tuple[str, int]:
        hit = find(*prefix)
        return (hit[0][0][len(prefix)] if len(hit[0][0]) > len(prefix) else "", hit[0][1]) if hit else ("", 0)

    host, _ = first("system", "host-name")
    f = DeviceFacts(vendor="juniper", os="Junos OS", version=det.version or first("version")[0], hostname=host or det.hostname or "unknown",
                    role="router")
    f.warnings.extend(group_warnings)
    is_srx = bool(find("security", "zones")) or bool(find("security", "policies"))
    if is_srx:
        f.role = "firewall"
    elif sum(1 for w, _ in find("interfaces") if "ethernet-switching" in w) >= 3:
        f.role = "switch"

    # interfaces (logical units carry the addresses)
    ifs: dict[str, Interface] = {}
    for w, n in find("interfaces"):
        if len(w) < 2:
            continue
        phys = w[1]
        if len(w) >= 4 and w[2] == "unit":
            name = f"{phys}.{w[3]}"
            it = ifs.setdefault(name, Interface(name=name, line=n))
            rest = w[4:]
            if rest[:3] == ["family", "inet", "address"] and len(rest) >= 4:
                it.ipv4.append(rest[3])
            elif rest[:4] == ["family", "inet", "filter", "input"] and len(rest) >= 5:
                it.acl_in = rest[4]
            elif rest[:1] == ["description"] and len(rest) >= 2:
                it.description = rest[1]
        elif len(w) >= 3 and w[2] == "description":
            for it in ifs.values():
                if it.name.startswith(phys + ".") and not it.description:
                    it.description = w[3] if len(w) > 3 else ""
        elif len(w) >= 3 and w[2] == "disable":
            for it in ifs.values():
                if it.name.startswith(phys + "."):
                    it.shutdown = True
    for w, n in find("security", "zones", "security-zone"):
        if len(w) >= 6 and w[4] == "interfaces" and w[5] in ifs:
            ifs[w[5]].zone = w[3]
        elif len(w) >= 6 and w[4] == "interfaces":
            ifs[w[5]] = Interface(name=w[5], zone=w[3], line=n)
    f.interfaces = list(ifs.values())

    # objects
    for w, n in find("security", "address-book") + [(x[:1] + x[2:], n) for x, n in find("security", "zones", "security-zone")
                                                     if len(x) > 4 and x[4] == "address-book"]:
        if "address" in w and len(w) >= w.index("address") + 3 and w[w.index("address") - 1] != "address-set":
            i = w.index("address")
            f.objects[w[i + 1]] = [w[i + 2]]
        if "address-set" in w:
            i = w.index("address-set")
            if len(w) >= i + 4 and w[i + 2] == "address":
                f.objects.setdefault(w[i + 1], []).append(f"group {w[i + 3]}")
    apps = dict(APPLICATIONS)
    custom: dict[str, dict[str, str]] = {}
    for w, _ in find("applications", "application"):
        if len(w) >= 5:
            custom.setdefault(w[2], {})[w[3]] = w[4]
    for name, attrs in custom.items():
        apps[name] = (attrs.get("protocol", "tcp"), attrs.get("destination-port", ""))

    # security policies
    pols: dict[tuple[str, str, str], dict] = {}
    for w, n in find("security", "policies", "from-zone"):
        if len(w) < 8 or w[4] != "to-zone" or w[6] != "policy":
            continue
        key = (w[3], w[5], w[7])
        p = pols.setdefault(key, {"src": [], "dst": [], "app": [], "action": "deny", "log": False, "line": n})
        rest = w[8:]
        if rest[:2] == ["match", "source-address"]:
            p["src"] += rest[2:]
        elif rest[:2] == ["match", "destination-address"]:
            p["dst"] += rest[2:]
        elif rest[:2] == ["match", "application"]:
            p["app"] += [a for x in rest[2:] for a in x.strip("[]").split()]
        elif rest[:1] == ["then"] and len(rest) >= 2:
            if rest[1] == "permit":
                p["action"] = "permit"
            elif rest[1] in ("deny", "reject"):
                p["action"] = "deny"
            elif rest[1] == "log":
                p["log"] = True
    acl = Acl(name="security policies", kind="extended", line=min((p["line"] for p in pols.values()), default=0))

    def token(members: list[str]) -> str:
        members = [m for x in members for m in x.strip("[]").split()]
        if not members or "any" in members or "any-ipv4" in members:
            return "any"
        if len(members) == 1:
            return members[0]
        key = ", ".join(members)
        f.objects.setdefault(key, [f"group {m}" for m in members])
        return key

    for i, ((fz, tz, name), p) in enumerate(pols.items(), 1):
        for app in dict.fromkeys(p["app"] or ["any"]):
            proto, port = apps.get(app, ("tcp", ""))
            acl.entries.append(AclEntry(seq=str(i), name=name, action=p["action"], protocol=proto, source=token(p["src"]),
                                        destination=token(p["dst"]), destination_port=port, log=p["log"], from_zone=fz, to_zone=tz,
                                        line=p["line"], text=f"from-zone {fz} to-zone {tz} policy {name}"))
    if acl.entries:
        f.acls.append(acl)
        f.acl_bindings.append(AclBinding(acl=acl.name, target="zone policies", direction="in", line=acl.line))

    # NAT (static): publish internal hosts
    rules: dict[tuple[str, str], dict] = {}
    for w, n in find("security", "nat", "static", "rule-set"):
        # security nat static rule-set RS rule R match destination-address X / then static-nat prefix Y
        if len(w) >= 8 and w[5] == "rule":
            r = rules.setdefault((w[4], w[6]), {"line": n})
            rest = w[7:]
            if rest[:2] == ["match", "destination-address"] and len(rest) >= 3:
                r["public"] = rest[2].split("/")[0]
            elif rest[:3] == ["then", "static-nat", "prefix"] and len(rest) >= 4:
                r["inside"] = rest[3]
    for r in rules.values():
        if "public" in r and "inside" in r:
            obj = next((k for k, v in f.objects.items() if v == [r["inside"]] or v == [r["inside"].split("/")[0]]), None)
            inside = r["inside"].removesuffix("/32")
            f.nat.append(NatRule(kind="static", original=f"{obj} ({inside})" if obj else inside, translated=r["public"], line=r["line"]))

    for w, n in find("routing-options", "static", "route"):
        if len(w) >= 6 and w[4] == "next-hop":
            f.routes.append(Route(prefix=as_cidr(w[3]), next_hop=w[5], protocol="static", line=n))
    for it in f.interfaces:
        for c in it.ipv4:
            try:
                if not it.shutdown and not it.name.startswith("lo"):
                    f.routes.append(Route(prefix=str(ipaddress.IPv4Interface(c).network), next_hop=it.name, protocol="connected", line=it.line))
            except ValueError:
                pass

    # accounts and authentication
    classes: dict[str, float] = {}
    for w, _ in find("system", "login", "class"):
        if len(w) >= 6 and w[4] == "idle-timeout" and w[5].isdigit():
            classes[w[3]] = float(w[5])
    user_class: dict[str, str] = {}
    for w, n in find("system", "login", "user"):
        if len(w) >= 6 and w[4] == "class":
            user_class[w[3]] = w[5]
        if len(w) >= 7 and w[4:6] == ["authentication", "encrypted-password"]:
            f.aaa.local_users.append(LocalUser(name=w[3], hash_type=_hash(w[6]), line=n))
    for u in f.aaa.local_users:
        u.privilege = 15 if user_class.get(u.name) == "super-user" or user_class.get(u.name) in classes else 1
    root_hash, root_line = first("system", "root-authentication", "encrypted-password")
    if root_hash:
        f.aaa.local_users.insert(0, LocalUser(name="root", privilege=15, hash_type=_hash(root_hash), line=root_line))
    for proto, key in (("tacacs+", "tacplus-server"), ("radius", "radius-server")):
        for w, n in find("system", key):
            if len(w) >= 3 and not any(s.address == w[2] for s in f.aaa.servers):
                f.aaa.servers.append(AaaServer(protocol=proto, address=w[2], line=n))  # type: ignore[arg-type]
    order, order_line = first("system", "authentication-order")
    f.aaa.login_methods = [order] if order else []
    f.aaa.new_model = any(x in order for x in ("tacplus", "radius"))
    f.aaa.new_model_line = order_line
    for kind in ("message", "announcement"):
        msg, ln = first("system", "login", kind)
        if msg:
            f.aaa.banners.append(Banner(kind=kind, text=msg, line=ln))
    for cls in sorted(set(user_class.values())):
        f.management.lines.append(MgmtLine(name=f"login class {cls}", transport_input=["ssh"], transport_explicit=True,
                                           exec_timeout_minutes=classes.get(cls, 0.0),
                                           line=next((n for w, n in find("system", "login", "user") if len(w) >= 6 and w[5] == cls), 0)))

    # management services and where they are reachable
    services: dict[str, int] = {}
    for w, n in find("system", "services"):
        if len(w) >= 3 and w[2] in MGMT_SERVICES:
            services.setdefault(w[2], n)
        if len(w) >= 4 and w[2] == "web-management" and w[3] in ("http", "https"):
            services.setdefault(w[3], n)
        if w[2:4] == ["ssh", "protocol-version"] and len(w) >= 5:
            f.management.ssh_version, f.management.ssh_version_line = w[4].lstrip("v").replace(" ", ""), n
        if w[2:4] == ["ssh", "ciphers"] and len(w) >= 5:
            f.management.ssh_ciphers, f.management.ssh_ciphers_line = [c for x in w[4:] for c in x.strip("[]").split()], n
    if "ssh" in services and not f.management.ssh_version:
        f.management.ssh_version = "2"
    f.management.http_server = services.get("http", 0)
    f.management.https_server = services.get("https", 0)
    lo0_filter = next((it.acl_in for it in f.interfaces if it.name.startswith("lo0.") and it.acl_in), None)
    source = f"filter {lo0_filter}" if lo0_filter else "any"
    if is_srx:
        for w, n in find("security", "zones", "security-zone"):
            if "system-services" in w:
                svc = w[w.index("system-services") + 1] if w.index("system-services") + 1 < len(w) else ""
                zone = w[3]
                enabled = list(services) if svc == "all" else [svc] if svc in services else []
                for s in enabled:
                    f.management.access.append(MgmtAccess(service=s, source=source, interface=zone, line=n))  # type: ignore[arg-type]
    else:
        for s, n in services.items():
            f.management.access.append(MgmtAccess(service=s, source=source, interface="all interfaces", line=n))  # type: ignore[arg-type]

    # logging, time, SNMP
    for w, n in find("system", "syslog", "host"):
        if len(w) >= 4 and not any(h.address == w[3] for h in f.logging.hosts):
            f.logging.hosts.append(LogHost(address=w[3], line=n))
    for w, n in find("system", "ntp", "server"):
        if len(w) >= 4:
            key = w[w.index("key") + 1] if "key" in w and w.index("key") + 1 < len(w) else None
            f.logging.ntp_servers.append(NtpServer(address=w[3], key=key, line=n))
    f.logging.ntp_authenticate = bool(find("system", "ntp", "authentication-key")) and bool(find("system", "ntp", "trusted-key"))
    comms: dict[str, dict] = {}
    for w, n in find("snmp", "community"):
        if len(w) >= 3:
            c = comms.setdefault(w[2], {"line": n, "access": "RO", "clients": False})
            if w[3:5] == ["authorization", "read-write"]:
                c["access"] = "RW"
            if len(w) >= 4 and w[3] in ("clients", "client-list-name"):
                c["clients"] = True
    for name, c in comms.items():
        f.snmp.communities.append(community(name, c["access"], "clients" if c["clients"] else None, c["line"]))
    for w, n in find("snmp", "v3", "usm", "local-engine", "user"):
        # snmp v3 usm local-engine user NAME authentication-sha|privacy-aes128 ...
        if len(w) >= 6:
            name = w[5]
            kind = w[6] if len(w) >= 7 else ""
            level = "priv" if kind.startswith("privacy") else "auth" if kind.startswith("authentication") else "noauth"
            existing = next((u for u in f.snmp.v3_users if u.name == name), None)
            if existing is None:
                f.snmp.v3_users.append(SnmpV3(name=name, level=level, line=n))  # type: ignore[arg-type]
            elif level == "priv" or (level == "auth" and existing.level == "noauth"):
                existing.level = level  # type: ignore[assignment]
    f.snmp.location = first("snmp", "location")[0]
    f.snmp.contact = first("snmp", "contact")[0]
    f.site = f.snmp.location

    # VPN crypto
    props: dict[str, IkePolicy] = {}
    for w, n in find("security", "ike", "proposal"):
        if len(w) >= 6:
            p = props.setdefault(w[3], IkePolicy(version="ikev1", name=w[3], line=n))
            if w[4] == "encryption-algorithm":
                p.encryption.append(w[5].replace("-cbc", ""))
            elif w[4] == "authentication-algorithm":
                p.hash.append(w[5].replace("-96", ""))
            elif w[4] == "dh-group":
                p.group.append(w[5].replace("group", ""))
    for w, _ in find("security", "ike", "gateway"):
        if "version" in w and "v2-only" in w:
            for p in props.values():
                p.version = "ikev2"
    f.crypto.ike_policies = list(props.values())
    ts: dict[str, TransformSet] = {}
    for w, n in find("security", "ipsec", "proposal"):
        if len(w) >= 6:
            t = ts.setdefault(w[3], TransformSet(name=w[3], transforms=[], line=n))
            if w[4] == "encryption-algorithm":
                t.transforms.append({"3des-cbc": "esp-3des", "des-cbc": "esp-des"}.get(w[5], f"esp-{w[5]}"))
            elif w[4] == "authentication-algorithm":
                t.transforms.append("esp-md5-hmac" if "md5" in w[5] else f"esp-{w[5]}")
    f.crypto.transform_sets = list(ts.values())

    if any(not t.startswith(("set ", "#")) and t.strip().startswith("inactive:") for t in text.splitlines()):
        f.warnings.append("Some statements are marked inactive; they were read as if active.")
    return f
