"""Check rules: each reads DeviceFacts and returns hits with the exact config lines as evidence."""

import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass, field

from ..parsing.model import Acl, AclEntry, DeviceFacts

Net = ipaddress.IPv4Network
ANY = "any"


@dataclass
class Hit:
    check_id: str
    lines: list[int]
    detail: str = ""
    instance_key: str = ""
    cli: str | None = None  # instance-specific fix; falls back to the catalogue's generic commands
    extra: dict = field(default_factory=dict)


RULES: list[Callable[[DeviceFacts], list[Hit]]] = []


def rule(fn: Callable[[DeviceFacts], list[Hit]]) -> Callable[[DeviceFacts], list[Hit]]:
    RULES.append(fn)
    return fn


IOS_FAMILY = ("IOS", "IOS XE", "NX-OS")
MGMT_LABEL = {"ssh": "SSH", "https": "HTTPS", "http": "HTTP", "telnet": "Telnet"}
WEAK_HASHES = {"plaintext": "plain text", "type7": "reversible type 7", "md5": "MD5", "asa-md5": "MD5", "sha1": "SHA-1"}
BASIC_SERVICE_PORTS = {"53", "67", "68", "123"}  # DNS, DHCP, NTP: normal for guests to reach


# ---------------------------------------------------------------- address and port helpers
def _resolve(f: DeviceFacts, token: str, depth: int = 0) -> list[Net] | str:
    """Networks a token stands for, ANY, or the token itself when it can't be resolved (compared by name)."""
    if token == ANY:
        return ANY
    try:
        return [ipaddress.IPv4Network(token if "/" in token else f"{token}/32", strict=False)]
    except ValueError:
        pass
    members = f.objects.get(token)
    if members is None or depth > 5:
        return token
    nets: list[Net] = []
    for m in members:
        m = m.removeprefix("group ")
        if "-" in m and "/" not in m:  # range a-b
            try:
                a, b = (ipaddress.IPv4Address(x) for x in m.split("-"))
                nets += list(ipaddress.summarize_address_range(a, b))
                continue
            except ValueError:
                return token
        r = _resolve(f, m, depth + 1)
        if r == ANY:
            return ANY
        if isinstance(r, str):
            return token
        nets += r
    return nets or token


def _covers_addr(f: DeviceFacts, outer: str, inner: str) -> bool:
    a, b = _resolve(f, outer), _resolve(f, inner)
    if a == ANY:
        return True
    if b == ANY:
        return False
    if isinstance(a, str) or isinstance(b, str):
        return outer == inner
    return all(any(n.subnet_of(o) for o in a) for n in b)


def _port_range(p: str) -> tuple[int, int] | None:
    try:
        if p.startswith(">"):
            return int(p[1:]) + 1, 65535
        if p.startswith("<"):
            return 0, int(p[1:]) - 1
        if "-" in p:
            lo, hi = p.split("-", 1)
            return int(lo), int(hi)
        return int(p), int(p)
    except ValueError:
        return None


def _covers_port(outer: str, inner: str) -> bool:
    if not outer:
        return True
    if not inner:
        return False
    if outer == inner:
        return True
    a, b = _port_range(outer), _port_range(inner)
    return bool(a and b and a[0] <= b[0] and b[1] <= a[1])


def _covers_proto(outer: str, inner: str) -> bool:
    return outer in ("ip", "any") or outer == inner


def _zone_covers(outer: str | None, inner: str | None) -> bool:
    return outer is None or outer == "any" or outer == inner


def _covers(f: DeviceFacts, i: AclEntry, j: AclEntry) -> bool:
    if not (_zone_covers(i.from_zone, j.from_zone) and _zone_covers(i.to_zone, j.to_zone)):
        return False
    return (_covers_proto(i.protocol, j.protocol) and _covers_addr(f, i.source, j.source) and _covers_port(i.source_port, j.source_port)
            and _covers_addr(f, i.destination, j.destination) and _covers_port(i.destination_port, j.destination_port))


def _is_any_any(e: AclEntry) -> bool:
    return e.action == "permit" and not e.inactive and e.protocol in ("ip", "any") and e.source == ANY and e.destination == ANY


def _applied(f: DeviceFacts) -> dict[str, list[str]]:
    """ACL name -> interfaces/targets it filters (management lines excluded)."""
    out: dict[str, list[str]] = {}
    for b in f.acl_bindings:
        if not b.target.startswith("line "):
            out.setdefault(b.acl, []).append(f"{b.target} ({b.direction})")
    return out


INTERNAL_NETS = [ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                                      "127.0.0.0/8", "169.254.0.0/16")]


def _private(n: Net) -> bool:
    """Internal address space. Everything else (including documentation ranges used in examples) counts as public."""
    return any(n.subnet_of(i) for i in INTERNAL_NETS)


def _public_iface(cidrs: list[str]) -> bool:
    return any(not _private(ipaddress.IPv4Interface(c).network) for c in cidrs if "/" in c)


def zone_level(name: str, cidrs: list[str], security_level: int | None = None) -> int:
    """0 = untrusted (internet) .. 100 = trusted. ASA security level when known, otherwise addresses and naming."""
    if security_level is not None:
        return security_level
    n = name.lower()
    if _public_iface(cidrs) or any(k in n for k in ("outside", "untrust", "internet", "wan")):
        return 0
    if "guest" in n:
        return 10
    return 50 if "dmz" in n else 100


def target_level(f: DeviceFacts, target: str) -> int:
    """Trust level of an interface, ASA nameif or security zone name. 'any' counts as untrusted."""
    if target == "any":
        return 0
    its = [i for i in f.interfaces if target in (i.nameif, i.name, i.zone)]
    if not its:
        return zone_level(target, [])
    return min(zone_level(i.nameif or i.zone or i.name, i.ipv4, i.security_level) for i in its)


def _is_untrusted_iface(f: DeviceFacts, target: str) -> bool:
    if target in ("management port", "all interfaces"):
        return False
    return target_level(f, target) == 0


# ---------------------------------------------------------------- management plane
@rule
def telnet(f: DeviceFacts) -> list[Hit]:
    hits = []
    for ml in f.management.lines:
        if ml.name.startswith(("vty", "telnet")) and ("telnet" in ml.transport_input or "all" in ml.transport_input):
            if f.management.access:
                continue
            lines = [ml.line, ml.transport_line] if ml.transport_line else [ml.line]
            hits.append(Hit("ABH-MGMT-001", lines, f"line {ml.name} accepts Telnet", ml.name,
                            cli=f"line {ml.name}\n transport input ssh"))
    entries = [a for a in f.management.access if a.service == "telnet"]
    if entries:
        hits.append(Hit("ABH-MGMT-001", [a.line for a in entries], f"Telnet allowed on {', '.join(sorted({a.interface for a in entries}))}",
                        cli="\n".join(f"no telnet {_asa_net(a.source)} {a.interface}" for a in entries) if f.os == "ASA" else None))
    return hits


def _asa_net(cidr: str) -> str:
    if cidr == ANY:
        return "0.0.0.0 0.0.0.0"
    n = ipaddress.IPv4Network(cidr if "/" in cidr else f"{cidr}/32", strict=False)
    return f"{n.network_address} {n.netmask}"


@rule
def http_server(f: DeviceFacts) -> list[Hit]:
    if f.management.http_server and f.os in ("IOS", "IOS XE"):
        return [Hit("ABH-MGMT-003", [f.management.http_server], "ip http server is enabled",
                    cli="no ip http server" + ("" if f.management.https_server else "\nip http secure-server"))]
    entries = [a for a in f.management.access if a.service == "http"]
    if entries:
        return [Hit("ABH-MGMT-003", [a.line for a in entries], f"Unencrypted HTTP management on {', '.join(sorted({a.interface for a in entries}))}")]
    return []


def _acl_permits_any_source(f: DeviceFacts, acl_name: str) -> bool:
    acl = next((a for a in f.acls if a.name == acl_name), None)
    if acl is None:
        return True  # an undefined ACL filters nothing on most platforms
    return any(e.action == "permit" and not e.inactive and e.source == ANY for e in acl.entries)


def _iface_open_to_internet(f: DeviceFacts) -> list[str]:
    """Interfaces with a public address and no inbound ACL, or an inbound ACL that permits ip any any."""
    out = []
    for it in f.interfaces:
        if it.shutdown or it.management_only:
            continue
        if not _public_iface(it.ipv4):
            continue
        acl = next((a for a in f.acls if a.name == it.acl_in), None) if it.acl_in else None
        if it.acl_in is None or acl is None or any(_is_any_any(e) for e in acl.entries):
            out.append(it.name)
    return out


@rule
def management_exposure(f: DeviceFacts) -> list[Hit]:
    hits: list[Hit] = []
    if f.management.access:
        for a in f.management.access:
            if a.source != ANY:
                continue
            svc = MGMT_LABEL[a.service]
            kw = "http" if a.service == "https" else a.service  # ASA keyword for ASDM
            if _is_untrusted_iface(f, a.interface):
                hits.append(Hit("ABH-SEG-002", [a.line], f"{svc} allowed from any address on {a.interface}", f"{a.service}:{a.interface}",
                                cli=f"no {kw} 0.0.0.0 0.0.0.0 {a.interface}" if f.os == "ASA" else None))
            else:
                hits.append(Hit("ABH-MGMT-002", [a.line], f"{svc} allowed from any address on {a.interface}", f"{a.service}:{a.interface}",
                                cli=f"no {kw} 0.0.0.0 0.0.0.0 {a.interface}\n{kw} <mgmt-network> <mask> {a.interface}" if f.os == "ASA" else None))
        return hits

    exposed = _iface_open_to_internet(f)
    for ml in f.management.lines:
        if not ml.name.startswith("vty") or "none" in ml.transport_input:
            continue
        if ml.access_class and not _acl_permits_any_source(f, ml.access_class):
            continue
        lines = [ml.line] + ([ml.access_class_line] if ml.access_class_line else [])
        why = f"line {ml.name} has no access-class" if not ml.access_class else f"access-class {ml.access_class} permits any source"
        if exposed and f.role in ("router", "firewall"):
            hits.append(Hit("ABH-SEG-002", lines, f"{why}; {', '.join(exposed)} has a public address with no inbound ACL, or one that permits ip any any",
                            ml.name, cli=f"ip access-list standard MGMT-ONLY\n permit <mgmt-network> <wildcard>\nline {ml.name}\n access-class MGMT-ONLY in"))
        else:
            hits.append(Hit("ABH-MGMT-002", lines, why, ml.name,
                            cli=f"ip access-list standard MGMT-ONLY\n permit <mgmt-network> <wildcard>\nline {ml.name}\n access-class MGMT-ONLY in"))
    return hits


@rule
def idle_timeout(f: DeviceFacts) -> list[Hit]:
    hits = []
    for ml in f.management.lines:
        if ml.exec_timeout_minutes == 0:
            lines = [ml.exec_timeout_line or ml.line]
            fix = (f"{ml.name} timeout 10" if f.os == "ASA" else f"line {ml.name}\n exec-timeout 10 0" if f.os in IOS_FAMILY else None)
            who = ml.name if ml.name.endswith("sessions") else f"{ml.name} sessions"
            hits.append(Hit("ABH-MGMT-004", lines, f"{who[:1].upper()}{who[1:]} never time out", ml.name, cli=fix))
    return hits


@rule
def banner(f: DeviceFacts) -> list[Hit]:
    return [] if f.aaa.banners else [Hit("ABH-SYS-001", [], "No motd, login or exec banner")]


# ---------------------------------------------------------------- authentication
@rule
def central_auth(f: DeviceFacts) -> list[Hit]:
    a = f.aaa
    if not a.servers:
        return [Hit("ABH-AAA-001", [a.new_model_line] if a.new_model_line else [], "No TACACS+ or RADIUS server is configured")]
    if f.os in ("IOS", "IOS XE") and not a.new_model:
        return [Hit("ABH-AAA-001", [a.new_model_line] if a.new_model_line else [], "Servers are defined but aaa new-model is off")]
    if f.os not in IOS_FAMILY and not a.new_model:
        return [Hit("ABH-AAA-001", [s.line for s in a.servers], "Servers are defined but no login method uses them")]
    if f.os in IOS_FAMILY and not any("group" in m for m in a.login_methods):
        return [Hit("ABH-AAA-001", [s.line for s in a.servers], "Servers are defined but no login method uses them")]
    return []


@rule
def weak_passwords(f: DeviceFacts) -> list[Hit]:
    hits = []
    for u in f.aaa.local_users:
        if u.hash_type in WEAK_HASHES:
            fix = (f"username {u.name} password <new-password> privilege {u.privilege or 15}" if f.os == "ASA"
                   else f"username {u.name} privilege {u.privilege or 1} algorithm-type scrypt secret <new-password>" if f.os in ("IOS", "IOS XE")
                   else None)
            hits.append(Hit("ABH-AAA-002", [u.line], f"Account {u.name} is stored as {WEAK_HASHES[u.hash_type]}", f"user:{u.name}", cli=fix))
    if f.aaa.enable_hash in WEAK_HASHES:
        fix = "enable password <new-password>" if f.os == "ASA" else "no enable password\nenable algorithm-type scrypt secret <new-password>"
        hits.append(Hit("ABH-AAA-002", [f.aaa.enable_line], f"Enable password is stored as {WEAK_HASHES[f.aaa.enable_hash]}", "enable", cli=fix))
    return hits


@rule
def password_encryption(f: DeviceFacts) -> list[Hit]:
    if f.os in ("IOS", "IOS XE") and not f.aaa.password_encryption:
        return [Hit("ABH-AAA-003", [], "service password-encryption is not configured")]
    return []


# ---------------------------------------------------------------- logging and time
@rule
def syslog(f: DeviceFacts) -> list[Hit]:
    if f.os == "ASA" and not f.logging.enabled:
        return [Hit("ABH-LOG-001", [], "Logging is disabled (no 'logging enable')")]
    return [] if f.logging.hosts else [Hit("ABH-LOG-001", [], "No logging host is configured")]


@rule
def ntp(f: DeviceFacts) -> list[Hit]:
    lg = f.logging
    if not lg.ntp_servers:
        return [Hit("ABH-SYS-003", [], "No NTP server is configured")]
    if not lg.ntp_authenticate or not all(n.key for n in lg.ntp_servers):
        return [Hit("ABH-SYS-002", [n.line for n in lg.ntp_servers],
                    "NTP authentication is off" if not lg.ntp_authenticate else "Some NTP servers have no key")]
    return []


@rule
def permit_without_log(f: DeviceFacts) -> list[Hit]:
    if f.role != "firewall":
        return []
    applied = _applied(f)
    hits = []
    for acl in f.acls:
        if acl.name not in applied:
            continue
        silent = list({e.seq: e for e in acl.entries if e.action == "permit" and not e.log and not e.inactive}.values())
        if silent:
            n = len(silent)
            hits.append(Hit("ABH-LOG-002", [e.line for e in silent[:10]],
                            f"{n} permit rule{'s' if n > 1 else ''} in {acl.name} {'do' if n > 1 else 'does'} not log", acl.name))
    return hits


# ---------------------------------------------------------------- rule base
@rule
def any_any(f: DeviceFacts) -> list[Hit]:
    applied = _applied(f)
    hits = []
    for acl in f.acls:
        if acl.name not in applied:
            continue
        for e in acl.entries:
            if not _is_any_any(e):
                continue
            if e.from_zone is not None:
                # Zone firewalls: "any to any" is only a finding when it opens a path into a more-trusted zone.
                to_level = 100 if e.to_zone == "any" else target_level(f, e.to_zone or "any")
                if target_level(f, e.from_zone) >= to_level:
                    continue
                where = f"from {e.from_zone} to {e.to_zone}"
                hits.append(Hit("ABH-FW-001", [e.line], f"Rule {e.seq} ({e.name}) permits any service from any to any address {where}",
                                f"{acl.name}:{e.seq}"))
            else:
                hits.append(Hit("ABH-FW-001", [e.line], f"{acl.name} rule {e.seq} permits ip any any (applied to {', '.join(applied[acl.name])})",
                                f"{acl.name}:{e.seq}"))
    return hits


@rule
def shadowed_and_redundant(f: DeviceFacts) -> list[Hit]:
    hits = []
    for acl in f.acls:
        if acl.kind == "standard" and not any(b.acl == acl.name for b in f.acl_bindings):
            continue  # standard ACLs used only for NAT/SNMP matching are not traffic filters
        active = [e for e in acl.entries if not e.inactive]
        for j, later in enumerate(active):
            # one rule split per service must not shadow itself
            earlier = next((i for i in active[:j] if i.seq != later.seq and _covers(f, i, later)), None)
            if earlier is None:
                continue
            check = "ABH-FW-003" if earlier.action == later.action else "ABH-FW-002"
            lname = f"rule {later.seq}" + (f" ({later.name})" if later.name else "")
            ename = f"rule {earlier.seq}" + (f" ({earlier.name})" if earlier.name else "")
            prefix = "" if later.from_zone is not None else f"{acl.name} "
            verb = "already covered" if check == "ABH-FW-003" else f"never applies: {ename} {earlier.action}s all of its traffic first"
            detail = (f"{prefix}{lname} is {verb} by {ename}" if check == "ABH-FW-003" else f"{prefix}{lname} ({later.action}) {verb}")
            hits.append(Hit(check, [earlier.line, later.line], detail, f"{acl.name}:{later.seq}"))
    return hits


@rule
def guest_to_internal(f: DeviceFacts) -> list[Hit]:
    if f.role != "firewall":
        return []
    hits = []
    seen: set[str] = set()
    candidates: list[tuple[Acl, AclEntry]] = []
    for b in f.acl_bindings:
        acl: Acl | None = next((a for a in f.acls if a.name == b.acl), None)
        if acl is None or b.direction != "in":
            continue
        for e in acl.entries:
            guest_src = "guest" in (e.from_zone if e.from_zone is not None else b.target).lower()
            if guest_src:
                candidates.append((acl, e))
    for acl, e in candidates:
        if e.action != "permit" or e.inactive or e.destination == ANY or e.destination_port in BASIC_SERVICE_PORTS:
            continue
        if f"{acl.name}:{e.seq}" in seen:
            continue
        dst, src = _resolve(f, e.destination), _resolve(f, e.source)
        if isinstance(dst, list) and dst and all(_private(n) for n in dst):
            own = src if isinstance(src, list) else []
            if not all(any(n.subnet_of(o) for o in own) for n in dst):
                seen.add(f"{acl.name}:{e.seq}")
                rule = f"Rule {e.seq} ({e.name})" if e.name else f"{acl.name} rule {e.seq}"
                hits.append(Hit("ABH-SEG-001", [e.line], f"{rule} lets guests reach {e.destination} ({', '.join(map(str, dst))})",
                                f"{acl.name}:{e.seq}"))
    return hits


# ---------------------------------------------------------------- SNMP
@rule
def snmp(f: DeviceFacts) -> list[Hit]:
    hits = []
    for c in f.snmp.communities:
        if c.is_default:
            hits.append(Hit("ABH-SNMP-001", [c.line], f"Community \"{c.display}\" ({c.access.upper()})", f"community:{c.line}",
                            cli=f"no snmp-server community {c.display}"))
        elif not c.acl and f.os != "ASA":  # ASA communities only answer configured snmp-server hosts
            hits.append(Hit("ABH-SNMP-002", [c.line], f"A {c.access.upper()} community has no access list", f"community:{c.line}"))
    return hits


# ---------------------------------------------------------------- crypto
WEAK_CIPHERS = ("cbc", "3des", "des", "arcfour")


@rule
def ssh_crypto(f: DeviceFacts) -> list[Hit]:
    m = f.management
    problems, lines = [], []
    if m.ssh_version in ("1", "1.99"):
        problems.append(f"SSH version {m.ssh_version} allowed")
        lines.append(m.ssh_version_line)
    elif m.ssh_version is None and f.os == "IOS" and any("ssh" in ml.transport_input or "all" in ml.transport_input for ml in m.lines):
        problems.append("SSH version is not set, so this IOS release also accepts SSHv1 (1.99)")
    weak = [c for c in m.ssh_ciphers if any(w in c.lower() for w in WEAK_CIPHERS)]
    if f.os == "ASA" and any(c in ("all", "low", "medium") for c in m.ssh_ciphers):
        weak = m.ssh_ciphers
    if weak:
        problems.append(f"weak ciphers: {', '.join(weak)}")
        lines.append(m.ssh_ciphers_line)
    text = "; ".join(problems)
    return [Hit("ABH-CRY-001", lines, text[:1].upper() + text[1:])] if problems else []


@rule
def vpn_crypto(f: DeviceFacts) -> list[Hit]:
    hits = []
    for p in f.crypto.ike_policies:
        weak = [e for e in p.encryption if e.split()[0].lower() in ("des", "3des", "des-cbc", "3des-cbc")]
        weak += [h for h in dict.fromkeys(p.hash) if h == "md5"]
        weak += [f"group {g}" for g in p.group if g in ("1", "2", "5")]
        if weak:
            hits.append(Hit("ABH-CRY-002", [p.line], f"{p.version.replace('ike', 'IKE')} policy {p.name}: {', '.join(weak)}", f"ike:{p.version}:{p.name}"))
    for t in f.crypto.transform_sets:
        weak = [x for x in t.transforms if x in ("esp-des", "esp-3des", "esp-md5-hmac")]
        if weak:
            hits.append(Hit("ABH-CRY-002", [t.line], f"Transform set {t.name}: {', '.join(weak)}", f"ts:{t.name}"))
    return hits


# ---------------------------------------------------------------- wireless
@rule
def wireless(f: DeviceFacts) -> list[Hit]:
    hits = []
    for w in f.wlans:
        if not w.enabled:
            continue
        guest = any(k in w.ssid.lower() for k in ("guest", "visitor", "public"))
        if any(s.endswith("-psk") for s in w.security) and not guest:
            hits.append(Hit("ABH-WLS-001", [w.line], f"SSID {w.ssid} uses a shared password", w.ssid))
        if "open" in w.security:
            hits.append(Hit("ABH-WLS-002", [w.line], f"SSID {w.ssid} is open" + (" (captive portal only)" if "web-auth" in w.security else ""), w.ssid))
    return hits


# ---------------------------------------------------------------- logging, time and accounts (1.1)
SYSLOG_LEVELS = {"emergencies": 0, "alerts": 1, "critical": 2, "errors": 3, "warnings": 4, "notifications": 5, "informational": 6, "debugging": 7}


@rule
def log_quality(f: DeviceFacts) -> list[Hit]:
    if f.os not in ("IOS", "IOS XE", "ASA"):
        return []
    hits = []
    if not f.logging.timestamps:
        hits.append(Hit("ABH-LOG-003", [], "Log messages carry no date and time" + ("" if f.os == "ASA" else " (service timestamps log)")))
    if f.logging.hosts:
        lvl = f.logging.trap_level
        n = int(lvl) if lvl and lvl.isdigit() else SYSLOG_LEVELS.get((lvl or "").lower())
        if f.os == "ASA" and lvl is None:
            hits.append(Hit("ABH-LOG-004", [h.line for h in f.logging.hosts], "Syslog servers are set but 'logging trap' is not, so nothing is sent"))
        elif n is not None and n < 6:
            hits.append(Hit("ABH-LOG-004", [h.line for h in f.logging.hosts], f"Only messages of level '{lvl}' and above are sent to the syslog servers"))
    return hits


@rule
def ntp_redundancy(f: DeviceFacts) -> list[Hit]:
    s = f.logging.ntp_servers
    return [Hit("ABH-SYS-004", [n.line for n in s], f"Only one NTP server ({s[0].address})")] if len(s) == 1 else []


LOCAL_METHODS = {"local", "local-case", "password", "enable"}


@rule
def aaa_fallback(f: DeviceFacts) -> list[Hit]:
    a = f.aaa
    if not a.servers or not a.login_methods or f.os not in ("IOS", "IOS XE", "NX-OS", "ASA", "Junos OS"):
        return []
    words = {w.strip("[]").lower() for m in a.login_methods for w in re.split(r"[\s:]+", m)}
    if words & LOCAL_METHODS:
        return []
    return [Hit("ABH-AAA-004", [s.line for s in a.servers], f"Login methods: {'; '.join(a.login_methods)}")]


DEFAULT_ADMIN_NAMES = {"admin", "administrator", "cisco"}


@rule
def default_admin(f: DeviceFacts) -> list[Hit]:
    return [Hit("ABH-AAA-005", [u.line], f"Local account '{u.name}'", f"user:{u.name}")
            for u in f.aaa.local_users if u.name.lower() in DEFAULT_ADMIN_NAMES]


@rule
def snmp_v3_privacy(f: DeviceFacts) -> list[Hit]:
    return [Hit("ABH-SNMP-003", [u.line], f"SNMPv3 user '{u.name}' uses {'no authentication or encryption' if u.level == 'noauth' else 'authentication without encryption'}",
                f"v3:{u.name}") for u in f.snmp.v3_users if u.level in ("noauth", "auth")]


# ---------------------------------------------------------------- known vulnerabilities
@rule
def advisories(f: DeviceFacts) -> list[Hit]:
    """Software version against the curated advisory set (see app/advisories)."""
    from ..advisories import active, match

    hits = []
    for adv in active():
        m = match(adv, f.os, f.version)
        if m is None:
            continue
        key = adv.get("condition_key") or "none"
        on = True if key == "none" else f.features.get(key)
        if on is False:
            continue  # the vulnerable feature is off in this configuration
        detail = f"{f.os} {f.version}: {m.note}"
        if on is None and adv.get("condition"):
            detail += f" Exploitable only if {adv['condition'][0].lower()}{adv['condition'][1:]}; this could not be confirmed from the configuration."
        if m.status == "possible":
            detail = "Possibly affected. " + detail
        fix = f"! Upgrade {f.os} to {m.fixed} or later on this train (or a later fixed train)." if m.fixed else f"! Upgrade {f.os} to a fixed release train."
        if adv.get("workaround"):
            fix += f"\n! Until then: {adv['workaround']}"
        hits.append(Hit(adv["cve"], [], detail, adv["cve"], cli=fix))
    return hits


def run_rules(f: DeviceFacts) -> list[Hit]:
    out: list[Hit] = []
    for fn in RULES:
        out.extend(fn(f))
    return out
