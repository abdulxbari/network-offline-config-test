"""Zone-to-zone exposure, modelled from each device's interfaces, routes and inbound access rules.

Model (stated in the UI so readers know its limits):
- Zones: ASA nameifs; on routers, each addressed interface (or its zone-member zone).
  A zone's networks are its connected subnets plus static routes pointing into it; the zone holding
  the default route also stands for "everything else" (normally the internet).
- Traffic from zone A to zone B is filtered by A's inbound ACL (and a global ACL), first match wins.
  Outbound ACLs, NAT exemptions, inspection and VPN filters are not modelled yet.
- With no inbound ACL, an ASA allows traffic only to lower security levels; a router allows everything.
"""

import ipaddress
from dataclasses import dataclass, field

from ..checks.rules import ANY, Net, _covers, _resolve, zone_level
from ..parsing.model import AclEntry, DeviceFacts

RISKY_PORTS = {"22", "23", "135", "139", "445", "161", "1433", "1521", "3306", "3389", "5432", "5900", "6379", "9200", "27017"}
PUBLIC_SERVICE_PORTS = {"25", "53", "80", "443", "465", "587", "993"}


@dataclass
class Zone:
    name: str
    nets: list[Net] = field(default_factory=list)
    default: bool = False  # holds the default route: stands for everything not inside another zone
    level: int = 100  # 0 untrusted .. 100 trusted
    interfaces: list[str] = field(default_factory=list)
    acl_in: list[str] = field(default_factory=list)
    acl_out: list[str] = field(default_factory=list)  # applied outbound on the zone's interfaces (traffic leaving into it)

    @property
    def untrusted(self) -> bool:
        return self.level == 0


@dataclass
class Cell:
    access: str  # allowed | restricted | blocked | self
    rules: int = 0
    services: list[str] = field(default_factory=list)
    permits: list[AclEntry] = field(default_factory=list)  # effective permit entries (for the exposed-services list)
    acl: str = ""


_level_for = zone_level


def zones_for(f: DeviceFacts) -> list[Zone]:
    zones: dict[str, Zone] = {}
    by_iface: dict[str, Zone] = {}
    for it in f.interfaces:
        if it.shutdown or not it.ipv4 or it.management_only or it.name.lower().startswith(("loopback", "null", "tunnel")):
            continue
        name = it.nameif or (it.zone if it.zone and not it.zone.startswith("vrf ") else None) or it.name
        z = zones.setdefault(name, Zone(name, level=_level_for(name, it.ipv4, it.security_level)))
        z.level = min(z.level, _level_for(name, it.ipv4, it.security_level))
        z.interfaces.append(it.name)
        for c in it.ipv4:
            try:
                z.nets.append(ipaddress.IPv4Interface(c).network)
            except ValueError:
                pass
        if it.acl_in:
            z.acl_in.append(it.acl_in)
        if it.acl_out:
            z.acl_out.append(it.acl_out)
        by_iface[it.name] = z
        if it.nameif:
            by_iface[it.nameif] = z
    for r in f.routes:
        if r.protocol != "static":
            continue
        target = None
        hop = r.next_hop.split(" (")[0]
        if "(" in r.next_hop:  # ASA: "gw (nameif)"
            target = by_iface.get(r.next_hop.split("(")[1].rstrip(")"))
        else:
            try:
                ip = ipaddress.IPv4Address(hop)
                target = next((z for z in zones.values() if any(ip in n for n in z.nets)), None)
            except ValueError:
                target = by_iface.get(hop)
        if target is None:
            continue
        net = ipaddress.IPv4Network(r.prefix, strict=False)
        if net.prefixlen == 0:
            target.default = True
        else:
            target.nets.append(net)
    return list(zones.values())


def _overlaps(f: DeviceFacts, token: str, z: Zone, zones: list[Zone]) -> bool:
    nets = _resolve(f, token)
    if nets == ANY or isinstance(nets, str):
        return True  # unresolvable names are treated as possibly anywhere
    if any(n.overlaps(zn) for n in nets for zn in z.nets):
        return True
    if z.default:  # the default zone owns addresses no other zone claims
        others = [zn for o in zones if o is not z for zn in o.nets]
        return any(not any(n.subnet_of(o) for o in others) for n in nets)
    return False


def _covers_zone(f: DeviceFacts, token: str, z: Zone) -> bool:
    nets = _resolve(f, token)
    if nets == ANY:
        return True
    if isinstance(nets, str) or z.default:
        return False
    return all(any(zn.subnet_of(n) for n in nets) for zn in z.nets)


def ports_of(f: DeviceFacts, port: str) -> list[str]:
    """Expand a service-group name into port numbers (ASA object-group service)."""
    from ..parsing.cisco_common import port_number

    members = f.objects.get(port)
    if not members:
        return [port] if port else []
    out = []
    for m in members:
        w = m.split()
        if len(w) >= 2 and w[0] == "eq":
            out.append(port_number(w[1]))
        elif len(w) >= 3 and w[0] == "range":
            out.append(f"{port_number(w[1])}-{port_number(w[2])}")
        else:
            out.append(m)
    return out


def service_of(f: DeviceFacts, e: AclEntry) -> str:
    if e.protocol in ("ip", "any"):
        return "any"
    ports = ports_of(f, e.destination_port)
    return f"{e.protocol}/{','.join(ports)}" if ports else e.protocol


def real_destination(f: DeviceFacts, token: str) -> str:
    """IOS ACLs on the outside see the public (NAT) address; map it back to the inside host. ASA ACLs already use real addresses."""
    if f.os == "ASA":
        return token
    for n in f.nat:
        if n.kind == "static" and n.translated.split(":")[0] == token:
            return n.original.split()[-1].split(":")[0]
    return token


def _zone_policy_matrix(f: DeviceFacts, zones: list[Zone]) -> dict[str, dict[str, Cell]]:
    """FortiGate, SRX, PAN-OS: policies name their zone pair; anything not permitted is denied."""
    entries = [e for a in f.acls for e in a.entries if e.from_zone is not None and not e.inactive]
    out: dict[str, dict[str, Cell]] = {}
    for a in zones:
        out[a.name] = {}
        for b in zones:
            if a is b:
                out[a.name][b.name] = Cell("self")
                continue
            permits, broad, earlier_denies = [], False, []
            for e in entries:
                if e.from_zone not in (a.name, "any") or e.to_zone not in (b.name, "any"):
                    continue
                # "any" zones still have to match by address
                if e.from_zone == "any" and not _overlaps(f, e.source, a, zones):
                    continue
                if e.to_zone == "any" and not _overlaps(f, e.destination, b, zones):
                    continue
                if e.action == "deny":
                    earlier_denies.append(e)
                    continue
                if any(_covers(f, d, e) for d in earlier_denies):
                    continue
                permits.append(e)
                if e.protocol in ("ip", "any") and _resolve(f, e.source) == ANY and _resolve(f, e.destination) == ANY:
                    broad = True
            services = list(dict.fromkeys(service_of(f, e) for e in permits))
            names = list(dict.fromkeys(e.name for e in permits if e.name))
            out[a.name][b.name] = Cell("allowed" if broad else "restricted" if permits else "blocked", len({e.seq for e in permits}),
                                       services[:8], permits, ", ".join(names[:4]) or "default deny")
    return out


def matrix_for(f: DeviceFacts) -> tuple[list[Zone], dict[str, dict[str, Cell]]]:
    zones = zones_for(f)
    if any(e.from_zone is not None for a in f.acls for e in a.entries):
        return zones, _zone_policy_matrix(f, zones)
    acls = {a.name: a for a in f.acls}
    global_acl = next((b.acl for b in f.acl_bindings if b.target == "global"), None)
    out: dict[str, dict[str, Cell]] = {}
    for a in zones:
        out[a.name] = {}
        entries: list[AclEntry] = []
        acl_names = list(dict.fromkeys(a.acl_in + ([global_acl] if global_acl else [])))
        for name in acl_names:
            entries += [e for e in acls[name].entries if not e.inactive] if name in acls else []
        for b in zones:
            if a is b:
                out[a.name][b.name] = Cell("self")
                continue
            egress_names = list(dict.fromkeys(b.acl_out))
            egress = [e for n in egress_names if n in acls for e in acls[n].entries if not e.inactive]
            if not acl_names and not egress_names:
                if f.os == "ASA":
                    allowed = a.level > b.level
                    out[a.name][b.name] = Cell("allowed" if allowed else "blocked", services=["any"] if allowed else [],
                                               acl="security-level default")
                else:
                    out[a.name][b.name] = Cell("allowed", services=["any"], acl="no inbound ACL")
                continue
            if acl_names:
                permits, broad = _evaluate(f, entries, a, b, zones)
                if egress_names:
                    # Leaving into b, traffic must also pass b's outbound ACL (first match; a covering deny drops it).
                    permits = [e for e in permits if _egress_allows(f, egress, e)]
                    broad = broad and _evaluate(f, egress, a, b, zones)[1]
            else:
                if f.os == "ASA" and a.level <= b.level:
                    out[a.name][b.name] = Cell("blocked", acl="security-level default")
                    continue
                permits, broad = _evaluate(f, egress, a, b, zones)
            services = list(dict.fromkeys(service_of(f, e) for e in permits))
            access = "allowed" if broad else "restricted" if permits else "blocked"
            out[a.name][b.name] = Cell(access, len(permits), services[:8], permits, ", ".join([*acl_names, *(f"{n} (out)" for n in egress_names)]))
    return zones, out


def _evaluate(f: DeviceFacts, entries: list[AclEntry], a: Zone, b: Zone, zones: list[Zone]) -> tuple[list[AclEntry], bool]:
    """First-match evaluation of an ACL for traffic from zone a to zone b: the permits that apply, and whether any is wide open."""
    permits, broad, earlier_denies = [], False, []
    for e in entries:
        relevant = _overlaps(f, e.source, a, zones) and _overlaps(f, real_destination(f, e.destination), b, zones)
        if e.action == "deny":
            if relevant:
                earlier_denies.append(e)
            continue
        if not relevant or any(_covers(f, d, e) for d in earlier_denies):
            continue
        permits.append(e)
        if (e.protocol in ("ip", "any") and _resolve(f, e.source) == ANY and _covers_zone(f, e.destination, b)
                and not e.destination_port):
            broad = True
    return permits, broad


def _egress_allows(f: DeviceFacts, egress: list[AclEntry], e: AclEntry) -> bool:
    """Does the outbound ACL let (at least part of) the traffic of inbound permit e through? First match wins."""
    for o in egress:
        if o.action == "deny" and _covers(f, o, e):
            return False
        if o.action == "permit" and (_covers(f, o, e) or _covers(f, e, o)):
            return True
    return False  # implicit deny at the end of every ACL


def exposure_severity(f: DeviceFacts, e: AclEntry) -> str:
    """How worrying it is that this permit is reachable from an untrusted zone."""
    if e.protocol in ("ip", "any") and not e.destination_port:
        return "critical"
    ports = ports_of(f, e.destination_port)
    if any(p in RISKY_PORTS for p in ports):
        return "high"
    if ports and all(p in PUBLIC_SERVICE_PORTS for p in ports):
        return "info"
    return "medium"


def nat_public_address(f: DeviceFacts, token: str) -> str | None:
    """Public address an internal host is published as, from static NAT."""
    for n in f.nat:
        if n.kind == "static" and (n.original.startswith(f"{token} ") or n.original == token):
            return n.translated
    return None
