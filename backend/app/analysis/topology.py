"""Network map and path trace, worked out only from the uploaded configuration files.

Model (shown in the UI so readers know its limits):
- Two devices are linked when they have interfaces in the same IPv4 subnet. A subnet shared by three or more
  devices is drawn as a shared segment. Layer-2 links (trunks without addresses) are not visible in configs.
- A subnet only one device has becomes a network on the map; so do static-route destinations whose next hop
  isn't one of the uploaded devices. A default route towards a non-uploaded next hop stands for the internet.
- Forwarding uses each device's connected subnets and static routes (longest prefix, then lowest distance).
  Dynamic protocols are approximated: a neighbour that has the destination connected, or advertises it with the
  same protocol, is used as the next hop ("modelled").
- Filtering: zone-based policies (FortiGate, SRX, PAN-OS) by zone pair, first match, default deny; otherwise
  the inbound ACL of the ingress interface (plus an ASA global ACL), then the outbound ACL of the egress interface,
  first match with an implicit deny. Without an ACL, an ASA allows traffic only towards lower security levels.
- Not modelled: NAT (except mapping a published address back to its inside host), VPNs, policy-based routing,
  VRFs, inspection and application-level rules.
"""

import ipaddress
from dataclasses import dataclass, field
from typing import Any

from ..checks.rules import ANY, _private, _resolve, zone_level
from ..parsing.cisco_common import port_number
from ..parsing.model import AclEntry, DeviceFacts, Interface
from .exposure import RISKY_PORTS, ports_of, real_destination, service_of

IP = ipaddress.IPv4Address
Net = ipaddress.IPv4Network
INTERNET_PROBE = IP("198.51.100.10")  # a public address that stands for "the internet" in modelled flows
MAX_HOPS = 16

MODEL_NOTES = [
    "Devices are linked when their interfaces share an IPv4 subnet. Links without addresses (layer-2 trunks) can't be seen in configs.",
    "Paths follow connected subnets and static routes. Dynamic routing (OSPF, BGP) is approximated from the networks each device advertises.",
    "Filtering follows zone policies, or the inbound and outbound ACLs of each interface, first match wins.",
    "NAT, VPNs, policy-based routing, VRFs and application rules are not modelled. Nothing is sent on your network.",
]


# ---------------------------------------------------------------- graph
@dataclass
class Port:
    device: str  # device id
    iface: Interface
    addr: ipaddress.IPv4Interface


@dataclass
class Dev:
    id: str
    facts: DeviceFacts
    hostname: str
    criticality: str = "medium"
    ports: list[Port] = field(default_factory=list)


@dataclass
class NetNode:
    id: str
    name: str
    cidr: str
    trust: str  # untrusted | partly | trusted
    devices: list[str]  # attached device ids
    kind: str  # lan | remote | internet | segment
    via: dict[str, str] = field(default_factory=dict)  # device id -> interface name


@dataclass
class Link:
    a: str
    a_if: str
    b: str
    b_if: str
    subnet: str


@dataclass
class Graph:
    devices: dict[str, Dev]
    links: list[Link]
    networks: list[NetNode]
    ip_owner: dict[IP, tuple[str, str]]  # address -> (device id, interface name)
    comp: dict[str, int] = field(default_factory=dict)  # device id -> connected group (island) number


def is_inet(n: NetNode) -> bool:
    return n.kind == "internet"


def _components(devs: dict[str, "Dev"], links: list[Link], segments: list[NetNode]) -> dict[str, int]:
    """Devices joined by links or shared segments form one group; biggest group first."""
    parent = {d: d for d in devs}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for lk in links:
        parent[find(lk.a)] = find(lk.b)
    for n in segments:
        for d in n.devices[1:]:
            parent[find(d)] = find(n.devices[0])
    groups: dict[str, list[str]] = {}
    for d in devs:
        groups.setdefault(find(d), []).append(d)
    ordered = sorted(groups.values(), key=lambda g: (-len(g), min(devs[d].hostname for d in g)))
    return {d: i for i, g in enumerate(ordered) for d in g}


def usable(it: Interface) -> bool:
    return not it.shutdown and bool(it.ipv4) and not it.name.lower().startswith(("loopback", "null", "tunnel"))


def zone_of(f: DeviceFacts, it: Interface) -> str:
    return it.nameif or (it.zone if it.zone and not it.zone.startswith("vrf ") else None) or it.name


def trust_word(level: int) -> str:
    return "untrusted" if level <= 10 else "partly" if level < 100 else "trusted"


def _static_hop(next_hop: str) -> tuple[str, str | None]:
    """Next-hop address and, for ASA ("gw (nameif)"), the interface named in the route."""
    hop = next_hop.split(" (")[0].strip()
    named = next_hop.split("(")[1].rstrip(")") if "(" in next_hop else None
    return hop, named


def build(devices: list[tuple[str, str, DeviceFacts, str]]) -> Graph:
    """devices: (id, hostname, facts, criticality)."""
    devs: dict[str, Dev] = {}
    by_subnet: dict[Net, list[Port]] = {}
    owner: dict[IP, tuple[str, str]] = {}
    for did, host, f, crit in devices:
        d = devs[did] = Dev(did, f, host, crit)
        for it in f.interfaces:
            if not usable(it):
                continue
            for c in it.ipv4:
                try:
                    addr = ipaddress.IPv4Interface(c)
                except ValueError:
                    continue
                p = Port(did, it, addr)
                d.ports.append(p)
                owner[addr.ip] = (did, it.name)
                if addr.network.prefixlen < 32:
                    by_subnet.setdefault(addr.network, []).append(p)

    links: list[Link] = []
    nets: dict[str, NetNode] = {}
    for subnet, ports in by_subnet.items():
        ids = list(dict.fromkeys(p.device for p in ports))
        if len(ids) == 2:
            a = next(p for p in ports if p.device == ids[0])
            b = next(p for p in ports if p.device == ids[1])
            links.append(Link(a.device, a.iface.name, b.device, b.iface.name, str(subnet)))
            continue
        p0 = ports[0]
        f0 = devs[p0.device].facts
        level = min(zone_level(zone_of(devs[p.device].facts, p.iface), [str(p.addr)], p.iface.security_level) for p in ports)
        name = zone_of(f0, p0.iface)
        if p0.iface.description and len(ids) == 1:
            name = f"{name} · {p0.iface.description}" if name != p0.iface.description else name
        nets[str(subnet)] = NetNode(f"net:{subnet}", name, str(subnet), trust_word(level), ids,
                                    "segment" if len(ids) > 2 else "lan",
                                    {p.device: p.iface.name for p in ports})

    comp = _components(devs, links, [n for n in nets.values() if n.kind == "segment"])
    # Static routes towards next hops that aren't uploaded devices: remote networks and the internet
    # (one internet box per group of connected devices, so separate islands don't share long lines).
    internet: dict[int, NetNode] = {}
    for d in devs.values():
        for r in d.facts.routes:
            if r.protocol != "static":
                continue
            hop, named = _static_hop(r.next_hop)
            try:
                hop_ip = IP(hop)
            except ValueError:
                hop_ip = None
            if hop_ip and hop_ip in owner:
                continue
            via = next((p for p in d.ports if hop_ip and hop_ip in p.addr.network), None) or \
                next((p for p in d.ports if named and named in (p.iface.nameif, p.iface.name)), None)
            if via is None:
                continue
            try:
                prefix = Net(r.prefix, strict=False)
            except ValueError:
                continue
            if prefix.prefixlen == 0:
                k = comp[d.id]
                if k not in internet:
                    internet[k] = NetNode("net:internet" if not internet else f"net:internet-{len(internet) + 1}", "Internet", "0.0.0.0/0",
                                          "untrusted", [], "internet")
                inet = internet[k]
                if d.id not in inet.devices:
                    inet.devices.append(d.id)
                    inet.via[d.id] = via.iface.name
                # The outside subnet is just the way to the internet: don't draw it twice.
                nets.pop(str(via.addr.network), None)
            elif str(prefix) not in nets:
                nets[str(prefix)] = NetNode(f"net:{prefix}", f"Remote network via {hop}", str(prefix),
                                            trust_word(zone_level(zone_of(d.facts, via.iface), [], via.iface.security_level)),
                                            [d.id], "remote", {d.id: via.iface.name})
    out = list(nets.values()) + list(internet.values())
    return Graph(devs, links, out, owner, comp)


# ---------------------------------------------------------------- layout
MAX_ROW_WIDTH = 1500


def layout(g: Graph) -> tuple[dict[str, tuple[int, int]], int, int]:
    """Layered layout per group of connected devices: internet-facing devices on top, then by hops, networks
    under their device. Groups are packed left to right and wrap into rows."""
    adj: dict[str, list[str]] = {d: [] for d in g.devices}
    for lk in g.links:
        adj[lk.a].append(lk.b)
        adj[lk.b].append(lk.a)
    for n in g.networks:
        if n.kind == "segment":  # devices on a shared segment are neighbours
            for a in n.devices:
                adj[a] += [b for b in n.devices if b != a]
    inets = [n for n in g.networks if is_inet(n)]
    edge = {d for n in inets for d in n.devices}
    own_nets: dict[str, list[NetNode]] = {}
    for n in g.networks:
        if not is_inet(n) and n.devices:
            own_nets.setdefault(n.devices[0], []).append(n)

    SLOT, ROW, TOP = 150, 210, 130
    groups: dict[int, list[str]] = {}
    for d, k in g.comp.items():
        groups.setdefault(k, []).append(d)
    pos: dict[str, tuple[int, int]] = {}
    x_off, y_off, row_h, width = 40, 0, 0, 600
    for k in sorted(groups):
        members = groups[k]
        roots = sorted([d for d in members if d in edge] or
                       [max(members, key=lambda d: (len(adj[d]), g.devices[d].hostname))], key=lambda d: g.devices[d].hostname)
        depth = {r: 0 for r in roots}
        queue = list(roots)
        while queue:
            cur = queue.pop(0)
            for nb in sorted(adj[cur], key=lambda x: g.devices[x].hostname):
                if nb not in depth:
                    depth[nb] = depth[cur] + 1
                    queue.append(nb)
        layers: dict[int, list[str]] = {}
        for d in members:
            layers.setdefault(depth.get(d, 0), []).append(d)
        widths = {d: max(1, len(own_nets.get(d, []))) * SLOT for d in members}
        comp_w = max(sum(widths[d] for d in ls) for ls in layers.values())
        comp_h = TOP + max(layers) * ROW + 150
        if x_off > 40 and x_off + comp_w > MAX_ROW_WIDTH:  # wrap
            x_off, y_off, row_h = 40, y_off + row_h + 40, 0
        local: dict[str, tuple[int, int]] = {}
        for lvl in sorted(layers):
            ls = layers[lvl]
            if lvl:  # under their parents, roughly
                ls.sort(key=lambda d: min((local[p][0] for p in adj[d] if p in local), default=0))
            else:
                ls.sort(key=lambda d: g.devices[d].hostname)
            x = x_off + (comp_w - sum(widths[d] for d in ls)) / 2
            y = y_off + TOP + lvl * ROW
            for d in ls:
                local[d] = (int(x + widths[d] / 2), y)
                for i, n in enumerate(own_nets.get(d, [])):
                    pos[n.id] = (int(x + SLOT / 2 + i * SLOT), y + 95)
                x += widths[d]
        pos.update(local)
        for n in inets:
            xs = [local[d][0] for d in n.devices if d in local]
            if xs:
                pos[n.id] = (int(sum(xs) / len(xs)), y_off + 30)
        x_off += comp_w + 80
        row_h = max(row_h, comp_h)
        width = max(width, x_off - 40)
    return pos, int(width), int(max(y_off + row_h, 300))


# ---------------------------------------------------------------- packet matching
def _addr_match(f: DeviceFacts, token: str, ip: IP, whole: Net | None = None) -> bool | None:
    """True/False, or None when the rule names an object the config doesn't define.
    With a whole network, true when the rule covers any part of it (used for modelled flows)."""
    nets = _resolve(f, token)
    if nets == ANY:
        return True
    if isinstance(nets, str):
        return None
    if whole is not None:
        return any(n.overlaps(whole) for n in nets)
    return any(ip in n for n in nets)


def _port_match(f: DeviceFacts, token: str, port: int | None) -> bool | None:
    if not token or port is None:
        return True
    hit_unknown = False
    for p in ports_of(f, token):
        p = port_number(p)
        try:
            if "-" in p:
                lo, hi = (int(x) for x in p.split("-", 1))
                if lo <= port <= hi:
                    return True
            elif p.startswith(">"):
                if port > int(p[1:]):
                    return True
            elif p.startswith("<"):
                if port < int(p[1:]):
                    return True
            elif int(p) == port:
                return True
        except ValueError:
            hit_unknown = True
    return None if hit_unknown else False


def _proto_match(rule: str, proto: str) -> bool:
    return rule in ("ip", "any") or proto == "any" or rule == proto or (rule == "tcp-udp" and proto in ("tcp", "udp"))


@dataclass
class Packet:
    src: IP
    dst: IP
    proto: str  # tcp | udp | icmp | any
    port: int | None
    src_net: Net | None = None  # flows: the whole source / destination network
    dst_net: Net | None = None


def matches(f: DeviceFacts, e: AclEntry, pk: Packet) -> bool | None:
    if not _proto_match(e.protocol, pk.proto):
        return False
    checks = [_addr_match(f, e.source, pk.src, pk.src_net), _addr_match(f, real_destination(f, e.destination), pk.dst, pk.dst_net),
              _port_match(f, e.destination_port, pk.port if pk.proto != "any" else None)]
    if False in checks:
        return False
    return None if None in checks else True


def rule_out(acl: str, e: AclEntry | None, action: str, reason: str) -> dict[str, Any]:
    return {"acl": acl, "seq": e.seq if e else "", "name": e.name if e else "", "text": e.text if e else "",
            "line": e.line if e else None, "action": action, "reason": reason}


def _first_match(f: DeviceFacts, acl: str, entries: list[AclEntry], pk: Packet, unknown: list[str]) -> dict[str, Any]:
    for e in entries:
        if e.inactive:
            continue
        m = matches(f, e, pk)
        if m is None:
            unknown.append(f"{acl} {e.name or e.seq} uses an object that isn't defined in the config; it was skipped")
            continue
        if m and pk.proto == "any" and e.action == "deny" and not (e.protocol in ("ip", "any") and not e.destination_port):
            continue  # flows: denying one service still leaves others open
        if m:
            return rule_out(acl, e, e.action, f"{'Permitted' if e.action == 'permit' else 'Denied'} by {_label(acl, e)}")
    return rule_out(acl, None, "deny", f"No rule in {acl} matches, so the implicit deny at the end applies")


def _label(acl: str, e: AclEntry) -> str:
    return f'policy "{e.name}"' if e.name else f"{acl} line {e.seq}"


def evaluate(f: DeviceFacts, in_if: Interface | None, out_if: Interface | None, pk: Packet, unknown: list[str]) -> list[dict[str, Any]]:
    """The filtering decisions on one device, in order. The last one decides."""
    acls = {a.name: a for a in f.acls}
    policies = [e for a in f.acls for e in a.entries if e.from_zone is not None]
    if policies:
        fz = zone_of(f, in_if) if in_if else "any"
        tz = zone_of(f, out_if) if out_if else "any"
        if fz == tz and in_if is not None:
            return [rule_out("", None, "permit", f"Stays inside zone {fz}; no policy applies in this model")]
        rel = [e for e in policies if e.from_zone in (fz, "any") and e.to_zone in (tz, "any")]
        res = _first_match(f, f"{fz} → {tz}", rel, pk, unknown)
        if res["seq"] == "" and res["action"] == "deny":
            res["reason"] = f"No policy from zone {fz} to zone {tz} matches, so the default deny applies"
        return [res]
    out: list[dict[str, Any]] = []
    global_acl = next((b.acl for b in f.acl_bindings if b.target == "global"), None)
    in_acls = [n for n in ([in_if.acl_in] if in_if and in_if.acl_in else []) + ([global_acl] if global_acl else []) if n in acls]
    if in_acls:
        entries = [e for n in in_acls for e in acls[n].entries]
        out.append(_first_match(f, " + ".join(in_acls), entries, pk, unknown))
    elif f.os == "ASA" and in_if and out_if:
        lin, lout = in_if.security_level or 0, out_if.security_level or 0
        ok = lin > lout
        out.append(rule_out("security levels", None, "permit" if ok else "deny",
                            f"No access list: an ASA allows traffic from security level {lin} to {lout} only "
                            f"{'when going lower (it is)' if ok else 'when going lower (it is not)'}"))
    elif in_if:
        out.append(rule_out("", None, "permit", f"No inbound access list on {in_if.name}"))
    if out and out[-1]["action"] == "deny":
        return out
    if out_if and out_if.acl_out and out_if.acl_out in acls:
        out.append(_first_match(f, f"{out_if.acl_out} (out)", acls[out_if.acl_out].entries, pk, unknown))
    return out


# ---------------------------------------------------------------- forwarding
def _connected(d: Dev, ip: IP) -> Port | None:
    best = None
    for p in d.ports:
        if ip in p.addr.network and (best is None or p.addr.network.prefixlen > best.addr.network.prefixlen):
            best = p
    return best


def _route(g: Graph, d: Dev, dst: IP, came_from: str | None) -> tuple[Port | None, str | None, str]:
    """Egress port, next device id (None = delivered or leaves the modelled network), and how it was chosen."""
    conn = _connected(d, dst)
    statics = []
    for r in d.facts.routes:
        if r.protocol != "static":
            continue
        try:
            prefix = Net(r.prefix, strict=False)
        except ValueError:
            continue
        if dst in prefix:
            statics.append((prefix.prefixlen, -r.metric, r))
    statics.sort(key=lambda x: (x[0], x[1]), reverse=True)
    if conn and (not statics or statics[0][0] <= conn.addr.network.prefixlen):
        nxt = g.ip_owner.get(dst)
        return conn, (nxt[0] if nxt and nxt[0] != d.id else None), f"connected {conn.addr.network} on {conn.iface.name}"
    for _plen, _m, r in statics:
        hop, named = _static_hop(r.next_hop)
        try:
            hop_ip = IP(hop)
        except ValueError:
            hop_ip = None
        port = (_connected(d, hop_ip) if hop_ip else None) or next((p for p in d.ports if named and named in (p.iface.nameif, p.iface.name)), None)
        if port is None:
            continue
        nxt = g.ip_owner.get(hop_ip) if hop_ip else None
        return port, (nxt[0] if nxt else None), f"static route {r.prefix} via {r.next_hop} (line {r.line})"
    # Dynamic routing, approximated: a neighbour that has the destination connected or advertises it.
    protos = {r.protocol for r in d.facts.routes if r.protocol not in ("static", "connected")}
    for p in d.ports:
        for q in _neighbours(g, d, p):
            if q.device == came_from:
                continue
            nd = g.devices[q.device]
            adv = [r for r in nd.facts.routes if r.protocol in protos and _contains(r.prefix, dst)]
            if adv or (_connected(nd, dst) and protos & {r.protocol for r in nd.facts.routes}):
                proto = (adv[0].protocol if adv else next(iter(protos & {r.protocol for r in nd.facts.routes}))).upper()
                return p, q.device, f"learned via {proto} from {nd.hostname} (modelled from the advertised networks)"
    return None, None, "no route"


def _contains(prefix: str, ip: IP) -> bool:
    try:
        return ip in Net(prefix, strict=False)
    except ValueError:
        return False


def _neighbours(g: Graph, d: Dev, p: Port) -> list[Port]:
    return [q for o in g.devices.values() if o.id != d.id for q in o.ports if q.addr.network == p.addr.network and q.addr.network.prefixlen < 32]


def _group_of(g: Graph, ip: IP) -> int | None:
    for d in g.devices.values():
        if _connected(d, ip):
            return g.comp.get(d.id)
    for n in g.networks:
        if n.kind == "remote" and _contains(n.cidr, ip):
            return g.comp.get(n.devices[0])
    return None


def _start(g: Graph, src: IP, dst: IP | None = None) -> tuple[Dev | None, Port | None]:
    best: tuple[Dev, Port] | None = None
    for d in g.devices.values():
        p = _connected(d, src)
        if p and (best is None or p.addr.network.prefixlen > best[1].addr.network.prefixlen):
            best = (d, p)
    if best:
        return best
    for n in g.networks:
        if n.kind == "remote" and _contains(n.cidr, src):
            d = g.devices[n.devices[0]]
            return d, next((p for p in d.ports if p.iface.name == n.via[n.devices[0]]), None)
    if not _private(Net(f"{src}/32")):
        inets = [n for n in g.networks if is_inet(n) and n.devices]
        k = _group_of(g, dst) if dst else None
        inet = next((n for n in inets if g.comp.get(n.devices[0]) == k), inets[0] if inets else None)
        if inet:
            d = g.devices[inet.devices[0]]
            return d, next((p for p in d.ports if p.iface.name == inet.via[d.id]), None)
    return None, None


def trace(g: Graph, src: IP, dst: IP, proto: str = "tcp", port: int | None = None,
          src_net: Net | None = None, dst_net: Net | None = None) -> dict[str, Any]:
    pk = Packet(src, dst, proto, port, src_net, dst_net)
    d, in_port = _start(g, src, dst)
    base = {"source": str(src_net or src), "destination": str(dst_net or dst), "protocol": proto, "port": port, "hops": [], "unresolved": []}
    if d is None:
        return {**base, "verdict": "unknown",
                "reason": f"{src} isn't in any network the uploaded configs describe. Use an address from one of the networks on the map."}
    hops: list[dict[str, Any]] = []
    unknown: list[str] = []
    came_from: str | None = None
    visited: set[tuple[str, str]] = set()
    in_if = in_port.iface if in_port else None
    for _ in range(MAX_HOPS):
        key = (d.id, in_if.name if in_if else "")
        if key in visited:
            return {**base, "hops": hops, "unresolved": unknown, "verdict": "loop", "reason": f"The path loops back to {d.hostname}."}
        visited.add(key)
        out_port, nxt, how = _route(g, d, dst, came_from)
        hop: dict[str, Any] = {"deviceId": d.id, "hostname": d.hostname, "in": in_if.name if in_if else None,
                               "out": out_port.iface.name if out_port else None, "lookup": how, "decisions": []}
        hops.append(hop)
        if out_port is None:
            return {**base, "hops": hops, "unresolved": unknown, "verdict": "no-route",
                    "reason": f"{d.hostname} has no route to {dst} in its configuration.", "decidedAt": d.id}
        hop["decisions"] = evaluate(d.facts, in_if, out_port.iface, pk, unknown)
        last = hop["decisions"][-1] if hop["decisions"] else None
        if last and last["action"] == "deny":
            return {**base, "hops": hops, "unresolved": unknown, "verdict": "blocked", "reason": f"Blocked at {d.hostname}: {last['reason']}.",
                    "decidedAt": d.id, "decidingRule": last}
        if nxt is None:
            where = "the internet" if not _private(Net(f"{dst}/32")) and not _connected(d, dst) else str(dst_net or dst)
            return {**base, "hops": hops, "unresolved": unknown, "verdict": "allowed",
                    "reason": f"Allowed: {d.hostname} delivers it towards {where}.", "decidingRule": _decider(hops)}
        came_from, d = d.id, g.devices[nxt]
        nb = next((q for q in d.ports if q.addr.network == out_port.addr.network), None)
        in_if = nb.iface if nb else None
    return {**base, "hops": hops, "unresolved": unknown, "verdict": "loop", "reason": "The path is longer than 16 hops."}


def network_of(g: Graph, ip: IP, group: int | None = None) -> str | None:
    """The map network an address belongs to (most specific), or the internet for public addresses."""
    best: tuple[int, str] | None = None
    for n in g.networks:
        if is_inet(n):
            continue
        try:
            net = Net(n.cidr)
        except ValueError:
            continue
        if ip in net and (best is None or net.prefixlen > best[0]):
            best = (net.prefixlen, n.id)
    if best:
        return best[1]
    inets = [n for n in g.networks if is_inet(n) and n.devices]
    if not _private(Net(f"{ip}/32")) and inets:
        return next((n.id for n in inets if g.comp.get(n.devices[0]) == group), inets[0].id)
    return None


def _decider(hops: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The most specific permit on the way (a named rule rather than 'no ACL')."""
    for h in hops:
        for dec in h["decisions"]:
            if dec["line"]:
                return {**dec, "hostname": h["hostname"]}
    return None


# ---------------------------------------------------------------- modelled flows
def _probe(n: NetNode) -> IP | None:
    if is_inet(n):
        return INTERNET_PROBE
    try:
        net = Net(n.cidr)
    except ValueError:
        return None
    hosts = net.hosts() if net.prefixlen < 31 else iter([net.network_address])
    # Skip the first addresses, which are usually the gateways (device interfaces).
    for i, h in enumerate(hosts):
        if i >= 9 or (net.num_addresses <= 16 and i >= 1):
            return h
    return net.network_address


def _whole(n: NetNode) -> Net | None:
    if is_inet(n):
        return None  # the internet probe address stands for it
    try:
        return Net(n.cidr)
    except ValueError:
        return None


LEVEL = {"untrusted": 0, "partly": 50, "trusted": 100}


def flows(g: Graph, limit: int = 40) -> list[dict[str, Any]]:
    """What the configs allow between networks: from less-trusted networks inwards, and from inside out to the internet."""
    nets = [n for n in g.networks if n.kind != "segment"]
    pairs = []
    for a in nets:
        for b in nets:
            if a is b:
                continue
            if not a.devices or not b.devices or g.comp.get(a.devices[0]) != g.comp.get(b.devices[0]):
                continue  # separate islands: no path between them in the uploaded configs
            if LEVEL[a.trust] < LEVEL[b.trust] or (is_inet(b) and a.trust != "untrusted"):
                pairs.append((a, b))
    out = []
    for a, b in pairs[: limit * 3]:
        s, t = _probe(a), _probe(b)
        if not s or not t:
            continue
        r = trace(g, s, t, "any", None, _whole(a), _whole(b))
        if r["verdict"] != "allowed":
            continue
        inward = LEVEL[a.trust] < LEVEL[b.trust]
        services, risky = _end_to_end(g, s, t, _whole(a), _whole(b), inward)
        if not services:  # allowed only on ports outside the probe list: name the narrowest permits on the way
            services = _narrowest(g, r)
        path = [h["deviceId"] for h in r["hops"]]
        out.append({"from": a.id, "to": b.id, "fromName": a.name, "toName": b.name, "services": list(dict.fromkeys(services))[:6] or ["any"],
                    "path": path, "risky": risky})
        if len(out) >= limit:
            break
    return out


# Services probed end to end. Traffic is allowed only if every device on the path allows it, so a flow's services are
# the ones that get all the way through, not the union of what each device permits.
PROBES: list[tuple[str, int]] = [("tcp", p) for p in (22, 23, 25, 53, 80, 135, 139, 443, 445, 1433, 1521, 3306, 3389, 5432, 5900,
                                                      6379, 8080, 8443, 9200, 27017)] + [("udp", 53), ("udp", 123), ("udp", 161)]
ANY_PORT = ("tcp", 49999)  # an arbitrary high port: if it gets through, effectively every service does
RISKY_PROBES = {("tcp", int(p)) for p in RISKY_PORTS} | {("udp", 161)}


def _end_to_end(g: Graph, s: IP, t: IP, sn: Net | None, tn: Net | None, inward: bool) -> tuple[list[str], bool]:
    def through(proto: str, port: int) -> bool:
        return trace(g, s, t, proto, port, sn, tn)["verdict"] == "allowed"

    if through(*ANY_PORT):
        return ["any"], inward
    ok = [(p, n) for p, n in PROBES if through(p, n)]
    risky = inward and any(x in RISKY_PROBES for x in ok)
    return [f"{p}/{n}" for p, n in ok][:8], risky


def _narrowest(g: Graph, r: dict[str, Any]) -> list[str]:
    best: list[str] = []
    for h in r["hops"]:
        f = g.devices[h["deviceId"]].facts
        svc = [service_of(f, e) for dec in h["decisions"] if (e := _entry_at(f, dec["line"])) and e.action == "permit"]
        svc = [x for x in svc if x != "any"]
        if svc and (not best or len(svc) < len(best)):
            best = svc
    return list(dict.fromkeys(best))[:6] or ["other services"]


def _entry_at(f: DeviceFacts, line: int | None) -> AclEntry | None:
    if not line:
        return None
    return next((e for a in f.acls for e in a.entries if e.line == line), None)


# ---------------------------------------------------------------- output
def graph_json(g: Graph, issues: dict[str, dict[str, Any]]) -> dict[str, Any]:
    pos, w, h = layout(g)
    devices = []
    for d in g.devices.values():
        f = d.facts
        x, y = pos.get(d.id, (0, 0))
        info = issues.get(d.id, {})
        devices.append({
            "id": d.id, "hostname": d.hostname, "role": f.role, "platform": f.os, "vendor": f.vendor, "version": f.version,
            "site": f.site, "criticality": d.criticality, "x": x, "y": y,
            "mgmtIp": str(next((p.addr.ip for p in d.ports if p.iface.management_only or "mgmt" in p.iface.name.lower()),
                               d.ports[0].addr.ip if d.ports else "")) or None,
            "issues": info.get("counts", {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}),
            "topIssue": info.get("top"),
            "interfaces": [{"name": p.iface.name, "address": str(p.addr), "zone": zone_of(f, p.iface), "aclIn": p.iface.acl_in,
                            "aclOut": p.iface.acl_out} for p in d.ports],
        })
    networks = []
    for n in g.networks:
        x, y = pos.get(n.id, (0, 0))
        networks.append({"id": n.id, "name": n.name, "cidr": n.cidr, "trust": n.trust, "kind": n.kind, "devices": n.devices,
                         "via": n.via, "x": x, "y": y})
    links = [{"from": lk.a, "fromIf": lk.a_if, "to": lk.b, "toIf": lk.b_if, "subnet": lk.subnet} for lk in g.links]
    return {"width": w, "height": h, "devices": devices, "networks": networks, "links": links, "notes": MODEL_NOTES}


def routing_json(g: Graph) -> list[dict[str, Any]]:
    out = []
    for d in sorted(g.devices.values(), key=lambda d: d.hostname):
        f = d.facts
        routes = [{"protocol": r.protocol, "prefix": r.prefix, "nextHop": r.next_hop, "line": r.line or None} for r in f.routes]
        connected = [{"protocol": "connected", "prefix": str(p.addr.network), "nextHop": p.iface.name, "line": p.iface.line or None} for p in d.ports]
        peers = [{"protocol": p.protocol, "address": p.address, "remoteAs": p.remote_as, "authenticated": p.authenticated,
                  "description": p.description, "line": p.line or None} for p in f.peers]
        out.append({"deviceId": d.id, "hostname": d.hostname, "routes": connected + routes, "peers": peers,
                    "protocols": sorted({r.protocol for r in f.routes} | {p.protocol for p in f.peers})})
    return out
