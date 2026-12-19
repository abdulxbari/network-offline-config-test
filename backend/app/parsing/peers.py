"""BGP neighbours named in a configuration, and whether each session is authenticated.

Read straight from the config text (Cisco IOS / IOS XE / NX-OS / ASA, FortiOS, Junos set-style). Only the
neighbour address, AS and whether a password or key is set are kept: the secret itself never is.
"""

import re

from .model import DeviceFacts, RoutingPeer


def peers_of(f: DeviceFacts, text: str) -> list[RoutingPeer]:
    if f.vendor == "cisco":
        return _cisco(text)
    if f.vendor == "fortinet":
        return _fortios(text)
    if f.vendor == "juniper":
        return _junos_set(text)
    return []


def _cisco(text: str) -> list[RoutingPeer]:
    peers: dict[str, RoutingPeer] = {}
    in_bgp = False
    current_nx: str | None = None  # NX-OS: "neighbor X" opens a block with "remote-as N" inside
    for n, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("!"):
            continue
        if not raw.startswith(" "):
            in_bgp = raw.startswith("router bgp ")
            current_nx = None
            continue
        if not in_bgp:
            continue
        w = raw.split()
        if w[0] == "neighbor" and len(w) >= 2:
            addr = w[1]
            p = peers.setdefault(addr, RoutingPeer(address=addr, line=n))
            if len(w) >= 4 and w[2] == "remote-as":
                p.remote_as = w[3]
            elif len(w) >= 3 and w[2] == "password":
                p.authenticated = True
            elif len(w) >= 4 and w[2] == "description":
                p.description = " ".join(w[3:])[:80]
            current_nx = addr if len(w) == 2 or (len(w) >= 3 and w[2] == "remote") else current_nx
            if len(w) >= 4 and w[2] == "remote" and w[3] == "as" and len(w) >= 5:  # rare spelling
                p.remote_as = w[4]
        elif current_nx and raw.startswith("    ") and w[0] == "remote-as" and len(w) >= 2:
            peers[current_nx].remote_as = w[1]
        elif current_nx and raw.startswith("    ") and w[0] == "password":
            peers[current_nx].authenticated = True
    return [p for p in peers.values() if _is_ip(p.address)]


def _fortios(text: str) -> list[RoutingPeer]:
    peers: list[RoutingPeer] = []
    stack: list[str] = []
    cur: RoutingPeer | None = None
    for n, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if s.startswith("config "):
            stack.append(s[7:])
        elif s == "end" and stack:
            stack.pop()
        elif stack[-2:] == ["router bgp", "neighbor"] and s.startswith("edit "):
            cur = RoutingPeer(address=s[5:].strip('"'), line=n)
            peers.append(cur)
        elif cur and s.startswith("set remote-as "):
            cur.remote_as = s.split()[-1]
        elif cur and s.startswith("set password "):
            cur.authenticated = True
        elif s == "next":
            cur = None
    return [p for p in peers if _is_ip(p.address)]


def _junos_set(text: str) -> list[RoutingPeer]:
    groups: dict[str, dict[str, object]] = {}
    peers: dict[str, RoutingPeer] = {}
    for n, raw in enumerate(text.splitlines(), 1):
        m = re.match(r"set protocols bgp group (\S+) (.*)", raw.strip())
        if not m:
            continue
        g, rest = m.group(1), m.group(2).split()
        info = groups.setdefault(g, {"as": "", "auth": False})
        if rest[0] == "neighbor" and len(rest) >= 2:
            p = peers.setdefault(f"{g}|{rest[1]}", RoutingPeer(address=rest[1], line=n, description=f"group {g}"))
            if len(rest) >= 4 and rest[2] == "peer-as":
                p.remote_as = rest[3]
            if len(rest) >= 3 and rest[2] == "authentication-key":
                p.authenticated = True
        elif rest[0] == "peer-as" and len(rest) >= 2:
            info["as"] = rest[1]
        elif rest[0] == "authentication-key":
            info["auth"] = True
    out = []
    for key, p in peers.items():
        info = groups[key.split("|")[0]]
        p.remote_as = p.remote_as or str(info["as"])
        p.authenticated = p.authenticated or bool(info["auth"])
        out.append(p)
    return [p for p in out if _is_ip(p.address)]


def _is_ip(s: str) -> bool:
    return bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", s))
