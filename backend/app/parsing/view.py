"""Turn DeviceFacts into the Device screen's model (frontend DeviceModel in src/api/types.ts).

This shows what the configuration says. Judgements (OK / issue) come from the check engine in phase 3.
"""

from typing import Any

from .model import DeviceFacts

HASH_LABEL = {
    "plaintext": "plain text", "type7": "type 7 (reversible)", "md5": "MD5 (type 5)", "sha256": "SHA-256",
    "pbkdf2": "PBKDF2 (type 8)", "scrypt": "scrypt (type 9)", "asa-md5": "MD5 (encrypted)", "asa-pbkdf2": "PBKDF2",
    "sha1": "SHA-1", "sha512": "SHA-512",
    "unknown": "unknown",
}


def _kv(key: str, value: str, line: int = 0, lines: list[int] | None = None) -> dict[str, Any]:
    """A settings row. `line` is where the link goes; `lines` are all lines the row summarises (for issue marking)."""
    all_lines = [n for n in (lines or [line]) if n]
    return {"key": key, "value": value or "Not configured", "line": line or (all_lines[0] if all_lines else None), "lines": all_lines}


def _resolve(f: DeviceFacts, name: str) -> str:
    members = f.objects.get(name)
    if not members:
        return name
    return f"{name} ({members[0]})" if len(members) == 1 else f"{name} ({len(members)} entries)"


def _service(protocol: str, port: str) -> str:
    if protocol == "ip":
        return "any"
    return f"{protocol}/{port}" if port else protocol


def _trust(name: str, security_level: int | None) -> str:
    if security_level is not None:
        return "untrusted" if security_level == 0 else "trusted" if security_level >= 100 else "semi"
    n = name.lower()
    if any(k in n for k in ("out", "untrust", "internet", "wan", "guest", "public")):
        return "untrusted"
    return "semi" if "dmz" in n else "trusted"


def _acl_sources(f: DeviceFacts, acl: str | None) -> str:
    if not acl:
        return "any"
    a = next((x for x in f.acls if x.name == acl), None)
    if not a:
        return f"ACL {acl} (not defined)"
    permits = [e.source for e in a.entries if e.action == "permit"]
    return f"ACL {acl}: " + (", ".join(permits) if permits else "no permit entries")


def build_view(f: DeviceFacts) -> dict[str, Any]:
    interfaces = [
        {
            "name": i.name,
            "description": i.description,
            "ip": ", ".join(i.ipv4) or "–",
            "zone": i.nameif or i.zone or ("trunk" if i.switchport_mode == "trunk" else ""),
            "vlan": i.vlan,
            "status": "shutdown" if i.shutdown else "enabled",
            "line": i.line,
        }
        for i in f.interfaces
    ]

    zone_map: dict[str, dict[str, Any]] = {}
    for i in f.interfaces:
        z = i.nameif or (i.zone if i.zone and not i.zone.startswith("vrf ") else None)
        if not z:
            continue
        entry = zone_map.setdefault(z, {"name": z, "interfaces": [], "trust": _trust(z, i.security_level),
                                        "securityLevel": i.security_level})
        entry["interfaces"].append(i.name)

    bindings: dict[str, list[str]] = {}
    for b in f.acl_bindings:
        bindings.setdefault(b.acl, []).append(f"{b.target} ({b.direction})")
    rules = []
    for acl in f.acls:
        applied = ", ".join(bindings.get(acl.name, [])) or "not applied"
        for e in acl.entries:
            zoned = e.from_zone is not None
            rules.append({
                "id": e.seq, "name": e.name or acl.name, "from": e.from_zone if zoned else applied, "to": e.to_zone if zoned else "any",
                "source": _resolve(f, e.source), "destination": _resolve(f, e.destination),
                "service": _service(e.protocol, e.destination_port), "action": e.action, "log": e.log,
                "flags": ["disabled"] if e.inactive else [], "line": e.line,
            })

    nat = [{"id": str(n + 1), "type": r.kind, "original": r.original, "translated": r.translated,
            "interface": r.interface, "line": r.line} for n, r in enumerate(f.nat)]
    routes = [{"prefix": r.prefix, "nextHop": r.next_hop, "protocol": r.protocol, "metric": r.metric, "line": r.line}
              for r in f.routes]

    m = f.management
    management: list[dict[str, Any]] = []
    if m.access:  # ASA style
        https_label = "HTTPS (ASDM)" if f.os == "ASA" else "HTTPS"
        for svc, label, secure in (("ssh", "SSH", True), ("https", https_label, True), ("http", "HTTP", False), ("telnet", "Telnet", False)):
            entries = [a for a in m.access if a.service == svc]
            if svc == "http" and not entries:
                continue
            enabled = bool(entries) and (svc != "https" or f.os != "ASA" or bool(m.https_server))
            management.append({"service": label, "enabled": enabled, "secure": secure,
                               "restrictedTo": ", ".join(f"{a.source} on {a.interface}" for a in entries) or "–",
                               "line": entries[0].line if entries else None})
    else:
        vty = [ml for ml in m.lines if ml.name.startswith("vty")]
        def uses(proto: str) -> bool | None:
            if not vty:
                return False
            if not any(ml.transport_explicit for ml in vty):
                return None  # platform default applies
            return any(proto in ml.transport_input or "all" in ml.transport_input for ml in vty)
        restriction = ", ".join(sorted({_acl_sources(f, ml.access_class) for ml in vty})) or "any"
        for label, proto, secure in (("SSH", "ssh", True), ("Telnet", "telnet", False)):
            on = uses(proto)
            lines_using = [ml for ml in vty if proto in ml.transport_input or "all" in ml.transport_input]
            management.append({"service": label, "enabled": bool(on), "secure": secure,
                               "restrictedTo": restriction if on else ("platform default (not set)" if on is None else "–"),
                               "line": lines_using[0].line if lines_using else (vty[0].line if vty else None)})
        management.append({"service": "HTTPS", "enabled": bool(m.https_server), "secure": True,
                           "restrictedTo": "any" if m.https_server else "–", "line": m.https_server or None})
        management.append({"service": "HTTP", "enabled": bool(m.http_server), "secure": False,
                           "restrictedTo": "any" if m.http_server else "–", "line": m.http_server or None})

    a = f.aaa
    timeouts = [ml.exec_timeout_minutes for ml in m.lines if ml.exec_timeout_minutes is not None and ml.name != "console"]
    aaa = [
        _kv("Central authentication", ", ".join(f"{s.protocol.upper()} {s.address}" for s in a.servers)),
        _kv("Login methods", "; ".join(a.login_methods)),
        *([_kv("AAA new-model", "enabled" if a.new_model else "disabled", a.new_model_line)] if f.os in ("IOS", "IOS XE") else []),
        _kv("Local accounts", ", ".join(
            f"{u.name} (priv {u.privilege if u.privilege is not None else '?'}, {HASH_LABEL[u.hash_type]})" for u in a.local_users),
            a.local_users[0].line if a.local_users else 0, [u.line for u in a.local_users]),
        _kv("Enable password", HASH_LABEL.get(a.enable_hash or "", "") if a.enable_hash else "", a.enable_line),
        *([_kv("Password encryption service", "on" if a.password_encryption else "off")] if f.os in ("IOS", "IOS XE") else []),
        _kv("Login banner", (a.banners[0].text.splitlines()[0][:80] + ("…" if len(a.banners[0].text) > 80 else "")) if a.banners else "",
            a.banners[0].line if a.banners else 0),
        _kv("Idle timeout", ("never" if min(timeouts) == 0 else f"{min(timeouts):g} min") if timeouts else "platform default"),
        *[_kv(f"Wi-Fi network {w.ssid}", " + ".join(s.upper() for s in w.security) + ("" if w.enabled else " (disabled)"), w.line)
          for w in f.wlans],
    ]

    lg = f.logging
    logging = [
        *([_kv("Logging", "enabled" if lg.enabled else "disabled")] if f.os == "ASA" else []),
        _kv("Remote syslog", ", ".join(h.address + (f" via {h.interface}" if h.interface else "") for h in lg.hosts),
            lg.hosts[0].line if lg.hosts else 0, [h.line for h in lg.hosts]),
        _kv("Trap level", lg.trap_level or ""),
        _kv("Buffered logging", lg.buffered or ""),
        _kv("Timestamps", "on" if lg.timestamps else "off"),
        _kv("NTP servers", ", ".join(n.address + (f" (key {n.key})" if n.key else "") for n in lg.ntp_servers),
            lg.ntp_servers[0].line if lg.ntp_servers else 0, [n.line for n in lg.ntp_servers]),
        _kv("NTP authentication", "on" if lg.ntp_authenticate else "off"),
    ]

    s = f.snmp
    snmp = [
        _kv("Communities (v1/v2c)", ", ".join(f"{c.display} ({c.access.upper()}{', ACL ' + c.acl if c.acl else ''})" for c in s.communities),
            s.communities[0].line if s.communities else 0, [c.line for c in s.communities]),
        _kv("SNMPv3 users", ", ".join(f"{u.name} ({u.level})" for u in s.v3_users)),
        _kv("SNMPv3 groups", ", ".join(f"{g.name} ({g.level})" for g in s.v3_groups)),
        _kv("Trap hosts", ", ".join(s.hosts)),
        _kv("Location", s.location),
        _kv("Contact", s.contact),
    ]

    c = f.crypto
    crypto = [
        _kv("SSH version", m.ssh_version or "not set (platform default)", m.ssh_version_line),
        _kv("SSH ciphers", ", ".join(m.ssh_ciphers) or "platform default", m.ssh_ciphers_line),
        *[_kv(f"{p.version.replace('ike', 'IKE')} policy {p.name}",
              f"{', '.join(p.encryption) or '?'} / {', '.join(dict.fromkeys(p.hash)) or '?'} / group {', '.join(p.group) or '?'}", p.line)
          for p in c.ike_policies],
        *[_kv(f"IPsec transform set {t.name}", " ".join(t.transforms), t.line) for t in c.transform_sets],
    ]

    return {"interfaces": interfaces, "zones": list(zone_map.values()), "rules": rules, "nat": nat, "routes": routes,
            "management": management, "aaa": aaa, "logging": logging, "snmp": snmp, "crypto": crypto}
