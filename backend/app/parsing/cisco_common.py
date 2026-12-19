"""Helpers shared by the Cisco IOS-family and ASA parsers."""

import ipaddress

from .model import AclEntry, HashType, SnmpCommunity

# Well-known port names used in Cisco configs -> numbers (for display only).
PORT_NAMES = {
    "ftp-data": "20", "ftp": "21", "ssh": "22", "telnet": "23", "smtp": "25", "domain": "53", "bootps": "67",
    "bootpc": "68", "tftp": "69", "www": "80", "http": "80", "pop3": "110", "sunrpc": "111", "ntp": "123",
    "netbios-ns": "137", "netbios-dgm": "138", "netbios-ssn": "139", "imap4": "143", "snmp": "161",
    "snmptrap": "162", "bgp": "179", "ldap": "389", "https": "443", "isakmp": "500", "syslog": "514",
    "ldaps": "636", "sqlnet": "1521", "radius": "1645", "radius-acct": "1646", "h323": "1720",
    "pptp": "1723", "sip": "5060", "citrix-ica": "1494", "rdp": "3389", "lpd": "515", "kerberos": "88",
    "nfs": "2049", "mssql": "1433", "rsh": "514", "cmd": "514", "exec": "512", "login": "513",
    "non500-isakmp": "4500", "echo": "7", "discard": "9", "daytime": "13", "chargen": "19", "finger": "79",
    "whois": "43", "gopher": "70", "hostname": "101", "irc": "194", "klogin": "543", "kshell": "544",
    "lotusnotes": "1352", "nntp": "119", "pim-auto-rp": "496", "talk": "517", "uucp": "540",
}

DEFAULT_COMMUNITIES = {"public", "private", "community", "cisco", "secret", "admin", "manager", "monitor", "write", "read"}

PORT_OPERATORS = {"eq", "neq", "lt", "gt", "range"}
ANY = {"any", "any4", "any6"}


def port_number(name: str) -> str:
    return PORT_NAMES.get(name.lower(), name)


def mask_to_prefix(addr: str, mask: str) -> str:
    try:
        net = ipaddress.IPv4Network(f"{addr}/{mask}", strict=False)
    except ValueError:
        return f"{addr} {mask}"
    return str(net.network_address) if net.prefixlen == 32 else str(net)


def as_cidr(prefix: str) -> str:
    """Routes always show a prefix length: 10.0.0.1 -> 10.0.0.1/32."""
    return prefix if "/" in prefix or not is_ipv4(prefix) else f"{prefix}/32"


def interface_cidr(addr: str, mask: str) -> str:
    """Interface address keeps the host part: 10.0.0.1/24."""
    try:
        return str(ipaddress.IPv4Interface(f"{addr}/{mask}"))
    except ValueError:
        return f"{addr} {mask}"


def wildcard_to_prefix(addr: str, wildcard: str) -> str:
    try:
        mask = ".".join(str(255 - int(o)) for o in wildcard.split("."))
        return mask_to_prefix(addr, mask)
    except ValueError:
        return f"{addr} {wildcard}"


def is_ipv4(token: str) -> bool:
    try:
        ipaddress.IPv4Address(token)
        return True
    except ValueError:
        return False


def parse_address(tokens: list[str], i: int, *, wildcard: bool) -> tuple[str, int]:
    """Read one address spec from an ACE. Returns (display, next index)."""
    if i >= len(tokens):
        return "any", i
    t = tokens[i]
    if t in ANY:
        return "any", i + 1
    if t == "host" and i + 1 < len(tokens):
        return tokens[i + 1], i + 2
    if t in ("object", "object-group", "addrgroup", "interface") and i + 1 < len(tokens):
        return tokens[i + 1], i + 2
    if is_ipv4(t) and i + 1 < len(tokens) and is_ipv4(tokens[i + 1]):
        conv = wildcard_to_prefix if wildcard else mask_to_prefix
        return conv(t, tokens[i + 1]), i + 2
    if is_ipv4(t):
        return t, i + 1
    if "/" in t:  # NX-OS style prefix
        return t, i + 1
    return t, i + 1


def parse_port(tokens: list[str], i: int, service_groups: set[str] | None = None) -> tuple[str, int]:
    if i >= len(tokens):
        return "", i
    t = tokens[i]
    if t == "range" and i + 2 < len(tokens):
        return f"{port_number(tokens[i + 1])}-{port_number(tokens[i + 2])}", i + 3
    if t in ("eq", "neq", "lt", "gt") and i + 1 < len(tokens):
        n = port_number(tokens[i + 1])
        return {"eq": n, "neq": f"!{n}", "lt": f"<{n}", "gt": f">{n}"}[t], i + 2
    if t == "object-group" and service_groups is not None and i + 1 < len(tokens) and tokens[i + 1] in service_groups:
        return tokens[i + 1], i + 2
    return "", i


def parse_ace(seq: str, tokens: list[str], *, wildcard: bool, standard: bool = False,
              service_groups: set[str] | None = None, line: int = 0, text: str = "") -> AclEntry | None:
    """tokens start at the action: ['permit', 'tcp', 'any', 'host', '1.2.3.4', 'eq', '80', 'log']."""
    if not tokens or tokens[0] not in ("permit", "deny"):
        return None
    action = tokens[0]
    i = 1
    if standard:
        src, i = parse_address(tokens, i, wildcard=wildcard)
        rest = tokens[i:]
        return AclEntry(seq=seq, action=action, protocol="ip", source=src, log="log" in rest, line=line, text=text)
    proto = tokens[i] if i < len(tokens) else "ip"
    i += 1
    if proto in ("object-group", "object") and i < len(tokens):
        proto = tokens[i]
        i += 1
    src, i = parse_address(tokens, i, wildcard=wildcard)
    sport, i = parse_port(tokens, i)
    dst, i = parse_address(tokens, i, wildcard=wildcard)
    dport, i = parse_port(tokens, i, service_groups)
    rest = tokens[i:]
    return AclEntry(seq=seq, action=action, protocol=proto, source=src, source_port=sport, destination=dst,
                    destination_port=dport, log=any(r.startswith("log") for r in rest), inactive="inactive" in rest,
                    line=line, text=text)


def ios_hash_type(kind: str, type_token: str | None) -> HashType:
    """`username x secret 9 ...` / `password 7 ...` / `enable secret 5 ...`."""
    if kind == "password":
        return "type7" if type_token == "7" else "plaintext" if type_token in (None, "0") else "unknown"
    return {"5": "md5", "4": "sha256", "8": "pbkdf2", "9": "scrypt", "0": "md5"}.get(type_token or "5", "unknown")


def community(name: str, access: str, acl: str | None, line: int) -> SnmpCommunity:
    is_default = name.lower() in DEFAULT_COMMUNITIES
    return SnmpCommunity(display=name if is_default else "custom (hidden)", is_default=is_default,
                         access="rw" if access.upper() == "RW" else "ro", acl=acl, line=line)
