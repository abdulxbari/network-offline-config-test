"""Vendor-neutral facts extracted from a device configuration.

Parsers fill these; the check engine (phase 3) reads them; view.py turns them into the
screens' DeviceModel. Every fact keeps the 1-based source line it came from, so findings
can quote exact evidence. Secrets (passwords, keys, community strings) are never stored:
only their type or a masked form.
"""

from typing import Literal

from pydantic import BaseModel, Field

HashType = Literal["plaintext", "type7", "md5", "sha1", "sha256", "sha512", "pbkdf2", "scrypt", "asa-md5", "asa-pbkdf2", "unknown"]


class Fact(BaseModel):
    line: int = 0


class Interface(Fact):
    name: str
    description: str = ""
    ipv4: list[str] = Field(default_factory=list)  # CIDR strings
    shutdown: bool = False
    nameif: str | None = None  # ASA
    security_level: int | None = None  # ASA
    zone: str | None = None  # zone-based firewall / VRF label
    vlan: int | None = None  # access VLAN or SVI number
    switchport_mode: str | None = None  # access | trunk | routed
    acl_in: str | None = None
    acl_out: str | None = None
    management_only: bool = False


class AclEntry(Fact):
    seq: str
    action: Literal["permit", "deny"]
    protocol: str = "ip"
    source: str = "any"
    source_port: str = ""
    destination: str = "any"
    destination_port: str = ""
    log: bool = False
    inactive: bool = False
    text: str = ""
    # Zone-based firewalls (FortiGate, SRX, PAN-OS): the zone pair this rule applies to, and its name.
    name: str = ""
    from_zone: str | None = None
    to_zone: str | None = None


class Acl(Fact):
    name: str
    kind: Literal["standard", "extended"] = "extended"
    entries: list[AclEntry] = Field(default_factory=list)


class AclBinding(Fact):
    acl: str
    target: str  # interface, nameif or "vty 0 4"
    direction: Literal["in", "out"]


class NatRule(Fact):
    kind: Literal["static", "dynamic", "pat"]
    original: str
    translated: str
    interface: str = ""


class Route(Fact):
    prefix: str
    next_hop: str
    protocol: Literal["static", "connected", "ospf", "bgp", "eigrp", "rip", "isis"]
    metric: int = 0


class RoutingPeer(Fact):
    """A dynamic-routing neighbour named in the config (BGP)."""

    protocol: Literal["bgp", "ospf"] = "bgp"
    address: str
    remote_as: str = ""
    authenticated: bool = False
    description: str = ""


class MgmtLine(Fact):
    """A VTY/console line block."""

    name: str  # e.g. "vty 0 4"
    transport_input: list[str] = Field(default_factory=list)  # ssh, telnet, all, none
    transport_explicit: bool = False
    access_class: str | None = None
    exec_timeout_minutes: float | None = None  # 0 = never
    login: str | None = None  # local | authentication list | none
    transport_line: int = 0
    access_class_line: int = 0
    exec_timeout_line: int = 0


class MgmtAccess(Fact):
    """ASA-style per-service management permission: ssh/http/telnet <net> <iface>."""

    service: Literal["ssh", "http", "https", "telnet"]  # http = unencrypted web management
    source: str
    interface: str


class Management(BaseModel):
    lines: list[MgmtLine] = Field(default_factory=list)
    access: list[MgmtAccess] = Field(default_factory=list)
    http_server: int = 0  # line number, 0 = off
    https_server: int = 0
    ssh_version: str | None = None  # "1", "2", "1.99"
    ssh_version_line: int = 0
    ssh_ciphers: list[str] = Field(default_factory=list)
    ssh_ciphers_line: int = 0


class LocalUser(Fact):
    name: str
    privilege: int | None = None
    hash_type: HashType


class AaaServer(Fact):
    protocol: Literal["tacacs+", "radius", "ldap", "other"]
    address: str
    name: str = ""


class Banner(Fact):
    kind: str  # motd | login | exec
    text: str


class Aaa(BaseModel):
    new_model: bool = False
    new_model_line: int = 0
    login_methods: list[str] = Field(default_factory=list)
    servers: list[AaaServer] = Field(default_factory=list)
    local_users: list[LocalUser] = Field(default_factory=list)
    enable_hash: HashType | None = None
    enable_line: int = 0
    password_encryption: bool = False
    banners: list[Banner] = Field(default_factory=list)


class LogHost(Fact):
    address: str
    interface: str = ""


class NtpServer(Fact):
    address: str
    key: str | None = None


class Logging(BaseModel):
    enabled: bool = True
    hosts: list[LogHost] = Field(default_factory=list)
    trap_level: str | None = None
    buffered: str | None = None
    timestamps: bool = False
    ntp_servers: list[NtpServer] = Field(default_factory=list)
    ntp_authenticate: bool = False


class SnmpCommunity(Fact):
    display: str  # "public" for well-known defaults, masked otherwise
    is_default: bool
    access: Literal["ro", "rw", "unknown"] = "ro"
    acl: str | None = None


class SnmpV3(Fact):
    name: str
    level: Literal["noauth", "auth", "priv", "unknown"] = "unknown"


class Snmp(BaseModel):
    communities: list[SnmpCommunity] = Field(default_factory=list)
    v3_groups: list[SnmpV3] = Field(default_factory=list)
    v3_users: list[SnmpV3] = Field(default_factory=list)
    hosts: list[str] = Field(default_factory=list)
    location: str = ""
    contact: str = ""


class IkePolicy(Fact):
    version: Literal["ikev1", "ikev2"]
    name: str
    encryption: list[str] = Field(default_factory=list)
    hash: list[str] = Field(default_factory=list)
    group: list[str] = Field(default_factory=list)


class TransformSet(Fact):
    name: str
    transforms: list[str]


class Crypto(BaseModel):
    ike_policies: list[IkePolicy] = Field(default_factory=list)
    transform_sets: list[TransformSet] = Field(default_factory=list)


class Wlan(Fact):
    name: str
    ssid: str
    security: list[str] = Field(default_factory=list)  # e.g. ["wpa2-psk"], ["dot1x"], ["open", "web-auth"]
    enabled: bool = True


class DeviceFacts(BaseModel):
    vendor: Literal["cisco", "fortinet", "juniper", "paloalto"]
    os: str
    version: str = ""
    hostname: str
    role: Literal["firewall", "router", "switch", "wireless"]
    site: str = ""
    interfaces: list[Interface] = Field(default_factory=list)
    acls: list[Acl] = Field(default_factory=list)
    acl_bindings: list[AclBinding] = Field(default_factory=list)
    objects: dict[str, list[str]] = Field(default_factory=dict)  # named network/service objects -> members
    nat: list[NatRule] = Field(default_factory=list)
    routes: list[Route] = Field(default_factory=list)
    peers: list[RoutingPeer] = Field(default_factory=list)
    management: Management = Field(default_factory=Management)
    aaa: Aaa = Field(default_factory=Aaa)
    logging: Logging = Field(default_factory=Logging)
    snmp: Snmp = Field(default_factory=Snmp)
    crypto: Crypto = Field(default_factory=Crypto)
    wlans: list[Wlan] = Field(default_factory=list)
    # Vulnerable-feature flags for known-vulnerability checks: True on, False off, None can't tell.
    features: dict[str, bool | None] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)
