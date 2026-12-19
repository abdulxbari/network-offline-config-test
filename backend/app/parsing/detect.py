"""Recognise the vendor and OS of a configuration file from its content."""

import re
from dataclasses import dataclass


@dataclass
class Detection:
    vendor: str | None  # cisco | fortinet | juniper | paloalto
    os: str | None  # "IOS", "IOS XE", "NX-OS", "ASA", "FortiOS", "Junos OS", "PAN-OS"
    version: str = ""
    hostname: str | None = None


def _m(pattern: str, text: str, flags: int = re.MULTILINE) -> str | None:
    m = re.search(pattern, text, flags)
    return m.group(1).strip() if m else None


def detect(text: str) -> Detection:
    head = text[:200_000]
    if re.search(r"^ASA Version ", head, re.MULTILINE) or re.search(r"^: Saved\s*$", head, re.MULTILINE) and "nameif" in head:
        return Detection("cisco", "ASA", _m(r"^ASA Version (\S+)", head) or "", _m(r"^hostname (\S+)", head))
    if "#config-version=" in head or re.search(r"^config system global\s*$", head, re.MULTILINE):
        ver = _m(r"#config-version=[A-Z0-9]+-([\d.]+)-", head) or ""
        return Detection("fortinet", "FortiOS", ver, _m(r'set hostname "?([^"\n]+)"?', head))
    if re.search(r"<config\b[^>]*version=", head) and "<devices>" in head:
        return Detection("paloalto", "PAN-OS", _m(r'<config\b[^>]*version="([^"]+)"', head) or "", _m(r"<hostname>([^<]+)<", head))
    if re.search(r"^set (system|interfaces|security|snmp|policy-options) ", head, re.MULTILINE) or re.search(r"^system \{", head, re.MULTILINE):
        return Detection("juniper", "Junos OS", _m(r"^(?:set )?version (\S+?);?$", head) or "", _m(r"host-name (\S+?);?$", head))
    if re.search(r"^hostname \S+", head, re.MULTILINE):
        host = _m(r"^hostname (\S+)", head)
        if re.search(r"^!Command: show running-config", head, re.MULTILINE) or re.search(r"^feature \S+", head, re.MULTILINE):
            return Detection("cisco", "NX-OS", _m(r"^version (\S+)", head) or "", host)
        if re.search(r"^(interface |line vty|version \d)", head, re.MULTILINE):
            ver = _m(r"^version (\S+)", head) or ""
            major = int(ver.split(".")[0]) if ver[:2].isdigit() or ver[:1].isdigit() else 0
            return Detection("cisco", "IOS XE" if major >= 16 else "IOS", ver, host)
    return Detection(None, None)


def looks_binary(data: bytes) -> bool:
    # UTF-16 text (some Windows tools save exports this way) is full of zero bytes but is still text.
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return False
    return b"\x00" in data[:8192]


def decode(data: bytes) -> str:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")
