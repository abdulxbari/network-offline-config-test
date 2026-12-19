"""Known-vulnerability (CVE) matching against the OS version read from each configuration.

The advisory data (data.json) is a curated set of vendor advisories, each verified against the vendor's PSIRT page and
NVD (sources are listed per entry). It ships with the product and can be replaced offline by an admin with a newer file.

Matching:
  * The version string from the config is parsed per vendor (ASA 9.12(4)72, IOS XE 17.9.4a, FortiOS 7.2.8,
    Junos 21.4R3-S5, PAN-OS 10.2.9-h1) into a comparable tuple.
  * A device is AFFECTED when its release train is listed and its version is below the fix for that train, and
    POSSIBLY AFFECTED when the config only gives the train (IOS XE running-configs show "17.6", PAN-OS shows the
    config schema version) and that train has affected releases: the engineer confirms with "show version".
  * "also_fixed" lists earlier maintenance builds that also carry the fix (Junos service releases, PAN-OS hotfixes):
    a version at or above one of those on its own branch is not affected.
  * Many advisories only matter when a feature is on (web UI, SSL-VPN, GlobalProtect…). When the config shows the
    feature is off, the device is not flagged; when it can't be told, the finding says so.
"""

import json
import re
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any

HERE = Path(__file__).parent

# Check catalogue ids are the CVE ids; platform key → our CLI platform key for remediation text.
OS_PLATFORM = {"IOS XE": "ios", "ASA": "asa", "NX-OS": "nxos", "FortiOS": "fortinet", "Junos OS": "juniper", "PAN-OS": "paloalto"}


@cache
def bundled() -> list[dict[str, Any]]:
    return json.loads((HERE / "data.json").read_text())


def override_path() -> Path:
    from ..config import get_settings

    return get_settings().data_dir / "advisories.json"


_ACTIVE: tuple[float, list[dict[str, Any]]] | None = None


def active() -> list[dict[str, Any]]:
    """The advisories in use: an admin-imported file (data_dir/advisories.json) if present, else the bundled set."""
    global _ACTIVE
    p = override_path()
    mtime = p.stat().st_mtime if p.is_file() else 0.0
    if _ACTIVE is None or _ACTIVE[0] != mtime:
        _ACTIVE = (mtime, validate(json.loads(p.read_text())) if mtime else bundled())
    return _ACTIVE[1]


def validate(entries: Any) -> list[dict[str, Any]]:
    """Check an advisory file before it is used (bundled or uploaded by an admin)."""
    if not isinstance(entries, list) or not entries:
        raise ValueError("The advisory file must be a non-empty JSON list.")
    for e in entries:
        missing = {"cve", "vendor", "os", "title", "cvss_score", "affected", "condition_key", "sources"} - set(e)
        if missing:
            raise ValueError(f"{e.get('cve', '?')}: missing {', '.join(sorted(missing))}.")
        if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", e["cve"]):
            raise ValueError(f"{e['cve']}: not a CVE id.")
        if e["os"] not in OS_PLATFORM:
            raise ValueError(f"{e['cve']}: unknown OS {e['os']!r}.")
        if not e["sources"]:
            raise ValueError(f"{e['cve']}: at least one source URL is required.")
        for t in e["affected"]:
            if "train" not in t:
                raise ValueError(f"{e['cve']}: every affected entry needs a train.")
    return entries


# ---------------------------------------------------------------- versions
@dataclass(frozen=True)
class Version:
    parts: tuple[int, ...]  # comparable
    train: str  # "17.9", "9.12", "7.2", "21.4", "10.2"
    branch: tuple[int, ...]  # maintenance branch, for also_fixed (PAN-OS 10.2.8, Junos 22.3R2)
    precise: bool  # False when the config only gives the train


def parse_version(os: str, raw: str | None) -> Version | None:
    if not raw:
        return None
    v = raw.strip()
    if os == "ASA":  # 9.12(4)72 → 9.12.4.72 ; fixed form 9.12.4.72
        m = re.match(r"(\d+)\.(\d+)(?:\((\d+)\)(\d+)?|\.(\d+)(?:\.(\d+))?)?", v)
        if not m:
            return None
        a, b = int(m[1]), int(m[2])
        c = int(m[3] or m[5] or 0)
        d = int(m[4] or m[6] or 0)
        precise = bool(m[3] or m[5])
        return Version((a, b, c, d), f"{a}.{b}", (a, b, c), precise)
    if os == "Junos OS":  # 21.4R3-S5.4 / 21.4R3.15
        m = re.match(r"(\d+)\.(\d+)(?:[RX](\d+)(?:-S(\d+))?)?", v)
        if not m:
            return None
        a, b = int(m[1]), int(m[2])
        r, s = int(m[3] or 0), int(m[4] or 0)
        return Version((a, b, r, s), f"{a}.{b}", (a, b, r), m[3] is not None)
    if os == "PAN-OS":  # 10.2.9-h1
        m = re.match(r"(\d+)\.(\d+)(?:\.(\d+))?(?:-h(\d+))?", v)
        if not m:
            return None
        a, b, c, h = int(m[1]), int(m[2]), int(m[3] or 0), int(m[4] or 0)
        # Exports carry the config schema version (x.y.0), not the running release: x.y.0 without a hotfix is the train only.
        return Version((a, b, c, h), f"{a}.{b}", (a, b, c), m[3] is not None and not (c == 0 and m[4] is None))
    # IOS XE / NX-OS / FortiOS: 17.9.4a, 9.3(10), 7.2.8
    m = re.match(r"(\d+)\.(\d+)(?:[.(](\d+)\)?([a-z])?)?", v)
    if not m:
        return None
    a, b = int(m[1]), int(m[2])
    c = int(m[3] or 0)
    letter = ord(m[4]) - 96 if m[4] else 0
    return Version((a, b, c, letter), f"{a}.{b}", (a, b, c), m[3] is not None)


def _ge(os: str, v: Version, ref: str | None) -> bool:
    r = parse_version(os, ref)
    return r is not None and v.parts >= r.parts


def _branch_fixed(os: str, v: Version, also: list[str]) -> bool:
    for x in also:
        r = parse_version(os, x)
        if r and r.branch == v.branch and v.parts >= r.parts:
            return True
    return False


@dataclass
class Match:
    advisory: dict[str, Any]
    status: str  # affected | possible
    fixed: str | None  # first fixed release on the device's train, if any
    note: str


def match(adv: dict[str, Any], os: str, version: str | None) -> Match | None:
    if adv["os"] != os:
        return None
    v = parse_version(os, version)
    if v is None:
        return None
    trains = {t["train"]: t for t in adv["affected"]}
    t = trains.get(v.train)
    if t is None:
        # Not listed. Some advisories cover every earlier release (e.g. "all versions before 20.4R3-S9").
        oldest = min((parse_version(os, k + ".0") or v for k in trains), key=lambda x: x.parts, default=None)
        if adv.get("affects_older_trains") and oldest and v.parts[:2] < oldest.parts[:2]:
            return Match(adv, "affected", None, f"{os} {v.train} is older than every release the vendor lists and has no fix: upgrade to a supported train.")
        return None
    if not v.precise:
        # Only the train is known: anything below the fix might be affected.
        return Match(adv, "possible", t.get("fixed"),
                     f"The configuration shows {os} {version} without the maintenance release; "
                     f"releases before {t['fixed']} on this train are affected. Confirm the exact version with 'show version'."
                     if t.get("fixed") else f"All {os} {v.train} releases are affected and no fix is listed: upgrade to a fixed train.")
    if t.get("introduced") and not _ge(os, v, t["introduced"]):
        return None
    if t.get("fixed") and _ge(os, v, t["fixed"]):
        return None
    if _branch_fixed(os, v, t.get("also_fixed") or []):
        return None
    return Match(adv, "affected", t.get("fixed"),
                 f"{os} {version} is below the fixed release {t['fixed']}." if t.get("fixed") else f"No fixed release on the {v.train} train: upgrade to a fixed train.")


# ---------------------------------------------------------------- feature conditions (from the raw config)
def feature(key: str, os: str, text: str, mgmt_services: set[str]) -> bool | None:
    """True/False when the config shows whether the vulnerable feature is on; None when it can't be told."""
    if key in (None, "none"):
        return True
    if key == "http_server":
        on = re.search(r"^ip http (secure-)?server\s*$", text, re.MULTILINE) is not None
        return on
    if key == "webvpn":
        block = re.search(r"^webvpn\s*\n((?:[ \t]+.*\n?)*)", text, re.MULTILINE)
        return bool(block and re.search(r"^\s+(enable \S+|anyconnect enable)", block.group(1), re.MULTILINE))
    if key == "ssl_vpn":
        block = re.search(r"^config vpn ssl settings\s*\n(.*?)^end", text, re.MULTILINE | re.DOTALL)
        if not block:
            return False
        return "set status disable" not in block.group(1) and "set source-interface" in block.group(1)
    if key == "globalprotect":
        return bool(re.search(r"<global-protect-(portal|gateway)>\s*<entry", text))
    if key == "jweb":
        return bool(re.search(r"(^|\s)web-management(\s|\{|$)", text, re.MULTILINE))
    if key == "mgmt_web":
        if os == "PAN-OS":
            return None  # the management web UI is on by default; exposure depends on the management network
        return bool(mgmt_services & {"http", "https"})
    return None


FEATURE_KEYS = ("http_server", "webvpn", "ssl_vpn", "globalprotect", "jweb", "mgmt_web")


def features_of(facts: Any, text: str) -> dict[str, bool | None]:
    services = {a.service for a in facts.management.access}
    if facts.management.http_server:
        services.add("http")
    if facts.management.https_server:
        services.add("https")
    return {k: feature(k, facts.os, text, services) for k in FEATURE_KEYS}
