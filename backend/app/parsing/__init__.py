"""Config import: detect the vendor, parse into DeviceFacts, report a clear status."""

import logging
from dataclasses import dataclass, field

from .asa import parse_asa
from .detect import Detection, decode, detect, looks_binary
from .fortios import parse_fortios
from .ios import parse_ios
from .junos import parse_junos
from .model import DeviceFacts
from .panos import parse_panos
from .peers import peers_of

log = logging.getLogger(__name__)

MAX_BYTES = 20 * 1024 * 1024
VENDOR_NAMES = {"cisco": "Cisco", "fortinet": "Fortinet", "juniper": "Juniper", "paloalto": "Palo Alto Networks"}
SUPPORTED = {"cisco", "fortinet", "juniper", "paloalto"}


@dataclass
class ParseOutcome:
    detection: Detection
    status: str  # parsed | warnings | failed
    message: str
    facts: DeviceFacts | None = None
    warnings: list[str] = field(default_factory=list)


def parse_config(data: bytes) -> ParseOutcome:
    if not data.strip():
        return ParseOutcome(Detection(None, None), "failed", "The file is empty.")
    if looks_binary(data):
        return ParseOutcome(Detection(None, None), "failed", "This looks like a binary file, not a text configuration export.")
    text = decode(data)
    det = detect(text)
    if not det.vendor:
        return ParseOutcome(det, "failed", "Couldn't recognise the vendor. Export the full running configuration as text and try again.")
    if det.vendor not in SUPPORTED:
        return ParseOutcome(det, "failed", f"Detected {det.os}. Parsing {VENDOR_NAMES[det.vendor]} configurations arrives in a later update.")
    try:
        if det.vendor == "fortinet":
            facts = parse_fortios(text, det)
        elif det.vendor == "juniper":
            facts = parse_junos(text, det)
        elif det.vendor == "paloalto":
            facts = parse_panos(text, det)
        else:
            facts = parse_asa(text, det) if det.os == "ASA" else parse_ios(text, det)
    except Exception:
        log.exception("parser failed")
        return ParseOutcome(det, "failed", f"Detected {det.os}, but the parser hit an error on this file. It has been kept so it can be re-parsed later.")
    try:
        facts.peers = peers_of(facts, text)
    except Exception:
        log.exception("routing peer extraction failed")
    if not det.hostname:
        facts.warnings.append("No hostname found; the file name is used instead.")
    status = "warnings" if facts.warnings else "parsed"
    return ParseOutcome(det, status, "Parsed with warnings" if facts.warnings else "Parsed", facts, list(facts.warnings))
