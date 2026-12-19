"""Known-vulnerability matching: version parsing per vendor, fix branches, feature conditions, advisory file checks."""

import pytest

from app.advisories import active, match, parse_version, validate


def hit(os, version):
    return sorted((a["cve"], m.status) for a in active() if (m := match(a, os, version)))


@pytest.mark.parametrize(("os", "raw", "parts", "precise"), [
    ("ASA", "9.12(4)", (9, 12, 4, 0), True), ("ASA", "9.16(4)85", (9, 16, 4, 85), True), ("ASA", "9.16.4.85", (9, 16, 4, 85), True),
    ("IOS XE", "17.9.4a", (17, 9, 4, 1), True), ("IOS XE", "17.6", (17, 6, 0, 0), False),
    ("Junos OS", "21.4R3-S5", (21, 4, 3, 5), True), ("Junos OS", "21.4R3.15", (21, 4, 3, 0), True),
    ("PAN-OS", "10.2.9-h1", (10, 2, 9, 1), True), ("PAN-OS", "10.2.0", (10, 2, 0, 0), False), ("FortiOS", "7.2.8", (7, 2, 8, 0), True),
])
def test_parse_version(os, raw, parts, precise):
    v = parse_version(os, raw)
    assert v and v.parts == parts and v.precise is precise


def test_matching_rules():
    assert hit("ASA", "9.12(4)72") == []  # at the fix
    assert ("CVE-2025-20333", "affected") in hit("ASA", "9.12(4)")
    assert ("CVE-2020-3452", "affected") not in hit("ASA", "9.12(4)")  # 9.12.4 is past that fix
    assert hit("IOS XE", "17.6") == [("CVE-2023-20198", "possible")]
    assert hit("IOS XE", "17.9.4a") == []
    assert ("CVE-2024-3400", "affected") not in hit("PAN-OS", "10.2.8-h3")  # hotfix on its own branch
    assert ("CVE-2024-3400", "affected") in hit("PAN-OS", "10.2.8-h2")
    assert ("CVE-2023-36845", "affected") in hit("Junos OS", "19.4R3-S9")  # vendor: every release before 20.4R3-S9
    assert hit("FortiOS", "7.2.8") == [] and ("CVE-2024-21762", "affected") in hit("FortiOS", "7.2.6")
    assert hit("NX-OS", "9.3(10)") == []


def test_every_bundled_advisory_is_sourced():
    for a in active():
        assert a["sources"][0].startswith("https://") and a["cvss_score"] > 0
    with pytest.raises(ValueError):
        validate([{"cve": "CVE-1", "vendor": "cisco"}])
