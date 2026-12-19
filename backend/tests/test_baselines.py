"""Hardening baselines: rules from a golden config, deviations per device, findings in runs, import/export."""

import csv
import io
from pathlib import Path

from app import baselines as bl

from .conftest import login
from .test_network import EDGE

FIX = Path(__file__).parent / "fixtures"
CSRF = {"X-Requested-With": "abh2"}
TELNET = EDGE.replace(b"end\n", b"line vty 0 4\n exec-timeout 0 0\n transport input telnet ssh\nline vty 5 15\n exec-timeout 5 0\n transport input ssh\n!\nend\n")
RULES = [
    {"kind": "required", "pattern": "service password-encryption"},
    {"kind": "forbidden", "pattern": "ip http server"},
    {"kind": "required", "pattern": "transport input ssh", "scope": "line vty"},
    {"kind": "value", "pattern": "exec-timeout {n} 0", "scope": "line vty", "op": "le", "value": 10, "zeroUnlimited": True},
]


def test_evaluate_scopes_values_and_regex():
    text = TELNET.decode() + "ip http server\n"
    rules = [{"id": f"r{i}", **r} for i, r in enumerate(RULES)] + [{"id": "rx", "kind": "forbidden", "pattern": r"^snmp-server community \S+ RW", "regex": True}]
    total, met, devs = bl.evaluate(rules, text, "cisco")
    kinds = sorted((d.rule_id, d.kind, d.scope) for d in devs)
    # Missing password-encryption; http server present; vty 0 4 lacks ssh-only and never times out. vty 5 15 is fine.
    assert ("r0", "missing", "") in kinds and ("r1", "forbidden", "") in kinds
    assert ("r2", "missing", "line vty 0 4") in kinds and ("r3", "value", "line vty 0 4") in kinds
    assert not any(s == "line vty 5 15" for _r, _k, s in kinds)
    assert total == 1 + 1 + 2 + 2 + 1 and met == total - 4
    fix = next(d.fix for d in devs if d.rule_id == "r1")
    assert fix == "no ip http server"


def test_suggestions_skip_secrets_and_device_specifics():
    s = bl.suggest((FIX / "ios-xe-router.cfg").read_text())
    by_text = {x["text"]: x for x in s}
    assert by_text["hostname rtr-wan-core-01"]["kind"] == "ignore"
    assert all(x["kind"] == "ignore" for x in s if "password 7" in x["text"] or "secret" in x["text"])
    vty = next(x for x in s if x["scope"] == "line vty" and x["text"].startswith("exec-timeout"))
    assert vty["kind"] == "value" and vty["pattern"] == "exec-timeout {n} 0" and vty["op"] == "le" and vty["zeroUnlimited"]
    assert not any(x["kind"] != "ignore" and x["text"].startswith("Authorised access") for x in s)  # banner text


def _setup(client) -> tuple[str, str]:
    login(client, "auditor")
    sug = client.post("/api/baselines/suggest", files={"file": ("golden.cfg", EDGE)}, headers=CSRF).json()
    b = client.post("/api/baselines", json={"name": "Corporate edge", "platform": sug["platform"], "roles": [], "hostnamePattern": "edge-*",
                                            "rules": RULES}, headers=CSRF)
    assert b.status_code == 201, b.text
    aid = client.post("/api/assessments", json={"name": "Base", "client": "Acme"}, headers=CSRF).json()["id"]
    assert client.post(f"/api/assessments/{aid}/configs", files={"file": ("edge.cfg", TELNET)}, headers=CSRF).status_code == 201
    return aid, b.json()["id"]


def test_baseline_deviations_become_findings_and_results(client):
    aid, bid = _setup(client)
    findings = [f for f in client.get(f"/api/assessments/{aid}/findings").json() if f["checkId"] == "ABH-BASE-001"]
    assert len(findings) == 3  # password-encryption, vty 0 4 transport, vty 0 4 timeout
    assert all(f["detail"].startswith("Corporate edge:") and f["severity"] == "medium" for f in findings)
    r = client.get(f"/api/assessments/{aid}/baselines").json()
    dev = r["devices"][0]
    assert r["covered"] == 1 and dev["baselines"][0]["id"] == bid and dev["baselines"][0]["pct"] < 100
    assert len(dev["baselines"][0]["deviations"]) == 3
    rows = list(csv.reader(io.StringIO(client.get(f"/api/assessments/{aid}/baselines/deviations.csv").text)))
    assert rows[0][:2] == ["Device", "Baseline"] and len(rows) == 4
    assert rows[1][-1].startswith(("service", "line vty"))  # the fix commands, multi-line cells kept intact
    # Hostname pattern: a baseline for "core-*" doesn't apply to edge-rtr-01.
    client.put(f"/api/baselines/{bid}", json={"name": "Corporate edge", "platform": dev["os"], "hostnamePattern": "core-*", "rules": RULES}, headers=CSRF)
    assert client.get(f"/api/assessments/{aid}/baselines").json()["covered"] == 0


def test_validation_flags_drift_from_baseline(client):
    aid, _bid = _setup(client)
    dev = client.get(f"/api/assessments/{aid}/devices").json()[0]
    drift = TELNET.replace(b"ip route 0.0.0.0", b"ip http server\nip route 0.0.0.0")
    v = client.post(f"/api/assessments/{aid}/devices/{dev['id']}/validate", data={"text": drift.decode(), "failOn": "any"}, headers=CSRF).json()
    assert any(f["checkId"] == "ABH-BASE-001" and "forbidden" in f["detail"] for f in v["newFindings"])


def test_export_import_validation_and_delete(client):
    _aid, bid = _setup(client)
    exp = client.get(f"/api/baselines/{bid}/export")
    assert exp.status_code == 200 and exp.json()["format"] == "abh2-baseline/1"
    imp = client.post("/api/baselines/import", files={"file": ("b.json", exp.content)}, headers=CSRF)
    assert imp.status_code == 201 and imp.json()["source"] == "imported" and imp.json()["ruleCounts"] == {"required": 2, "forbidden": 1, "value": 1}
    bad = client.post("/api/baselines", json={"name": "Bad", "platform": "IOS", "rules": [{"kind": "value", "pattern": "exec-timeout 5 0", "op": "le", "value": 5}]},
                      headers=CSRF)
    assert bad.status_code == 422 and "{n}" in bad.text
    assert client.post("/api/baselines/import", files={"file": ("x.json", b"{}")}, headers=CSRF).status_code == 422
    assert client.delete(f"/api/baselines/{bid}", headers=CSRF).status_code == 403
    login(client, "admin")
    assert client.delete(f"/api/baselines/{bid}", headers=CSRF).status_code == 204
    assert len(client.get("/api/baselines").json()) == 1
