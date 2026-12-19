"""Fix-first ranking and attack paths: which open findings create a way in, worked out from the configs.

Priority score (0-100) = severity (40) + known exploitation and ease (25) + exposure (25) + device criticality (10).
- Severity: the finding's CVSS score for the device's criticality (environmental), scaled to 40.
- Exploitation: a known exploited vulnerability (CISA KEV) scores 25 (18 when the version only possibly matches);
  a weakness that is a step on an attack path scores at least 18.
  Configuration weaknesses score by how easy they are to use, from their CVSS vector (network, low complexity,
  no privileges = easiest). No exploit-likelihood (EPSS) feed is used: the tool works offline.
- Exposure: where an attacker must be to use it, from the network model: the internet, an untrusted zone
  (guest, partner), or inside only. Management weaknesses count as internet-exposed only when the management
  service itself is reachable from the internet.
- Device criticality: high 10, medium 6, low 2.
Attack paths come from the network map's risky flows (less-trusted networks into more-trusted ones) and from
devices whose management or known-vulnerable services face the internet.
"""

from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from ..advisories import active
from . import topology as topo

TYPE_LABEL = {
    "access": "Permissive access",
    "management": "Weak management",
    "services": "Unsafe services",
    "segmentation": "Segmentation gaps",
    "hygiene": "Hardening and visibility",
}

_TYPE_BY_CHECK = {
    "ABH-FW-001": "access",
    "ABH-SEG-001": "segmentation", "ABH-SEG-002": "segmentation",
    "ABH-MGMT-001": "services", "ABH-MGMT-003": "services", "ABH-SNMP-001": "services", "ABH-SNMP-002": "services",
    "ABH-SNMP-003": "services", "ABH-CRY-002": "services",
    "ABH-MGMT-002": "management", "ABH-MGMT-004": "management", "ABH-CRY-001": "management", "ABH-SYS-001": "management",
    "ABH-AAA-001": "management", "ABH-AAA-002": "management", "ABH-AAA-003": "management", "ABH-AAA-004": "management",
    "ABH-AAA-005": "management", "ABH-WLS-001": "access", "ABH-WLS-002": "access",
}
# Weaknesses of the device's own management plane: internet exposure needs the service to be reachable from it.
_MGMT_PLANE = {"ABH-MGMT-001", "ABH-MGMT-002", "ABH-MGMT-003", "ABH-MGMT-004", "ABH-CRY-001", "ABH-SNMP-001", "ABH-SNMP-002",
               "ABH-SNMP-003", "ABH-AAA-001", "ABH-AAA-002", "ABH-AAA-003", "ABH-AAA-004", "ABH-AAA-005", "ABH-SYS-001"}

EXPOSURE_POINTS = {"internet": 25, "untrusted": 15, "internal": 5}
CRITICALITY_POINTS = {"high": 10, "medium": 6, "low": 2}
FIX_FIRST = 70
PATH_POINTS = 18

METHOD = [
    "Score out of 100: severity for this device (40) + known exploitation and how easy it is to use (25) + exposure (25) + device criticality (10).",
    "Known exploited means listed in CISA's Known Exploited Vulnerabilities catalogue, from the advisories bundled with the tool. A weakness that is a step on an attack path counts as nearly as urgent (18 of 25).",
    "Exposure comes from the network map: whether the weakness can be reached from the internet, from an untrusted zone such as guest Wi-Fi, or only from inside.",
    "Attack paths chain the risky flows on the network map with the weaknesses that allow them. Fixing a step on several paths closes all of them.",
    "Exploit-likelihood scores (EPSS) are not used: the tool works offline. They can arrive later through signed update packs.",
]


def weakness_type(check_id: str, category: str) -> str:
    if check_id.startswith("CVE-"):
        return "services"
    if check_id in _TYPE_BY_CHECK:
        return _TYPE_BY_CHECK[check_id]
    return {"Segmentation": "segmentation", "Permissive rules": "access", "Management plane": "management",
            "Authentication": "management", "Weak protocols": "services", "SNMP": "services"}.get(category, "hygiene")


def ease_points(vector: str) -> tuple[int, str]:
    """How easy a configuration weakness is to use, from its CVSS v3.1 base vector."""
    parts = dict(p.split(":", 1) for p in vector.split("/")[1:] if ":" in p)
    av, ac, pr = parts.get("AV"), parts.get("AC"), parts.get("PR")
    if av == "N" and ac == "L" and pr == "N":
        return 15, "Easy: over the network, no login needed"
    if av == "N":
        return 10 if pr in ("N", "L") else 6, "Over the network, needs some access or conditions"
    if av == "A":
        return 6, "From the same network segment"
    if av:
        return 3, "Needs local or physical access"
    return 5, "Ease not rated"


@dataclass
class DevExposure:
    internet_facing: bool
    untrusted_zone: bool
    mgmt_from_internet: bool


def device_exposure(g: topo.Graph, open_checks: dict[str, set[str]]) -> dict[str, DevExposure]:
    out = {}
    edge = {d for n in g.networks if topo.is_inet(n) for d in n.devices}
    for d in g.devices.values():
        nets = [n for n in g.networks if d.id in n.devices and not topo.is_inet(n)]
        out[d.id] = DevExposure(
            internet_facing=d.id in edge,
            untrusted_zone=any(n.trust == "untrusted" for n in nets),
            mgmt_from_internet="ABH-SEG-002" in open_checks.get(d.id, set()),
        )
    return out


def exposure_of(check_id: str, kind: str, ex: DevExposure | None) -> str:
    if ex is None:
        return "internal"
    if check_id == "ABH-SEG-002":
        return "internet"
    if check_id == "ABH-SEG-001":
        return "untrusted"
    if check_id in _MGMT_PLANE:
        return "internet" if ex.mgmt_from_internet else "untrusted" if ex.untrusted_zone and check_id == "ABH-MGMT-002" else "internal"
    if kind == "hygiene":
        return "internal"
    if ex.internet_facing:
        return "internet"
    return "untrusted" if ex.untrusted_zone else "internal"


def _kev() -> dict[str, bool]:
    return {a["cve"]: bool(a.get("kev")) for a in active()}


def compute(db: Session, assessment_id: str, g: topo.Graph) -> dict[str, Any]:
    from ..routers.findings import finding_rows

    rows = [f for f in finding_rows(db, assessment_id=assessment_id) if f.status == "open"]
    open_checks: dict[str, set[str]] = {}
    for f in rows:
        open_checks.setdefault(str(f.device_id), set()).add(f.check_id)
    dex = device_exposure(g, open_checks)
    kev = _kev()

    items: list[dict[str, Any]] = []
    for f in rows:
        did = str(f.device_id)
        kind = weakness_type(f.check_id, f.category)
        exposure = exposure_of(f.check_id, kind, dex.get(did))
        score_cvss = f.env_score if f.env_score is not None else f.cvss
        sev_pts = round(score_cvss / 10 * 40)
        is_cve = f.check_id.startswith("CVE-")
        possible = is_cve and f.detail.startswith("Possibly affected")
        known = kev.get(f.check_id) if is_cve else None
        if is_cve:
            exploit_pts = (18 if possible else 25) if known else (10 if possible else 15)
            ease = ("Known exploited (CISA KEV)" if known else "Public vulnerability") + (", version possibly affected" if possible else "")
        else:
            exploit_pts, ease = ease_points(f.cvss_vector)
        exp_pts = 0 if kind == "hygiene" else EXPOSURE_POINTS[exposure]
        crit_pts = CRITICALITY_POINTS.get(f.criticality, 6)
        parts = {"severity": sev_pts, "exploit": exploit_pts, "exposure": exp_pts, "criticality": crit_pts}
        items.append({
            "id": str(f.id), "checkId": f.check_id, "title": f.title, "detail": f.detail, "deviceId": did, "hostname": f.hostname,
            "type": kind, "severity": f.severity, "cvss": score_cvss, "cvssVector": f.cvss_vector, "knownExploited": known,
            "possiblyAffected": possible, "ease": ease, "exposure": exposure, "criticality": f.criticality, "parts": parts,
            "score": min(100, sum(parts.values())), "fix": f.remediation.summary, "cli": f.remediation.cli,
            "evidenceLine": f.evidence[0].line if f.evidence else None, "paths": 0,
        })
    paths = attack_paths(g, items, dex)
    count: dict[str, int] = {}
    for p in paths:
        for s in p["steps"]:
            if s.get("findingId"):
                count[s["findingId"]] = count.get(s["findingId"], 0) + 1
    for it in items:
        it["paths"] = count.get(it["id"], 0)
        # A step on an attack path is part of a working way in: weigh it at least as a known-exploited issue would.
        if it["paths"] and it["parts"]["exploit"] < PATH_POINTS:
            it["parts"]["exploit"] = PATH_POINTS
            it["ease"] = f"Opens {it['paths']} attack path{'s' if it['paths'] > 1 else ''} ({it['ease'].lower()})"
            it["score"] = min(100, sum(it["parts"].values()))
    # Equal scores: the one that opens more attack paths first, then the more severe.
    items.sort(key=lambda x: (-x["score"], -x["paths"], -x["cvss"], x["hostname"], x["title"]))
    for n, it in enumerate(items, 1):
        it["rank"] = n

    return {
        "summary": {
            "open": len(items),
            "fixFirst": sum(1 for i in items if i["score"] >= FIX_FIRST),
            "internet": sum(1 for i in items if i["exposure"] == "internet" and i["type"] != "hygiene"),
            "knownExploited": sum(1 for i in items if i["knownExploited"]),
            "paths": len(paths),
        },
        "fixFirstThreshold": FIX_FIRST,
        "items": items,
        "paths": paths,
        "method": METHOD,
    }


_ENABLERS = ("ABH-SEG-001", "ABH-FW-001", "ABH-SEG-002")


def _step_finding(items_by_dev: dict[str, list[dict[str, Any]]], device_id: str, rule_line: int | None) -> dict[str, Any] | None:
    """The open finding that explains why this device lets the flow through."""
    cands = [i for i in items_by_dev.get(device_id, []) if i["type"] in ("access", "segmentation")]
    if rule_line:
        exact = next((i for i in cands if i["evidenceLine"] == rule_line), None)
        if exact:
            return exact
    return next((i for i in sorted(cands, key=lambda i: (i["checkId"] not in _ENABLERS, -i["score"]))), None)


def attack_paths(g: topo.Graph, items: list[dict[str, Any]], dex: dict[str, DevExposure]) -> list[dict[str, Any]]:
    by_dev: dict[str, list[dict[str, Any]]] = {}
    for i in items:
        by_dev.setdefault(i["deviceId"], []).append(i)
    names = {n.id: n for n in g.networks}
    paths: list[dict[str, Any]] = []

    # 1. Risky flows: a less-trusted network can reach a more-trusted one.
    for f in topo.flows(g):
        if not f["risky"]:
            continue
        src, dst = names.get(f["from"]), names.get(f["to"])
        if not src or not dst:
            continue
        r = topo.trace(g, topo._probe(src), topo._probe(dst), "any", None, topo._whole(src), topo._whole(dst))
        lines = {h["deviceId"]: next((d["line"] for d in h["decisions"] if d["line"]), None) for h in r["hops"]}
        steps: list[dict[str, Any]] = [{"kind": "source", "label": _net_label(src), "networkId": src.id}]
        for did in f["path"]:
            fnd = _step_finding(by_dev, did, lines.get(did))
            dec = next((d for h in r["hops"] if h["deviceId"] == did for d in h["decisions"] if d["action"] == "permit"), None)
            steps.append({"kind": "device", "label": g.devices[did].hostname, "deviceId": did,
                          "findingId": fnd["id"] if fnd else None, "weakness": fnd["title"] if fnd else (dec["reason"] if dec else "Forwards the traffic"),
                          "line": lines.get(did)})
        steps.append({"kind": "target", "label": _net_label(dst), "networkId": dst.id})
        paths.append({"id": f"flow:{src.id}>{dst.id}", "name": f"{src.name} to {dst.name}", "kind": "flow",
                      "services": f["services"], "steps": steps})

    # 2. Device takeover: management or a known exploited service reachable from the internet.
    for did, ex in dex.items():
        dev_items = by_dev.get(did, [])
        entry = next((i for i in dev_items if i["checkId"] == "ABH-SEG-002"), None) if ex.mgmt_from_internet else None
        if entry is None and ex.internet_facing:
            entry = next((i for i in dev_items if i["knownExploited"] and not i["possiblyAffected"]), None)
        if entry is None:
            continue
        host = g.devices[did].hostname
        inet = next((n for n in g.networks if topo.is_inet(n) and did in n.devices), None)
        paths.append({"id": f"takeover:{did}", "name": f"Internet to control of {host}", "kind": "takeover", "services": [],
                      "steps": [{"kind": "source", "label": "Internet", "networkId": inet.id if inet else None},
                                {"kind": "device", "label": host, "deviceId": did, "findingId": entry["id"], "weakness": entry["title"],
                                 "line": entry["evidenceLine"]},
                                {"kind": "target", "label": f"Full control of {host}"}]})
    return paths


def _net_label(n: topo.NetNode) -> str:
    return "Internet" if topo.is_inet(n) else f"{n.name} ({n.cidr})"

