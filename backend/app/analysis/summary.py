"""Assessment-level views: exposure across devices and the dashboard summary."""

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Assessment, Device, Finding
from ..parsing.model import DeviceFacts
from . import compliance as comp
from .exposure import exposure_severity, matrix_for, nat_public_address, ports_of, real_destination, service_of

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
MODEL_NOTES = [
    "Zones come from interface names (ASA nameif) and addresses; the zone with the default route stands for the internet.",
    "Traffic is checked against each zone's inbound access rules, first match wins. A permit hidden behind an earlier deny is not counted.",
    "Outbound ACLs on the destination interface are applied too: a permit only counts if the outbound ACL also lets it through.",
    "Without an inbound ACL, an ASA allows traffic only to lower security levels; a router allows everything.",
    "Not yet modelled: NAT exemptions, inspection policies, VPN filters and routing between devices.",
]


def _target(f: DeviceFacts, token: str) -> str:
    real = real_destination(f, token)
    members = f.objects.get(real)
    shown = f"{real} ({', '.join(members[:2])}{'…' if len(members) > 2 else ''})" if members else real
    public = nat_public_address(f, real) or (token if real != token else None)
    return shown + (f", published as {public}" if public else "")


def exposure(db: Session, assessment_id: str) -> dict[str, Any]:
    devices = list(db.scalars(select(Device).where(Device.assessment_id == assessment_id).order_by(Device.hostname)))
    out_devices, exposed, gaps = [], [], 0
    for d in devices:
        if d.role not in ("firewall", "router") or not d.model:
            continue
        f = DeviceFacts.model_validate(d.model)
        zones, cells = matrix_for(f)
        if len(zones) < 2 or (d.role == "router" and not any(z.untrusted for z in zones)):
            continue
        levels = {z.name: z.level for z in zones}
        matrix = {a: {b: {"access": c.access, "rules": c.rules, "services": c.services, "acl": c.acl} for b, c in row.items()}
                  for a, row in cells.items()}
        gaps += sum(1 for a, row in cells.items() for b, c in row.items() if c.access == "allowed" and levels[a] < levels[b])
        out_devices.append({
            "deviceId": str(d.id), "hostname": d.hostname,
            "zones": [{"name": z.name, "level": z.level, "default": z.default, "interfaces": z.interfaces,
                       "networks": [str(n) for n in z.nets][:12]} for z in sorted(zones, key=lambda z: z.level)],
            "matrix": matrix,
        })
        # Everything reachable from an untrusted zone, one entry per rule.
        for z in (z for z in zones if z.untrusted):
            by_line: dict[int, dict[str, Any]] = {}
            for b, c in cells[z.name].items():
                for e in c.permits:
                    item = by_line.setdefault(e.line, {
                        "id": f"{d.id}:{e.line}", "deviceId": str(d.id), "hostname": d.hostname, "fromZone": z.name,
                        "target": _target(f, e.destination) if e.destination != "any" else "any address",
                        "reaches": [], "service": service_of(f, e),
                        "port": ",".join(ports_of(f, e.destination_port)) or ("any" if e.protocol in ("ip", "any") else e.protocol),
                        "rule": f"rule {e.seq} ({e.name})" if e.name else f"{c.acl} rule {e.seq}", "line": e.line,
                        "severity": exposure_severity(f, e),
                    })
                    item["reaches"].append(b)
            exposed += by_line.values()

    mgmt = db.execute(select(Finding, Device).join(Device, Device.id == Finding.device_id)
                      .where(Finding.assessment_id == assessment_id, Finding.check_id == "ABH-SEG-002", Finding.status == "open"))
    for fnd, d in mgmt:
        exposed.append({"id": f"mgmt:{fnd.id}", "deviceId": str(d.id), "hostname": d.hostname, "fromZone": "internet",
                        "target": f"{d.hostname} (device management)", "reaches": [], "service": "management", "port": "",
                        "rule": fnd.detail, "line": fnd.evidence[0]["line"] if fnd.evidence else None, "severity": "critical"})
    exposed.sort(key=lambda x: (SEV_ORDER.index(x["severity"]), x["hostname"], x["line"] or 0))
    return {"devices": out_devices, "exposedServices": exposed, "segmentationGaps": gaps, "notes": MODEL_NOTES}


def counts(db: Session, assessment_id: str) -> dict[str, Any]:
    """Device and open-finding counts (with severity overrides) plus overall compliance."""
    from ..routers.findings import finding_rows

    findings = [f for f in finding_rows(db, assessment_id=assessment_id) if f.status == "open"]
    by_sev = {s: 0 for s in SEV_ORDER}
    by_cat: dict[str, int] = {}
    for f in findings:
        by_sev[f.severity] += 1
        by_cat[f.category] = by_cat.get(f.category, 0) + 1
    devices = db.scalars(select(Device).where(Device.assessment_id == assessment_id)).all()
    c = comp.compute(db, assessment_id)
    return {"devices": len(devices), "open": len(findings), "crit_high": by_sev["critical"] + by_sev["high"],
            "by_sev": by_sev, "by_cat": by_cat, "compliance": c}


def dashboard(db: Session, assessment_id: str) -> dict[str, Any]:
    from ..routers.configs import _device_rows

    a = db.get(Assessment, assessment_id)
    assert a is not None
    now = counts(db, assessment_id)
    prev_a = db.get(Assessment, a.previous_assessment_id) if a.previous_assessment_id else None
    prev = counts(db, prev_a.id) if prev_a else None
    rows = _device_rows(db, assessment_id)
    ex = exposure(db, assessment_id)
    c: comp.Compliance = now["compliance"]
    return {
        "devices": now["devices"], "devicesPrev": prev["devices"] if prev else 0,
        "openFindings": now["open"], "openFindingsPrev": prev["open"] if prev else 0,
        "criticalHigh": now["crit_high"], "criticalHighPrev": prev["crit_high"] if prev else 0,
        "compliancePct": c.overall_pct or 0,
        "compliancePctPrev": (prev["compliance"].overall_pct or 0) if prev else 0,
        "bySeverity": now["by_sev"],
        "byCategory": sorted(({"category": k, "count": v} for k, v in now["by_cat"].items()), key=lambda x: -x["count"]),
        "riskiestDevices": [r.model_dump(mode="json", by_alias=True) for r in sorted(rows, key=lambda r: -r.risk_score)[:5] if r.analysed_at],
        "frameworks": [fw.summary() for fw in c.frameworks],
        "exposedCount": sum(1 for e in ex["exposedServices"] if e["severity"] in ("critical", "high")),
        "segmentationGaps": ex["segmentationGaps"],
        "previousAssessmentName": prev_a.name if prev_a else None,
    }
