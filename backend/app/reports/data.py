"""Collect everything a report shows into one plain structure. Every template and output format renders this same data.

Templates (`ReportOptions.type`):
  executive    Executive summary: overall rating, key risks, strategic recommendations, 30/60/90-day roadmap.
  technical    Full technical audit: scope and method, risk rating method, every finding with evidence and fix, appendices.
  compliance   Compliance assessment per framework: statement of result and the control-by-control matrix.
  remediation  Remediation plan: prioritised action register with due dates and a per-device change plan.

Nothing here is invented: every figure comes from the assessment's configs, checks, findings and compliance mapping.
"""

from collections import Counter
from datetime import UTC, date, datetime, timedelta
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import __version__ as TOOL_VERSION
from ..analysis import compliance as comp
from ..analysis.summary import MODEL_NOTES, dashboard, exposure
from ..checks.catalog import CHECK_BY_ID, CHECKS
from ..models import Assessment, ConfigFile, Device, FindingStatusChange, Job, User
from ..routers.configs import _device_rows
from ..routers.findings import finding_rows
from .diagram import trend_chart, zone_diagram

REPORT_TYPES = ("executive", "technical", "compliance", "remediation")
SEV = ["critical", "high", "medium", "low", "info"]
SEV_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Informational"}
VENDOR = {"cisco": "Cisco", "fortinet": "Fortinet", "juniper": "Juniper", "paloalto": "Palo Alto Networks"}

TEMPLATE_NAME = {
    "executive": "Executive summary",
    "technical": "Technical security audit report",
    "compliance": "Compliance assessment report",
    "remediation": "Remediation plan",
    "device": "Device hardening report",
    "changes": "Changes since the last assessment",
}
TEMPLATE_CODE = {"executive": "EXS", "technical": "TAR", "compliance": "CAR", "remediation": "RMP", "device": "DHR", "changes": "CHG"}

# Severity bands follow CVSS v3.1 qualitative ratings; target fix times are this report's recommendation.
RATING = [
    {"severity": "critical", "label": "Critical", "cvss": "9.0 – 10.0", "days": 7, "priority": "P1",
     "meaning": "Directly exploitable weakness that can give an attacker control of the device or open a path into trusted networks."},
    {"severity": "high", "label": "High", "cvss": "7.0 – 8.9", "days": 30, "priority": "P2",
     "meaning": "Serious weakness that significantly lowers the security of the device or the network it protects."},
    {"severity": "medium", "label": "Medium", "cvss": "4.0 – 6.9", "days": 90, "priority": "P3",
     "meaning": "Weakness that needs other conditions to be exploited, or that weakens detection and response."},
    {"severity": "low", "label": "Low", "cvss": "0.1 – 3.9", "days": 180, "priority": "P4",
     "meaning": "Deviation from good practice with limited direct risk."},
    {"severity": "info", "label": "Informational", "cvss": "0.0", "days": None, "priority": "P5",
     "meaning": "Observation for awareness. No action required."},
]
RATING_BY = {r["severity"]: r for r in RATING}

FRAMEWORK_REF = {
    "cis": "CIS Benchmarks for network devices (configuration hardening baselines)",
    "pci": "PCI DSS v4.0.1, requirements 1, 2, 4, 8 and 10 as they apply to network security controls",
    "nist": "NIST SP 800-53 Rev. 5 security and privacy controls",
    "iso": "ISO/IEC 27001:2022 Annex A technological controls",
}

# A strategic recommendation for each category of weakness, used in the executive summary.
STRATEGY = {
    "Segmentation": ("Enforce network segmentation", "Close the open paths from less-trusted zones into internal and sensitive networks, and review zone policies against a documented segmentation design."),
    "Management plane": ("Isolate device management", "Restrict administrative access to a dedicated management network or jump hosts, with idle timeouts and no exposure to untrusted networks."),
    "Weak protocols": ("Retire clear-text and legacy protocols", "Replace Telnet, HTTP and SNMPv1/v2c with SSH, HTTPS and SNMPv3 across the estate."),
    "Authentication": ("Centralise and strengthen authentication", "Use TACACS+ or RADIUS with named accounts, store local credentials with strong hashes, and keep one break-glass account."),
    "Permissive rules": ("Apply least privilege to firewall rules", "Replace any-to-any and broad service rules with rules that name sources, destinations and ports, and review them on a schedule."),
    "Rule hygiene": ("Clean up rule bases", "Remove shadowed and redundant rules so the policy that is enforced is the policy that is reviewed."),
    "Logging & monitoring": ("Improve logging and time synchronisation", "Send logs from every device to a central collector, log permitted traffic on key rules, and synchronise time with authenticated NTP."),
    "SNMP": ("Secure network monitoring", "Move to SNMPv3 with authentication and privacy, remove default communities and restrict SNMP to monitoring hosts."),
    "Cryptography": ("Modernise cryptography", "Remove weak ciphers, hashes and Diffie-Hellman groups from SSH and VPN configurations."),
}


class ReportOptions(BaseModel):
    type: str = Field(default="executive", pattern="^(executive|technical|compliance|remediation|device|changes)$")
    device_ids: list[str] = Field(default_factory=list, max_length=500)  # device report: these devices only (empty: all)
    frameworks: list[str] = Field(default_factory=lambda: ["cis", "pci", "nist", "iso"])
    min_severity: str = Field(default="medium", pattern="^(critical|high|medium|low|info)$")
    include_evidence: bool = True
    include_remediation: bool = True
    client_name: str = Field(default="", max_length=200)
    prepared_by: str = Field(default="", max_length=200)  # empty: the organisation name from Settings → Branding
    # Document control
    classification: str = Field(default="Confidential", pattern="^(Confidential|Restricted|Internal)$")
    version: str = Field(default="", max_length=20)  # empty: numbered automatically (document control)
    reviewed_by: str = Field(default="", max_length=200)
    approved_by: str = Field(default="", max_length=200)


def _reason(db: Session, finding_id: Any, status: str) -> dict[str, str]:
    row = db.execute(select(FindingStatusChange, User.name).outerjoin(User, User.id == FindingStatusChange.user_id)
                     .where(FindingStatusChange.finding_id == finding_id, FindingStatusChange.to_status == status)
                     .order_by(FindingStatusChange.at.desc()).limit(1)).first()
    if not row:
        return {"comment": "", "by": "", "at": ""}
    h, name = row
    return {"comment": h.comment, "by": name or "", "at": h.at.strftime("%d %b %Y")}


def _d(x: date | datetime) -> str:
    return x.strftime("%d %b %Y")


def _overall(by_sev: dict[str, int], gaps: int) -> dict[str, str]:
    """One rating for the whole estate: driven by the worst open finding, raised by open segmentation paths."""
    if by_sev["critical"] or gaps:
        return {"rating": "Critical", "severity": "critical",
                "text": "Weaknesses were found that an attacker could exploit directly to take control of network devices or reach trusted networks. Immediate action is required."}
    if by_sev["high"]:
        return {"rating": "High", "severity": "high",
                "text": "Serious weaknesses were found that significantly reduce the security of the network. They should be fixed as a priority."}
    if by_sev["medium"]:
        return {"rating": "Medium", "severity": "medium",
                "text": "No critical or high weaknesses were found, but several controls fall short of good practice and should be addressed in planned maintenance."}
    if by_sev["low"]:
        return {"rating": "Low", "severity": "low", "text": "The configurations reviewed are broadly well hardened. Minor improvements are recommended."}
    return {"rating": "Low", "severity": "low", "text": "No open weaknesses were found in the configurations reviewed."}


def build(db: Session, assessment_id: str, opts: ReportOptions, generated_by: str, document: dict[str, Any] | None = None) -> dict[str, Any]:
    """Report data. `document` carries document control (version, state, history, reviewer, approver) from the stored report."""
    from ..routers.branding import data_uri, get_branding

    brand = get_branding(db)
    org = opts.prepared_by.strip() or brand.organisation
    doc = {"version": opts.version.strip() or "0.1", "state": "draft", "history": [], "reviewedBy": "", "reviewedAt": "",
           "approvedBy": "", "approvedAt": "", **(document or {})}
    a = db.get(Assessment, assessment_id)
    assert a is not None
    now = datetime.now(UTC).astimezone()  # the server's local time, so dates match the assessor's calendar
    today = now.date()
    dash = dashboard(db, assessment_id)
    cutoff = SEV.index(opts.min_severity)
    all_findings = finding_rows(db, assessment_id=assessment_id)
    open_all = sorted((f for f in all_findings if f.status == "open"), key=lambda f: (SEV.index(f.severity), -f.cvss, f.check_id, f.hostname))
    open_f = [f for f in open_all if SEV.index(f.severity) <= cutoff]
    by_sev = dash["bySeverity"]

    # ------------------------------------------------------------------ findings, numbered for cross-reference
    ref = {f.id: f"F-{i + 1:03d}" for i, f in enumerate(open_all)}
    findings = [{
        "n": i + 1, "ref": ref[f.id], "id": str(f.id), "checkId": f.check_id, "title": f.title, "severity": f.severity,
        "severityLabel": SEV_LABEL[f.severity], "cvss": f"{f.cvss:.1f}", "category": f.category, "hostname": f.hostname,
        "vector": f.cvss_vector, "envScore": f"{f.env_score:.1f}" if f.env_score is not None and f.criticality != "medium" else "",
        "criticality": f.criticality,
        "platform": f"{VENDOR.get(f.vendor, f.vendor)} {f.os}", "detail": f.detail, "description": f.description, "impact": f.impact,
        "evidence": [{"line": e.line, "text": e.text} for e in f.evidence],
        "fixSummary": f.remediation.summary, "fixCli": f.remediation.cli,
        "compliance": [f"{x.framework.upper()} {x.control}" for x in f.compliance],
        "priority": RATING_BY[f.severity]["priority"],
        "due": _d(today + timedelta(days=RATING_BY[f.severity]["days"])) if RATING_BY[f.severity]["days"] else "–",
    } for i, f in enumerate(open_f)]

    # One row per failed check (an "issue"), with every device it affects.
    issues: dict[str, dict[str, Any]] = {}
    for f in open_all:
        g = issues.setdefault(f.check_id, {
            "checkId": f.check_id, "title": f.title, "severity": f.severity, "severityLabel": SEV_LABEL[f.severity], "cvss": f"{f.cvss:.1f}",
            "category": f.category, "impact": f.impact, "description": f.description, "fix": f.remediation.summary,
            "hosts": [], "refs": [], "instances": 0, "compliance": [f"{x.framework.upper()} {x.control}" for x in f.compliance]})
        g["instances"] += 1
        g["refs"].append(ref[f.id])
        if f.hostname not in g["hosts"]:
            g["hosts"].append(f.hostname)
    issue_list = sorted(issues.values(), key=lambda g: (SEV.index(g["severity"]), -float(g["cvss"]), -len(g["hosts"])))
    top = [g for g in issue_list if SEV.index(g["severity"]) <= cutoff][:8]

    # ------------------------------------------------------------------ compliance, for the chosen frameworks only
    c = comp.compute(db, assessment_id, opts.frameworks)
    finding_ref = {str(f.id): (ref.get(f.id), f.hostname, f.status) for f in all_findings}
    hostnames = {d.id: d.hostname for d in db.scalars(select(Device).where(Device.assessment_id == assessment_id))}
    frameworks = []
    for fw in c.frameworks:
        controls = [{
            "id": x.id, "title": x.title, "section": x.section, "result": x.result, "evidence": x.evidence,
            "checks": [{"id": k, "title": CHECK_BY_ID[k].title} for k in x.checks if k in CHECK_BY_ID],
            "devices": sorted(hostnames.get(d, "?") for d in x.device_ids), "inScope": x.in_scope,
            "refs": sorted({finding_ref[str(i)][0] for i in x.finding_ids if str(i) in finding_ref and finding_ref[str(i)][0]}),
        } for x in fw.controls]
        cnt = fw.counts
        assessable = cnt["pass"] + cnt["fail"]
        frameworks.append({**fw.summary(), "reference": FRAMEWORK_REF.get(fw.id, fw.name), "controls": controls,
                           "failing": [x for x in controls if x["result"] == "fail"],
                           "assessable": assessable,
                           "verdict": ("Not met" if cnt["fail"] else "Met for all assessable controls") if assessable else "Not assessable"})

    # ------------------------------------------------------------------ assets and evidence
    devices = [{"hostname": d.hostname, "vendor": VENDOR.get(d.vendor, d.vendor), "os": f"{d.os} {d.version}".strip(), "role": d.role,
                "site": d.site, "risk": d.risk_score, "compliance": d.compliance_pct, "open": d.findings.model_dump(),
                "parse": d.parse_status, "osName": d.os, "rating": next((s for s in SEV[:4] if d.findings.model_dump()[s]), "none")}
               for d in sorted(_device_rows(db, assessment_id), key=lambda r: -r.risk_score)]

    files = list(db.scalars(select(ConfigFile).where(ConfigFile.assessment_id == assessment_id).order_by(ConfigFile.file_name)))
    evidence_files = [{"file": cf.file_name, "sha256": cf.sha256, "size": cf.size, "uploaded": _d(cf.uploaded_at),
                       "hostname": cf.hostname or "–", "platform": f"{VENDOR.get(cf.vendor or '', cf.vendor or 'Unknown')} {cf.os or ''} {cf.os_version or ''}".strip(),
                       "status": {"parsed": "Analysed", "warnings": "Analysed with warnings", "failed": "Not analysed"}.get(cf.parse_status, cf.parse_status),
                       "warnings": cf.parse_warnings} for cf in files]
    not_parsed = [{"file": cf.file_name, "reason": (cf.parse_warnings or ["Not parsed"])[0]} for cf in files if cf.parse_status == "failed"]

    ex = exposure(db, assessment_id)
    exposed = [e for e in ex["exposedServices"] if SEV.index(e["severity"]) <= (1 if opts.type == "executive" else 4)]

    decided = []
    for f in all_findings:
        if f.status in ("accepted", "false_positive"):
            decided.append({"severity": f.severity, "title": f.title, "hostname": f.hostname, "detail": f.detail,
                            "status": "Risk accepted" if f.status == "accepted" else "False positive", **_reason(db, f.id, f.status)})
    decided.sort(key=lambda x: (x["status"], SEV.index(x["severity"])))

    # Every check that ran, and how many devices it applied to and failed on (Appendix: tests performed).
    roles = Counter(d["role"] for d in devices if d["parse"] != "failed")
    failed_on = {g["checkId"]: len(g["hosts"]) for g in issue_list}
    tests = [{"id": k.id, "title": k.title, "severity": SEV_LABEL[k.severity], "sevKey": k.severity, "category": k.category,
              "applicable": sum(1 for d in devices if d["parse"] != "failed" and k.applies(d["role"], d["osName"])), "failed": failed_on.get(k.id, 0)}
             for k in CHECKS]
    for t in tests:
        t["result"] = "Not applicable" if not t["applicable"] else ("Fail" if t["failed"] else "Pass")

    # ------------------------------------------------------------------ remediation plan
    actions = []
    for i, g in enumerate(issue_list, 1):
        r = RATING_BY[g["severity"]]
        actions.append({**g, "action": f"A-{i:02d}", "priority": r["priority"],
                        "due": _d(today + timedelta(days=r["days"])) if r["days"] else "Next review",
                        "days": r["days"], "effort": "Low" if len(g["hosts"]) <= 2 else ("Medium" if len(g["hosts"]) <= 6 else "High")})
    by_device: dict[str, dict[str, Any]] = {}
    action_of = {g["checkId"]: a_["action"] for g, a_ in zip(issue_list, actions, strict=True)}
    for f in open_all:
        d = by_device.setdefault(f.hostname, {"hostname": f.hostname, "platform": f"{VENDOR.get(f.vendor, f.vendor)} {f.os}", "changes": []})
        if any(ch["checkId"] == f.check_id for ch in d["changes"]):
            continue  # one change per check per device; the command covers every instance
        d["changes"].append({"checkId": f.check_id, "title": f.title, "severity": f.severity, "severityLabel": SEV_LABEL[f.severity],
                             "action": action_of[f.check_id], "priority": RATING_BY[f.severity]["priority"],
                             "details": [x.detail for x in open_all if x.hostname == f.hostname and x.check_id == f.check_id and x.detail],
                             "cli": f.remediation.cli, "summary": f.remediation.summary})
    change_plan = sorted(by_device.values(), key=lambda d: (min(SEV.index(c["severity"]) for c in d["changes"]), d["hostname"]))
    waves = [{"label": f"{r['priority']} · within {r['days']} days" if r["days"] else f"{r['priority']} · next review",
              "severity": r["severity"], "count": sum(1 for x in actions if x["severity"] == r["severity"]),
              "devices": len({h for x in actions if x["severity"] == r["severity"] for h in x["hosts"]}),
              "due": _d(today + timedelta(days=r["days"])) if r["days"] else "–"} for r in RATING if r["severity"] != "info"]

    # ------------------------------------------------------------------ narrative
    client = opts.client_name.strip() or a.client
    overall = _overall(by_sev, dash["segmentationGaps"])
    summary = (
        f"{org} reviewed the configurations of {dash['devices']} network device"
        f"{'s' if dash['devices'] != 1 else ''} for {client}, offline and without connecting to the live network. "
        f"The review found {by_sev['critical']} critical and {by_sev['high']} high-severity weaknesses"
        f"{' that need prompt action' if by_sev['critical'] + by_sev['high'] else ''}."
    )
    if dash["segmentationGaps"]:
        summary += f" {dash['segmentationGaps']} path{'s' if dash['segmentationGaps'] > 1 else ''} from a less-trusted zone into a more-trusted one {'are' if dash['segmentationGaps'] > 1 else 'is'} fully open."
    if dash["exposedCount"]:
        summary += f" {dash['exposedCount']} high-risk service{'s are' if dash['exposedCount'] > 1 else ' is'} reachable from untrusted networks."
    pct = c.overall_pct if c.overall_pct is not None else dash["compliancePct"]
    summary += f" Against the selected frameworks, {pct}% of device compliance checks passed."

    cats = Counter()
    for f in open_all:
        cats[f.category] += {"critical": 8, "high": 4, "medium": 2, "low": 1}.get(f.severity, 0)
    strategy = [{"title": STRATEGY[k][0], "text": STRATEGY[k][1], "category": k, "count": sum(1 for f in open_all if f.category == k)}
                for k, _ in cats.most_common() if k in STRATEGY][:5]
    roadmap = [
        {"when": "Within 30 days", "actions": [g["title"] for g in issue_list if g["severity"] in ("critical", "high")][:6]},
        {"when": "Within 90 days", "actions": [g["title"] for g in issue_list if g["severity"] == "medium"][:6]},
        {"when": "Within 180 days", "actions": [g["title"] for g in issue_list if g["severity"] == "low"][:6]
         + ["Re-assess all devices to confirm the fixes, and schedule regular reviews"]},
    ]

    run = db.scalar(select(Job).where(Job.assessment_id == assessment_id, Job.kind == "assessment_run", Job.status == "done")
                    .order_by(Job.created_at.desc()).limit(1))
    started = min((cf.uploaded_at for cf in files), default=now)
    ended = (run.finished_at if run and run.finished_at else now)
    report_id = f"ABH2-{TEMPLATE_CODE[opts.type]}-{a.id.removeprefix('asm-')[:12].upper()}-{now:%Y%m%d}"

    return {
        "meta": {
            "type": opts.type, "templateName": TEMPLATE_NAME[opts.type], "reportId": report_id, "version": doc["version"], "state": doc["state"],
            "history": doc["history"] or [{"version": doc["version"], "date": now.strftime("%d %b %Y"), "author": generated_by, "description": "Draft"}],
            "reviewedAt": doc["reviewedAt"], "approvedAt": doc["approvedAt"],
            "assessorLogo": data_uri(brand.logo, brand.logo_mime), "clientLogo": data_uri(a.client_logo, a.client_logo_mime),
            "classification": opts.classification, "title": a.name, "client": client,
            "preparedBy": org, "reviewedBy": doc["reviewedBy"] or opts.reviewed_by.strip(),
            "approvedBy": doc["approvedBy"] or opts.approved_by.strip(), "generatedBy": generated_by, "date": now.strftime("%d %B %Y"),
            "assessmentId": a.id, "period": f"{_d(started)} – {_d(ended)}" if _d(started) != _d(ended) else _d(ended),
            "toolVersion": TOOL_VERSION, "minSeverity": SEV_LABEL[opts.min_severity], "includeEvidence": opts.include_evidence,
            "includeRemediation": opts.include_remediation, "previous": dash["previousAssessmentName"],
            "frameworkNames": [f"{f['name']} {f['version']}" for f in frameworks],
        },
        "kpis": {k: dash[k] for k in ("devices", "devicesPrev", "openFindings", "openFindingsPrev", "criticalHigh", "criticalHighPrev",
                                      "compliancePct", "compliancePctPrev", "exposedCount", "segmentationGaps")} | {"compliancePct": pct},
        "overall": overall,
        "bySeverity": [{"severity": s, "label": SEV_LABEL[s], "count": by_sev[s]} for s in SEV],
        "summary": summary,
        "topRisks": top,
        "issues": issue_list,
        "strategy": strategy,
        "roadmap": [r for r in roadmap if r["actions"]],
        "frameworks": frameworks,
        "devices": devices,
        "exposed": exposed,
        "decisions": decided,
        "findings": findings,
        "rating": RATING,
        "actions": actions,
        "waves": waves,
        "changePlan": change_plan,
        "tests": tests,
        "evidenceFiles": evidence_files,
        "scope": {"files": len(files), "parsed": len(files) - len(not_parsed), "notParsed": not_parsed, "checks": len(CHECKS),
                  "modelNotes": MODEL_NOTES, "roles": dict(roles),
                  "platforms": sorted({f"{d['vendor']} {d['osName']}" for d in devices})},
        "diagrams": [{"hostname": dv["hostname"], "deviceId": dv["deviceId"], "svg": zone_diagram(dv)} for dv in ex["devices"] if len(dv["zones"]) >= 2],
        "trend": _trend(db, a, by_sev, pct) if opts.type in ("executive", "changes") else {"points": [], "svg": ""},
        "deviceReports": _device_reports(db, assessment_id, opts, open_all, ref, tests, ex) if opts.type == "device" else [],
        "changes": _changes(db, a) if opts.type == "changes" else None,
    }


def _short(d: datetime | None) -> str:
    return d.astimezone().strftime("%d %b %y") if d else ""


def _trend(db: Session, a: Assessment, by_sev: dict[str, int], pct: int | None) -> dict[str, Any]:
    """Open findings and compliance over time: earlier assessments of the same engagement chain, then this one's runs."""
    chain: list[Assessment] = []
    prev, seen = a.previous_assessment_id, {a.id}
    while prev and prev not in seen and len(chain) < 6:
        p = db.get(Assessment, prev)
        if p is None:
            break
        chain.append(p)
        seen.add(p.id)
        prev = p.previous_assessment_id
    points: list[dict[str, Any]] = []
    for p in reversed(chain):
        run = db.scalar(select(Job).where(Job.assessment_id == p.id, Job.kind == "assessment_run", Job.status == "done")
                        .order_by(Job.created_at.desc()).limit(1))
        if run and run.result:
            c = run.result.get("counts", {})
            points.append({"label": p.name, "date": _short(run.finished_at), "open": run.result.get("findings") or sum(c.values()),
                           "critHigh": c.get("critical", 0) + c.get("high", 0), "compliance": run.result.get("compliance")})
        else:
            pd = dashboard(db, p.id)
            points.append({"label": p.name, "date": _short(p.created_at), "open": pd["openFindings"], "critHigh": pd["criticalHigh"],
                           "compliance": pd["compliancePct"]})
    runs = list(db.scalars(select(Job).where(Job.assessment_id == a.id, Job.kind == "assessment_run", Job.status == "done").order_by(Job.created_at)))
    for i, run in enumerate(runs, 1):
        c = (run.result or {}).get("counts", {})
        points.append({"label": f"Run {i}", "date": _short(run.finished_at), "open": (run.result or {}).get("findings") or sum(c.values()),
                       "critHigh": c.get("critical", 0) + c.get("high", 0), "compliance": (run.result or {}).get("compliance")})
    if not runs:
        points.append({"label": "Now", "date": _short(datetime.now(UTC)), "open": sum(by_sev.values()),
                       "critHigh": by_sev["critical"] + by_sev["high"], "compliance": pct})
    points = points[-8:]
    return {"points": points, "svg": trend_chart(points)}


def _device_reports(db: Session, assessment_id: str, opts: ReportOptions, open_all: list, ref: dict, tests: list, ex: dict) -> list[dict[str, Any]]:
    """One section per device: profile, check results for its role, open findings with evidence and fix, zone diagram."""
    rows = {r.id: r for r in _device_rows(db, assessment_id)}
    wanted = [d for d in db.scalars(select(Device).where(Device.assessment_id == assessment_id).order_by(Device.hostname))
              if not opts.device_ids or str(d.id) in opts.device_ids]
    diagrams = {dv["deviceId"]: zone_diagram(dv) for dv in ex["devices"] if len(dv["zones"]) >= 2}
    out = []
    for d in wanted:
        row = rows.get(d.id)
        model = d.model or {}
        mine = [f for f in open_all if f.device_id == d.id]
        failed = {f.check_id for f in mine}
        checks = [{"id": c.id, "title": c.title, "severity": c.severity, "result": "Fail" if c.id in failed else "Pass"}
                  for c in CHECKS if c.applies(d.role, d.os)]
        out.append({
            "hostname": d.hostname, "deviceId": str(d.id), "platform": f"{VENDOR.get(d.vendor, d.vendor)} {d.os} {d.version}".strip(),
            "role": d.role, "site": d.site, "risk": row.risk_score if row else 0, "compliance": row.compliance_pct if row else 0,
            "counts": {s: sum(1 for f in mine if f.severity == s) for s in SEV},
            "interfaces": len(model.get("interfaces") or []), "rules": sum(len(x.get("entries") or []) for x in model.get("acls") or []),
            "nat": len(model.get("nat") or []), "routes": len(model.get("routes") or []),
            "checks": checks, "passed": sum(1 for c in checks if c["result"] == "Pass"),
            "findings": [{"ref": ref[f.id], "title": f.title, "severity": f.severity, "severityLabel": SEV_LABEL[f.severity], "cvss": f"{f.cvss:.1f}",
                          "detail": f.detail, "impact": f.impact, "evidence": [{"line": e.line, "text": e.text} for e in f.evidence],
                          "fixSummary": f.remediation.summary, "fixCli": f.remediation.cli, "checkId": f.check_id,
                          "compliance": [f"{x.framework.upper()} {x.control}" for x in f.compliance]} for f in mine],
            "diagram": diagrams.get(str(d.id), ""),
        })
    return out


def _changes(db: Session, a: Assessment) -> dict[str, Any]:
    """Compare the latest finished run with the one before it (or with the previous assessment's latest run)."""
    runs = list(db.scalars(select(Job).where(Job.assessment_id == a.id, Job.kind == "assessment_run", Job.status == "done")
                          .order_by(Job.created_at.desc()).limit(2)))
    runs = [r for r in runs if (r.result or {}).get("snapshot") is not None]
    if not runs:
        return {"available": False, "reason": "No finished assessment run with a stored result yet. Run the assessment first."}
    target = runs[0]
    base, base_label = (runs[1], "the previous run of this assessment") if len(runs) > 1 else (None, "")
    if base is None and a.previous_assessment_id:
        prev = db.get(Assessment, a.previous_assessment_id)
        base = db.scalar(select(Job).where(Job.assessment_id == a.previous_assessment_id, Job.kind == "assessment_run", Job.status == "done")
                         .order_by(Job.created_at.desc()).limit(1))
        base_label = f"the previous assessment, “{prev.name if prev else ''}”"
    if base is None or (base.result or {}).get("snapshot") is None:
        return {"available": False, "reason": "There is nothing to compare with yet: this is the first finished run, and no previous assessment "
                                              "with a finished run is linked. Run the assessment again after changes, or link a previous assessment."}
    old = {x["key"]: x for x in base.result["snapshot"]}
    new = {x["key"]: x for x in target.result["snapshot"]}

    def srt(xs: list[dict]) -> list[dict]:
        return sorted(xs, key=lambda x: (SEV.index(x["severity"]) if x["severity"] in SEV else 9, x["hostname"], x["checkId"]))

    added, fixed = srt([v for k, v in new.items() if k not in old]), srt([v for k, v in old.items() if k not in new])
    still = srt([v for k, v in new.items() if k in old])
    oc, nc = base.result.get("counts", {}), target.result.get("counts", {})
    hosts_old, hosts_new = {x["hostname"] for x in old.values()}, {x["hostname"] for x in new.values()}
    fw_old, fw_new = base.result.get("frameworkScores", {}), target.result.get("frameworkScores", {})
    return {
        "available": True, "baseLabel": base_label, "baseDate": _short(base.finished_at), "targetDate": _short(target.finished_at),
        "new": added, "fixed": fixed, "still": still, "stillCount": len(still),
        "kpis": [{"label": label, "before": b, "after": t, "better": (t < b) if lower else (t > b)} for label, b, t, lower in (
            ("Open findings", base.result.get("findings") or sum(oc.values()), target.result.get("findings") or sum(nc.values()), True),
            ("Critical", oc.get("critical", 0), nc.get("critical", 0), True), ("High", oc.get("high", 0), nc.get("high", 0), True),
            ("Compliance %", base.result.get("compliance") or 0, target.result.get("compliance") or 0, False))],
        "frameworks": [{"id": k, "before": fw_old.get(k), "after": v} for k, v in fw_new.items()],
        "devicesAdded": sorted(hosts_new - hosts_old), "devicesRemoved": sorted(hosts_old - hosts_new),
    }
