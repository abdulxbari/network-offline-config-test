"""Assessment runs: one tracked job that takes an assessment from uploaded configs to a finished report.

Phases: prepare -> checks (per device) -> exposure -> compliance -> report. Every step writes a JobEvent,
which is what the wizard's live activity log shows. The work itself is the existing engine: the run only
orchestrates it (analyse_device, the exposure model, compliance, make_report) and narrates it.
"""

import logging
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from .checks.catalog import CHECK_BY_ID, CHECKS
from .checks.engine import analyse_device
from .checks.rules import RULES
from .crypto import unseal
from .db import session_factory
from .models import Assessment, ConfigFile, Device, Finding, Job, JobEvent, ScoringOverride, User
from .parsing.detect import decode
from .parsing.model import DeviceFacts

log = logging.getLogger(__name__)

KIND = "assessment_run"
HEARTBEAT_SECONDS = 10
STALE_AFTER = timedelta(seconds=60)  # several missed heartbeats: the process running it is gone
SEVERITIES = ("critical", "high", "medium", "low", "info")
FRAMEWORK_NAMES = {"cis": "CIS Benchmarks", "pci": "PCI DSS", "nist": "NIST SP 800-53", "iso": "ISO/IEC 27001"}
VENDOR = {"cisco": "Cisco", "fortinet": "Fortinet", "juniper": "Juniper", "paloalto": "Palo Alto Networks"}

# What each rule function checks, in words for the activity log.
RULE_LABEL = {
    "telnet": "Telnet on management access", "http_server": "Unencrypted web management",
    "management_exposure": "Who can reach management services", "idle_timeout": "Idle session timeouts",
    "banner": "Login banner", "central_auth": "Central authentication (TACACS+ / RADIUS)", "weak_passwords": "How passwords are stored",
    "password_encryption": "Password encryption service", "syslog": "Remote logging", "ntp": "Time synchronisation (NTP)",
    "permit_without_log": "Logging on permit rules", "any_any": "Any-to-any rules", "shadowed_and_redundant": "Shadowed and redundant rules",
    "guest_to_internal": "Guest network segmentation", "snmp": "SNMP communities", "ssh_crypto": "SSH protocol and ciphers",
    "vpn_crypto": "VPN cryptography", "wireless": "Wi-Fi security", "advisories": "Known vulnerabilities (CVE)",
    "log_quality": "Log timestamps and level", "ntp_redundancy": "Redundant time sources", "aaa_fallback": "Local login fallback",
    "default_admin": "Default administrator accounts", "snmp_v3_privacy": "SNMPv3 encryption",
}


class RunInProgress(Exception):
    def __init__(self, job_id: uuid.UUID):
        super().__init__("An assessment run is already in progress.")
        self.job_id = job_id


class NothingToRun(Exception):
    pass


class Cancelled(Exception):
    pass


QUEUED_TOO_LONG = timedelta(minutes=30)


def _stale(db: Session, job: Job) -> bool:
    if job.status == "queued":
        return datetime.now(UTC) - job.created_at > QUEUED_TOO_LONG  # no worker picked it up
    last = job.heartbeat_at or job.started_at or job.created_at
    return datetime.now(UTC) - last > STALE_AFTER


def _heartbeat(job_id: uuid.UUID, stop: threading.Event) -> None:
    while not stop.wait(HEARTBEAT_SECONDS):
        try:
            with session_factory()() as db:
                db.execute(update(Job).where(Job.id == job_id).values(heartbeat_at=func.now()))
                db.commit()
        except Exception:
            log.warning("run heartbeat failed", exc_info=True)


def mark_if_stale(db: Session, job: Job) -> Job:
    """A run whose process stopped (restart, crash) would stay 'running' for ever; report it as interrupted."""
    if job.status in ("queued", "running") and _stale(db, job):
        job.status, job.finished_at = "failed", datetime.now(UTC)
        job.error = ("No worker picked up this run. Check that the worker service is running, then start it again."
                     if job.started_at is None else "The run was interrupted because the server restarted. Start it again.")
        db.commit()
    return job


def start_run(db: Session, a: Assessment, user: User, ip: str | None, *, inline: bool = False) -> Job:
    active = db.scalar(select(Job).where(Job.assessment_id == a.id, Job.kind == KIND, Job.status.in_(("queued", "running"))))
    if active and mark_if_stale(db, active).status in ("queued", "running"):
        raise RunInProgress(active.id)
    if not db.scalar(select(func.count()).select_from(Device).where(Device.assessment_id == a.id)):
        raise NothingToRun("Upload at least one configuration that can be analysed first.")
    job = Job(kind=KIND, assessment_id=a.id, status="queued",
              payload={"user_id": str(user.id), "frameworks": list(a.frameworks), "ip": ip},
              result={"progress": 0, "phase": "queued", "counts": dict.fromkeys(SEVERITIES, 0), "reports": []})
    db.add(job)
    db.commit()
    dispatch(job.id, inline=inline)
    return job


def dispatch(job_id: uuid.UUID, inline: bool = False) -> None:
    """Run now (tests), in a thread (run_mode=thread), or leave queued for the worker process (run_mode=worker)."""
    from .config import get_settings

    if inline:
        execute_job(job_id)
    elif get_settings().run_mode == "thread":
        threading.Thread(target=execute_job, args=(job_id,), name=f"job-{job_id}", daemon=True).start()


def execute_job(job_id: uuid.UUID) -> None:
    """Entry point for any queued job, whatever its kind."""
    with session_factory()() as db:
        kind = db.scalar(select(Job.kind).where(Job.id == job_id))
    if kind == KIND:
        execute(job_id)
    elif kind == "report":
        from .routers.reports import execute_report_job

        execute_report_job(job_id)


class _Narrator:
    def __init__(self, db: Session, job: Job):
        self.db, self.job, self.seq = db, job, 0
        self.state: dict[str, Any] = dict(job.result or {})

    def update(self, **kw: Any) -> None:
        self.state.update(kw)
        self.job.result = dict(self.state)  # new object so the JSON column is saved

    def emit(self, level: str, phase: str, message: str, progress: float | None = None, **data: Any) -> None:
        # A user can stop the run: checked at every step, so it stops within one check.
        if level != "error" and self.db.scalar(select(Job.cancel_requested).where(Job.id == self.job.id)):
            raise Cancelled
        self.seq += 1
        self.db.add(JobEvent(job_id=self.job.id, seq=self.seq, level=level, phase=phase, message=message, data=data))
        if progress is not None:
            self.update(progress=min(100, int(progress)), phase=phase)
        self.db.commit()


def _effective(db: Session) -> dict[str, str]:
    return {o.check_id: o.severity for o in db.scalars(select(ScoringOverride))}


def execute(job_id: uuid.UUID) -> None:
    db = session_factory()()
    job = db.get(Job, job_id)
    if job is None:
        return
    n = _Narrator(db, job)
    started = time.monotonic()
    stop = threading.Event()
    threading.Thread(target=_heartbeat, args=(job_id, stop), name=f"beat-{job_id}", daemon=True).start()
    try:
        job.status, job.started_at = "running", datetime.now(UTC)
        job.heartbeat_at = job.started_at
        db.commit()
        _run(db, job, n)
        job.status, job.finished_at = "done", datetime.now(UTC)
        n.update(progress=100, phase="done", seconds=round(time.monotonic() - started, 1))
        try:
            from .alerts import after_run

            after_run(db, job.assessment_id, job.started_at)
        except Exception:
            log.exception("alerts after run failed")
        db.commit()
    except Cancelled:
        db.rollback()
        job = db.get(Job, job_id)
        assert job is not None
        n.job = job
        job.status, job.error, job.finished_at = "cancelled", "Cancelled by a user.", datetime.now(UTC)
        n.seq = db.scalar(select(func.max(JobEvent.seq)).where(JobEvent.job_id == job_id)) or n.seq
        n.emit("error", n.state.get("phase", "prepare"), "Run cancelled. Results from the checks already done are kept; run again for complete results and reports.")
    except Exception as e:
        log.exception("assessment run failed")
        db.rollback()
        job = db.get(Job, job_id)
        assert job is not None
        n.job = job
        job.status, job.error, job.finished_at = "failed", f"The run stopped: {e}", datetime.now(UTC)
        n.emit("error", n.state.get("phase", "prepare"), f"The run stopped because of an internal error: {e}. Nothing was lost; start it again.")
        try:
            from .alerts import notify

            a = db.get(Assessment, job.assessment_id)
            notify(db, "run_failed", f"Assessment run failed: {a.name if a else job.assessment_id}", str(e)[:500], {"assessmentId": job.assessment_id})
            db.commit()
        except Exception:
            log.exception("run-failed alert couldn't be queued")
    finally:
        stop.set()
        db.close()


def _run(db: Session, job: Job, n: _Narrator) -> None:
    from .analysis import compliance as comp
    from .analysis.summary import exposure
    from .reports.data import ReportOptions
    from .routers.findings import finding_rows
    from .routers.reports import _out, make_report

    a = db.get(Assessment, job.assessment_id)
    user = db.get(User, uuid.UUID(job.payload["user_id"]))
    assert a is not None and user is not None
    frameworks = [f for f in job.payload.get("frameworks") or a.frameworks]
    overrides = _effective(db)

    # ---------------------------------------------------------------- prepare
    n.emit("info", "prepare", f"Assessment started: {a.client} · {a.name}", 1)
    n.emit("info", "prepare", "Frameworks: " + ", ".join(FRAMEWORK_NAMES.get(f, f) for f in frameworks))
    files = list(db.scalars(select(ConfigFile).where(ConfigFile.assessment_id == a.id).order_by(ConfigFile.file_name)))
    for cf in files:
        if cf.parse_status == "failed":
            n.emit("warning", "prepare", f"{cf.file_name}: not analysed. {(cf.parse_warnings or ['Could not be read.'])[0]}", file=cf.file_name)
        elif cf.parse_status == "warnings":
            n.emit("warning", "prepare", f"{cf.file_name}: read with warnings. {cf.parse_warnings[0]}", file=cf.file_name)
    devices = list(db.scalars(select(Device).where(Device.assessment_id == a.id).order_by(Device.hostname)))
    kinds = ", ".join(f"{k} {v}" for k, v in _tally(f"{VENDOR.get(d.vendor, d.vendor)} {d.os}" for d in devices).items())
    n.emit("success", "prepare", f"{len(devices)} device{'s' if len(devices) != 1 else ''} ready: {kinds}", 5, devices=len(devices))

    # ---------------------------------------------------------------- checks
    counts = dict.fromkeys(SEVERITIES, 0)
    total_findings = 0
    for i, d in enumerate(devices):
        base = 5 + 60 * i / max(len(devices), 1)
        step = 60 / max(len(devices), 1)
        applicable = {c.id for c in CHECKS if c.applies(d.role, d.os)}
        n.emit("info", "checks", f"Analysing {d.hostname} · {VENDOR.get(d.vendor, d.vendor)} {d.os} {d.version} · {d.role}", base,
               deviceId=str(d.id), hostname=d.hostname, checks=len(applicable))
        cf = db.get(ConfigFile, d.config_file_id)
        analyse_device(db, d, decode(unseal(cf.content)) if cf else "")
        db.commit()
        facts = DeviceFacts.model_validate(d.model)  # after analysis: includes the vulnerable-feature flags
        stored = {(f.check_id, f.instance_key): f for f in db.scalars(select(Finding).where(Finding.device_id == d.id))}
        failing: set[str] = set()
        for k, fn in enumerate(RULES):
            hits = [h for h in fn(facts) if h.check_id in applicable]
            relevant = {c for c in applicable if _rule_covers(fn.__name__, c)}
            if not relevant and not hits:
                continue  # this rule doesn't apply to this kind of device
            label = RULE_LABEL.get(fn.__name__, fn.__name__)
            progress = base + step * (k + 1) / len(RULES)
            if not hits:
                n.emit("success", "checks", f"{d.hostname} · {label}: passed", progress, hostname=d.hostname)
                continue
            n.emit("warning", "checks", f"{d.hostname} · {label}: {len(hits)} issue{'s' if len(hits) > 1 else ''}", progress, hostname=d.hostname)
            seen: set[tuple[str, str]] = set()
            for h in hits:
                if (h.check_id, h.instance_key) in seen:
                    continue
                seen.add((h.check_id, h.instance_key))
                f = stored.get((h.check_id, h.instance_key))
                c = CHECK_BY_ID[h.check_id]
                sev = overrides.get(c.id, c.severity)
                failing.add(c.id)
                status = f.status if f else "open"
                if status == "open":
                    counts[sev] += 1
                    total_findings += 1
                    n.update(counts=dict(counts))  # saved with the finding's log line, so counter and list agree
                note = {"accepted": " (risk accepted earlier)", "false_positive": " (marked false positive earlier)",
                        "fixed": " (was marked fixed, still present)"}.get(status, "")
                n.emit("finding", "checks", f"{c.title}: {h.detail}{note}", severity=sev, checkId=c.id, title=c.title, detail=h.detail,
                       hostname=d.hostname, deviceId=str(d.id), findingId=str(f.id) if f else None, status=status,
                       lines=h.lines[:5], category=c.category)
            n.update(counts=dict(counts))
        n.emit("success" if not failing else "info", "checks",
               f"{d.hostname}: {len(applicable) - len(failing)} of {len(applicable)} checks passed", base + step, hostname=d.hostname)

    # ---------------------------------------------------------------- exposure
    n.emit("info", "exposure", "Modelling zone-to-zone access from the firewall and router rules", 67)
    ex = exposure(db, a.id)
    for dev in ex["devices"]:
        open_paths = [(src, dst) for src, row in dev["matrix"].items() for dst, c in row.items() if c["access"] == "allowed"
                      and next(z["level"] for z in dev["zones"] if z["name"] == src) < next(z["level"] for z in dev["zones"] if z["name"] == dst)]
        n.emit("warning" if open_paths else "success", "exposure",
               f"{dev['hostname']}: {len(dev['zones'])} zones" + (f", fully open into more-trusted zones: {', '.join(f'{s} → {t}' for s, t in open_paths)}"
                                                                   if open_paths else ", no fully open path into a more-trusted zone"),
               hostname=dev["hostname"])
    risky = [e for e in ex["exposedServices"] if e["severity"] in ("critical", "high")]
    for e in risky[:20]:
        n.emit("warning", "exposure", f"Reachable from {e['fromZone']}: {e['target']} · {e['service']} ({e['severity']} risk)", severity=e["severity"],
               hostname=e["hostname"], deviceId=e["deviceId"], title="Reachable from an untrusted zone", detail=f"{e['rule']}")
    n.emit("success" if not risky else "info", "exposure",
           f"Exposure model done: {len(ex['exposedServices'])} reachable services, {len(risky)} high-risk, {ex['segmentationGaps']} open paths",
           76, segmentationGaps=ex["segmentationGaps"], exposedHighRisk=len(risky))

    # ---------------------------------------------------------------- compliance
    c = comp.compute(db, a.id, frameworks)
    for k, fw in enumerate(c.frameworks):
        n.emit("info", "compliance", f"Evaluating {fw.name} {fw.version}: {len(fw.controls)} controls", 77 + 9 * k / max(len(c.frameworks), 1))
        for ctl in fw.controls:
            if ctl.result == "fail":
                n.emit("violation", "compliance", f"{FRAMEWORK_NAMES.get(fw.id, fw.name)} {ctl.id} not met: {ctl.title}. {ctl.evidence}",
                       framework=fw.id, control=ctl.id, title=ctl.title)
        cnt = fw.counts
        n.emit("success", "compliance", f"{fw.name}: {fw.score if fw.score is not None else '–'}% of device checks pass · {cnt['pass']} controls met, "
               f"{cnt['fail']} not met, {cnt['na']} not assessable", framework=fw.id, score=fw.score)
    n.update(compliance=c.overall_pct, frameworkScores={fw.id: fw.score for fw in c.frameworks})

    # ---------------------------------------------------------------- report
    reports = []
    templates = [("technical", "technical security audit report"), ("executive", "executive summary"),
                 ("compliance", "compliance assessment report"), ("remediation", "remediation plan")]
    # After the first run there is something to compare with: add the changes report.
    if db.scalar(select(func.count()).select_from(Job).where(Job.assessment_id == a.id, Job.kind == KIND, Job.status == "done",
                                                            Job.id != job.id)) or a.previous_assessment_id:
        templates.append(("changes", "changes since the last assessment"))
    for k, (rtype, label) in enumerate(templates):
        n.emit("info", "report", f"Generating the {label} (PDF)", 87 + 3 * k)
        opts = ReportOptions(type=rtype, frameworks=frameworks, min_severity="medium" if rtype == "executive" else "low",
                             client_name=a.client)
        r = make_report(db, a, rtype, "pdf", opts, user, job.payload.get("ip"))
        out = _out(r, a, user.name).model_dump(mode="json", by_alias=True)
        reports.append(out)
        n.update(reports=list(reports))
        n.emit("success", "report", f"Ready: {out['fileName']} ({max(1, out['size'] // 1024)} KB)", 88 + 3 * k, reportId=out["id"])

    if a.status != "complete":
        a.status = "complete"
    open_rows = [f for f in finding_rows(db, assessment_id=a.id) if f.status == "open"]
    final = dict.fromkeys(SEVERITIES, 0)
    for f in open_rows:
        final[f.severity] += 1
    # Snapshot of the open findings, so two runs can be compared later.
    n.update(counts=final, findings=len(open_rows), snapshot=[
        {"key": f"{f.hostname}|{f.check_id}|{f.detail}", "hostname": f.hostname, "checkId": f.check_id, "title": f.title,
         "severity": f.severity, "detail": f.detail} for f in open_rows])
    # Tickets for new findings, if Jira or ServiceNow is set to create them automatically. Never fails the run.
    try:
        from .integrations import auto_tickets

        for system, r in auto_tickets(db, a.id).items():
            label = "Jira" if system == "jira" else "ServiceNow"
            if r["created"]:
                n.emit("info", "done", f"{label}: {r['created']} ticket{'s' if r['created'] > 1 else ''} created for new findings", 99)
            if r["error"]:
                n.emit("warning", "done", f"{label}: tickets not created: {r['error']}", 99)
    except Exception:
        log.exception("automatic tickets failed")
    n.emit("success", "done", f"Assessment complete: {len(open_rows)} open findings ({final['critical']} critical, {final['high']} high), "
           f"{c.overall_pct if c.overall_pct is not None else 0}% of compliance checks pass", 100)


def _tally(items) -> dict[str, int]:
    out: dict[str, int] = {}
    for x in items:
        out[x] = out.get(x, 0) + 1
    return out


# Which checks each rule can raise, so the log only lists rules that apply to the device.
RULE_CHECKS = {
    "telnet": {"ABH-MGMT-001"}, "http_server": {"ABH-MGMT-003"}, "management_exposure": {"ABH-MGMT-002", "ABH-SEG-002"},
    "idle_timeout": {"ABH-MGMT-004"}, "banner": {"ABH-SYS-001"}, "central_auth": {"ABH-AAA-001"}, "weak_passwords": {"ABH-AAA-002"},
    "password_encryption": {"ABH-AAA-003"}, "syslog": {"ABH-LOG-001"}, "ntp": {"ABH-SYS-002", "ABH-SYS-003"},
    "permit_without_log": {"ABH-LOG-002"}, "any_any": {"ABH-FW-001"}, "shadowed_and_redundant": {"ABH-FW-002", "ABH-FW-003"},
    "guest_to_internal": {"ABH-SEG-001"}, "snmp": {"ABH-SNMP-001", "ABH-SNMP-002"}, "ssh_crypto": {"ABH-CRY-001"},
    "vpn_crypto": {"ABH-CRY-002"}, "wireless": {"ABH-WLS-001", "ABH-WLS-002"},
    "log_quality": {"ABH-LOG-003", "ABH-LOG-004"}, "ntp_redundancy": {"ABH-SYS-004"}, "aaa_fallback": {"ABH-AAA-004"},
    "default_admin": {"ABH-AAA-005"}, "snmp_v3_privacy": {"ABH-SNMP-003"},
}


def _rule_covers(rule: str, check_id: str) -> bool:
    if rule == "advisories":
        return check_id.startswith("CVE-")
    return check_id in RULE_CHECKS.get(rule, set())
