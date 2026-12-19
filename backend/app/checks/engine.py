"""Run checks on devices and keep the findings table in step.

Re-running analysis keeps each finding's status and history: findings are matched on
(device, check, instance). Findings that no longer occur are kept as verified fixed (the proof of
the fix); a fixed finding that occurs again is reopened.
"""

from datetime import UTC, datetime
from decimal import Decimal

from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from ..advisories import features_of
from ..baselines import device_hits
from ..crypto import unseal
from ..models import (
    Check,
    CheckControlMap,
    ComplianceControl,
    ComplianceFramework,
    ConfigFile,
    Device,
    Finding,
    FindingEvent,
    FindingStatusChange,
)
from ..parsing.detect import decode
from ..parsing.model import DeviceFacts
from ..parsing.peers import peers_of
from ..redact import redact_line
from .catalog import CHECK_BY_ID, CHECKS, CONTROLS, FRAMEWORKS, refresh_if_changed
from .custom import custom_hits
from .custom import refresh as refresh_custom
from .rules import run_rules

MAX_EVIDENCE_LINES = 12


def sync_catalog(db: Session) -> None:
    """Copy the code catalogue into the database (insert or update; disable checks that were removed)."""
    from ..analysis.compliance import invalidate_catalog

    try:
        refresh_custom(db, force=True)
    except Exception:  # noqa: BLE001 - the table may not exist yet while migrating
        db.rollback()
    invalidate_catalog()
    for fid, name, version in FRAMEWORKS:
        db.execute(insert(ComplianceFramework).values(id=fid, name=name, version=version)
                   .on_conflict_do_update(index_elements=["id"], set_={"name": name, "version": version}))
    for (fid, cid), (title, section, assessable) in CONTROLS.items():
        db.execute(insert(ComplianceControl).values(framework_id=fid, control_id=cid, title=title, section=section, assessable=assessable)
                   .on_conflict_do_update(index_elements=["framework_id", "control_id"],
                                          set_={"title": title, "section": section, "assessable": assessable}))
    for c in CHECKS:
        values = {"version": c.version, "title": c.title, "severity": c.severity, "cvss": Decimal(str(c.cvss)), "category": c.category,
                  "roles": list(c.roles), "description": c.description, "impact": c.impact,
                  "remediation": {"summary": c.fix, "cli": c.cli}, "enabled": True}
        db.execute(insert(Check).values(id=c.id, **values).on_conflict_do_update(index_elements=["id"], set_=values))
    known = {c.id for c in CHECKS}
    for chk in db.scalars(select(Check)):
        if chk.id not in known:
            chk.enabled = False
    # Mappings to the built-in frameworks come from the code; custom frameworks keep theirs (app/routers/frameworks.py).
    builtin = [fid for fid, _n, _v in FRAMEWORKS]
    db.execute(delete(CheckControlMap).where(CheckControlMap.framework_id.in_(builtin)))
    for c in CHECKS:
        for fid, cid in c.compliance:
            db.add(CheckControlMap(check_id=c.id, framework_id=fid, control_id=cid))
    db.commit()


def _evidence(lines: list[int], raw: list[str]) -> list[dict]:
    out = []
    for n in sorted({n for n in lines if n and 0 < n <= len(raw)})[:MAX_EVIDENCE_LINES]:
        out.append({"line": n, "text": redact_line(raw[n - 1].rstrip())})  # secrets never stored in findings
    return out


def analyse_device(db: Session, device: Device, config_text: str | None = None) -> int:
    """Run all applicable checks on one device. Returns the number of findings."""
    if config_text is None:
        cf = db.get(ConfigFile, device.config_file_id)
        config_text = decode(unseal(cf.content)) if cf else ""
    raw = config_text.splitlines()
    facts = DeviceFacts.model_validate(device.model)
    # Which vulnerable features are on (for known-vulnerability checks); kept on the device for the run log and views.
    facts.features = features_of(facts, config_text)
    facts.peers = peers_of(facts, config_text)
    device.model = facts.model_dump(mode="json")
    refresh_if_changed()
    refresh_custom(db)
    applicable = [c for c in CHECKS if c.applies(facts.role, facts.os)]
    applicable_ids = {c.id for c in applicable}
    hits = [h for h in run_rules(facts) if h.check_id in applicable_ids]
    hits += [h for h in custom_hits(facts.role, facts.os, facts.vendor, config_text) if h.check_id in applicable_ids]
    if "ABH-BASE-001" in applicable_ids:  # the organisation's own hardening baselines
        hits += device_hits(db, facts.os, facts.role, facts.vendor, device.hostname, config_text)

    existing = {(f.check_id, f.instance_key): f for f in db.scalars(select(Finding).where(Finding.device_id == device.id))}
    hit_keys = {(h.check_id, h.instance_key) for h in hits}
    # Findings whose instance moved (e.g. a line-numbered key in a newer export) are matched on check and description,
    # so their status and history carry over.
    by_detail: dict[tuple[str, str], list[Finding]] = {}
    for k, f in existing.items():
        if k not in hit_keys:
            by_detail.setdefault((f.check_id, f.detail), []).append(f)
    seen: set[tuple[str, str]] = set()
    for h in hits:
        key = (h.check_id, h.instance_key)
        if key in seen:  # one finding per instance
            continue
        seen.add(key)
        c = CHECK_BY_ID[h.check_id]
        f = existing.get(key)
        if f is None and by_detail.get((h.check_id, h.detail)):
            f = by_detail[(h.check_id, h.detail)].pop(0)
            existing.pop((f.check_id, f.instance_key), None)
            f.instance_key = h.instance_key
            existing[key] = f
        if f is None:
            f = Finding(assessment_id=device.assessment_id, device_id=device.id, check_id=c.id, instance_key=h.instance_key,
                        severity=c.severity, cvss=Decimal(str(c.cvss)), status="open")
            db.add(f)
        elif f.status == "fixed":
            # Marked or verified fixed, but the latest configuration still has it: reopen.
            why = "Found again in the latest configuration" if f.verified_at else "Marked fixed, but still present in the latest configuration"
            db.add(FindingStatusChange(finding_id=f.id, from_status="fixed", to_status="open", comment=why))
            db.add(FindingEvent(finding_id=f.id, kind="reopened", detail=why))
            f.status, f.verified_at, f.work_state = "open", None, "todo"
        f.severity, f.cvss = c.severity, Decimal(str(c.cvss))
        f.evidence = _evidence(h.lines, raw)
        f.detail = h.detail
        f.fix_cli = h.cli
    now = datetime.now(UTC)
    for key, f in existing.items():
        if key in seen:
            continue
        if f.check_id not in applicable_ids:
            db.delete(f)  # the check no longer runs on this device (removed, turned off or out of scope): not a fix
            continue
        if f.verified_at:
            continue
        # No longer in the configuration: kept as verified fixed, with its last evidence, as proof of the fix.
        if f.status == "false_positive":
            continue  # not a fix: it was never a real issue
        if f.status != "fixed":
            db.add(FindingStatusChange(finding_id=f.id, from_status=f.status, to_status="fixed",
                                       comment="Verified: no longer found in the configuration"))
        db.add(FindingEvent(finding_id=f.id, kind="verified", detail="No longer found when the updated configuration was analysed"))
        f.status, f.verified_at = "fixed", now

    device.analysed_at = datetime.now(UTC)
    device.checks_run = len(applicable)
    failing = {k[0] for k in seen}
    device.compliance_pct = round(100 * (len(applicable) - len(failing)) / len(applicable)) if applicable else 100
    return len(seen)


def analyse_assessment(db: Session, assessment_id: str) -> int:
    total = 0
    for device in db.scalars(select(Device).where(Device.assessment_id == assessment_id)):
        total += analyse_device(db, device)
    return total
