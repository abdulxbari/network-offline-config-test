"""Compliance results: map findings onto framework controls.

A control is
- N/A when it needs process or documentary evidence, or no device in the assessment is in scope;
- failed when any in-scope device has an open or risk-accepted finding for a check mapped to it
  (a risk acceptance is a documented exception, not compliance);
- passed otherwise.

Two figures come out of this:
- per control (strict): fails if any in-scope device fails. This is the audit view.
- score: share of (device, control) pairs that pass. This shows progress when one device in fifty fails.
"""

import uuid
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..checks.catalog import CHECK_BY_ID
from ..models import Assessment, CheckControlMap, ComplianceControl, ComplianceFramework, Device, Finding

FAILING = ("open", "accepted")


@dataclass(frozen=True)
class _Fw:
    id: str
    name: str
    version: str


@dataclass(frozen=True)
class _Ctl:
    framework_id: str
    control_id: str
    title: str
    section: str
    assessable: bool


_CACHE: tuple[list[_Fw], list[_Ctl], dict[tuple[str, str], list[str]]] | None = None


def invalidate_catalog() -> None:
    global _CACHE
    _CACHE = None


def _catalog(db: Session) -> tuple[list[_Fw], list[_Ctl], dict[tuple[str, str], list[str]]]:
    """Frameworks, controls and check mappings change only when the catalogue is synced: read them once per process."""
    global _CACHE
    if _CACHE is None:
        mapping: dict[tuple[str, str], list[str]] = {}
        for m in db.scalars(select(CheckControlMap)):
            mapping.setdefault((m.framework_id, m.control_id), []).append(m.check_id)
        ctls = [_Ctl(c.framework_id, c.control_id, c.title, c.section, c.assessable)
                for c in db.scalars(select(ComplianceControl).order_by(ComplianceControl.framework_id, ComplianceControl.control_id))]
        fws = [_Fw(f.id, f.name, f.version) for f in db.scalars(select(ComplianceFramework).order_by(ComplianceFramework.id))]
        _CACHE = (fws, ctls, mapping)
    return _CACHE


@dataclass
class ControlResult:
    id: str
    title: str
    section: str
    result: str  # pass | fail | na
    evidence: str
    finding_ids: list[uuid.UUID] = field(default_factory=list)
    device_ids: list[uuid.UUID] = field(default_factory=list)
    checks: list[str] = field(default_factory=list)  # the checks that test this control
    in_scope: int = 0  # devices the control applies to


@dataclass
class FrameworkResult:
    id: str
    name: str
    version: str
    controls: list[ControlResult]
    pair_pass: int = 0
    pair_total: int = 0

    @property
    def counts(self) -> dict[str, int]:
        return {r: sum(1 for c in self.controls if c.result == r) for r in ("pass", "fail", "na")}

    @property
    def score(self) -> int | None:
        return round(100 * self.pair_pass / self.pair_total) if self.pair_total else None

    def summary(self) -> dict:
        return {"id": self.id, "name": self.name, "version": self.version, **self.counts, "score": self.score}


@dataclass
class Compliance:
    frameworks: list[FrameworkResult]
    device_pct: dict[uuid.UUID, int]

    @property
    def overall_pct(self) -> int | None:
        """Share of device-control checks passed, across all frameworks."""
        p = sum(f.pair_pass for f in self.frameworks)
        n = sum(f.pair_total for f in self.frameworks)
        return round(100 * p / n) if n else None


def compute(db: Session, assessment_id: str, frameworks: list[str] | None = None) -> Compliance:
    """Compliance for the frameworks chosen on the assessment (or the ones given)."""
    if frameworks is None:
        a = db.get(Assessment, assessment_id)
        frameworks = list(a.frameworks) if a and a.frameworks else None
    from ..checks.custom import refresh as refresh_custom

    refresh_custom(db)  # custom checks and their control mappings, if another process changed them
    devices = list(db.scalars(select(Device).where(Device.assessment_id == assessment_id, Device.analysed_at.is_not(None))))
    findings = list(db.scalars(select(Finding).where(Finding.assessment_id == assessment_id, Finding.status.in_(FAILING))))
    fws, controls, mapping = _catalog(db)

    def in_scope(checks: list[str], d: Device) -> bool:
        return any(c in CHECK_BY_ID and CHECK_BY_ID[c].applies(d.role, d.os) for c in checks)

    device_pass = {d.id: 0 for d in devices}
    device_total = {d.id: 0 for d in devices}
    results: list[FrameworkResult] = []
    for fw in fws:
        if frameworks is not None and fw.id not in frameworks:
            continue
        out = []
        pair_pass = pair_total = 0
        for ctl in (c for c in controls if c.framework_id == fw.id):
            checks = mapping.get((fw.id, ctl.control_id), [])
            if not ctl.assessable:
                out.append(ControlResult(ctl.control_id, ctl.title, ctl.section, "na",
                                         "Not assessable from device configuration. Needs process or documentary evidence."))
                continue
            scoped = [d for d in devices if in_scope(checks, d)]
            if not scoped:
                out.append(ControlResult(ctl.control_id, ctl.title, ctl.section, "na",
                                         "No device in this assessment is in scope for this control.", checks=checks))
                continue
            scoped_ids = {d.id for d in scoped}
            bad = [f for f in findings if f.check_id in checks and f.device_id in scoped_ids]
            bad_devices = sorted({f.device_id for f in bad}, key=str)
            for d in scoped:
                device_total[d.id] += 1
                pair_total += 1
                if d.id not in bad_devices:
                    device_pass[d.id] += 1
                    pair_pass += 1
            if bad:
                accepted = sum(1 for f in bad if f.status == "accepted")
                names = sorted({CHECK_BY_ID[f.check_id].title for f in bad if f.check_id in CHECK_BY_ID})
                evidence = (f"{len(bad_devices)} of {len(scoped)} devices in scope fail: {'; '.join(names)}."
                            + (f" {accepted} finding{'s' if accepted > 1 else ''} accepted as risk." if accepted else ""))
                out.append(ControlResult(ctl.control_id, ctl.title, ctl.section, "fail", evidence,
                                         [f.id for f in bad], bad_devices, checks, len(scoped)))
            else:
                out.append(ControlResult(ctl.control_id, ctl.title, ctl.section, "pass",
                                         f"All {len(scoped)} device{'s' if len(scoped) > 1 else ''} in scope meet this control "
                                         f"({len(checks)} check{'s' if len(checks) > 1 else ''}).", checks=checks, in_scope=len(scoped)))
        results.append(FrameworkResult(fw.id, fw.name, fw.version, out, pair_pass, pair_total))
    pct = {d: round(100 * device_pass[d] / device_total[d]) if device_total[d] else 100 for d in device_total}
    return Compliance(results, pct)
