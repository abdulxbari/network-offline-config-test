"""Scheduled assessment runs and config drift records."""

import difflib
import logging
from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import get_settings
from .models import Assessment, Device, DriftEvent, Finding, Schedule, User
from .redact import redact_line

log = logging.getLogger(__name__)
MAX_DIFF = 400


def tz() -> ZoneInfo:
    try:
        return ZoneInfo(get_settings().timezone or "UTC")
    except (ZoneInfoNotFoundError, ValueError):
        log.warning("unknown ABH2_TIMEZONE %r; using UTC", get_settings().timezone)
        return ZoneInfo("UTC")


def next_run(s: Schedule, after: datetime) -> datetime:
    """The first scheduled time strictly after `after`, in the server's time zone, returned in UTC."""
    z = tz()
    local = after.astimezone(z)
    if s.frequency == "daily":
        cand = local.replace(hour=s.hour, minute=s.minute, second=0, microsecond=0)
        if cand <= local:
            cand += timedelta(days=1)
    elif s.frequency == "weekly":
        cand = local.replace(hour=s.hour, minute=s.minute, second=0, microsecond=0) + timedelta(days=(s.weekday - local.weekday()) % 7)
        if cand <= local:
            cand += timedelta(days=7)
    else:
        cand = local.replace(day=s.day_of_month, hour=s.hour, minute=s.minute, second=0, microsecond=0)
        if cand <= local:
            month, year = (cand.month % 12) + 1, cand.year + (cand.month // 12)
            cand = cand.replace(year=year, month=month)
    return cand.astimezone(UTC)


def describe(s: Schedule) -> str:
    t = f"{s.hour:02d}:{s.minute:02d}"
    if s.frequency == "daily":
        return f"Every day at {t}"
    if s.frequency == "weekly":
        return f"Every {['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'][s.weekday]} at {t}"
    return f"On day {s.day_of_month} of each month at {t}"


def run_due_schedules(db: Session, now: datetime | None = None) -> int:
    from .alerts import notify
    from .runs import NothingToRun, RunInProgress, start_run

    now = now or datetime.now(UTC)
    n = 0
    for s in db.scalars(select(Schedule).where(Schedule.enabled, Schedule.next_run_at <= now)):
        a = db.get(Assessment, s.assessment_id)
        owner = db.get(User, s.created_by) if s.created_by else None
        s.last_run_at, s.next_run_at = now, next_run(s, now)
        if a is None or owner is None or not owner.is_active:
            s.last_message = "Not run: the person who set up this schedule no longer has access."
            notify(db, "run_failed", f"Scheduled run skipped: {a.name if a else s.assessment_id}", s.last_message, {"assessmentId": s.assessment_id})
            continue
        try:
            job = start_run(db, a, owner, None)
            s.last_job_id, s.last_message = job.id, "Run started"
            n += 1
        except RunInProgress:
            s.last_message = "Skipped: a run was already going"
        except NothingToRun as e:
            s.last_message = f"Not run: {e}"
    return n


def summary(s: Schedule, assessment_name: str) -> dict[str, Any]:
    return {"id": str(s.id), "assessmentId": s.assessment_id, "assessmentName": assessment_name, "frequency": s.frequency, "hour": s.hour,
            "minute": s.minute, "weekday": s.weekday, "dayOfMonth": s.day_of_month, "enabled": s.enabled, "description": describe(s),
            "nextRunAt": s.next_run_at.isoformat() if s.next_run_at and s.enabled else None,
            "lastRunAt": s.last_run_at.isoformat() if s.last_run_at else None, "lastJobId": str(s.last_job_id) if s.last_job_id else None,
            "lastMessage": s.last_message, "timezone": str(tz())}


# ---------------------------------------------------------------- drift
def record_drift(db: Session, device: Device, old_text: str, new_text: str, old_file: str, new_file: str, source: str) -> DriftEvent | None:
    """Called when a newer export replaces a device's configuration. Stores a masked diff; None if nothing changed."""
    old = [redact_line(x) for x in old_text.splitlines()]
    new = [redact_line(x) for x in new_text.splitlines()]
    rows: list[dict[str, Any]] = []
    added = removed = 0
    for group in difflib.SequenceMatcher(a=old, b=new, autojunk=False).get_grouped_opcodes(2):
        rows.append({"kind": "hunk", "text": f"@@ line {group[0][1] + 1} → line {group[0][3] + 1} @@"})
        for tag, i1, i2, j1, j2 in group:
            if tag == "equal":
                rows += [{"kind": "ctx", "text": x} for x in old[i1:i2]]
                continue
            if tag in ("replace", "delete"):
                removed += i2 - i1
                rows += [{"kind": "del", "text": x} for x in old[i1:i2]]
            if tag in ("replace", "insert"):
                added += j2 - j1
                rows += [{"kind": "add", "text": x} for x in new[j1:j2]]
    if not added and not removed:
        return None
    ev = DriftEvent(assessment_id=device.assessment_id, device_id=device.id, old_file=old_file[:255], new_file=new_file[:255], added=added,
                    removed=removed, diff=rows[:MAX_DIFF], source=source, new_findings=0, fixed_findings=0)
    db.add(ev)
    return ev


def finish_drift(db: Session, ev: DriftEvent, device: Device, since: datetime) -> None:
    """After the replaced device is analysed: how many findings appeared and were fixed, then alert."""
    from .alerts import notify

    ev.new_findings = len(list(db.scalars(select(Finding.id).where(Finding.device_id == device.id, Finding.created_at >= since,
                                                                     Finding.status == "open"))))
    ev.fixed_findings = len(list(db.scalars(select(Finding.id).where(Finding.device_id == device.id, Finding.verified_at >= since))))
    a = db.get(Assessment, device.assessment_id)
    notify(db, "config_drift", f"Configuration changed: {device.hostname}",
           f"{device.hostname} in {a.name if a else device.assessment_id}: {ev.added} lines added, {ev.removed} removed. "
           f"{ev.new_findings} new finding(s), {ev.fixed_findings} fixed.",
           {"assessmentId": device.assessment_id, "deviceId": str(device.id), "newFindings": ev.new_findings})
