"""Data retention: remove generated report files, run logs and archived assessments after the periods an admin sets.

Approved reports are never removed automatically (they are the issued record). A value of 0 keeps data for ever.
Runs in the background every few hours; a Postgres advisory lock makes sure only one process does it at a time.
"""

import logging
import threading
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, select, text
from sqlalchemy.orm import Session

from .db import session_factory
from .models import AppSetting, Assessment, Job, JobEvent, Report

log = logging.getLogger(__name__)
KEY = "retention"
DEFAULTS = {"reportsDays": 0, "runLogsDays": 0, "archivedDays": 0}
LOCK_ID = 0x41424832  # "ABH2"
INTERVAL = 6 * 3600


def get_policy(db: Session) -> dict[str, int]:
    row = db.get(AppSetting, KEY)
    return {**DEFAULTS, **(row.value if row else {})}


def set_policy(db: Session, policy: dict[str, int]) -> dict[str, int]:
    clean = {k: max(0, min(3650, int(policy.get(k, DEFAULTS[k])))) for k in DEFAULTS}
    row = db.get(AppSetting, KEY)
    if row is None:
        db.add(AppSetting(key=KEY, value=clean))
    else:
        row.value = clean
    return clean


def purge(db: Session, now: datetime | None = None) -> dict[str, Any]:
    """Apply the policy once. Returns what was removed."""
    from .routers.reports import _dir

    now = now or datetime.now(UTC)
    p = get_policy(db)
    out = {"reports": 0, "runLogs": 0, "assessments": 0}
    if p["reportsDays"]:
        old = list(db.scalars(select(Report).where(Report.created_at < now - timedelta(days=p["reportsDays"]), Report.state != "approved")))
        for r in old:
            if r.file_path:
                (_dir() / r.file_path).unlink(missing_ok=True)
            db.delete(r)
        out["reports"] = len(old)
    if p["runLogsDays"]:
        jobs = select(Job.id).where(Job.finished_at < now - timedelta(days=p["runLogsDays"]))
        out["runLogs"] = db.execute(delete(JobEvent).where(JobEvent.job_id.in_(jobs))).rowcount or 0
    if p["archivedDays"]:
        gone = list(db.scalars(select(Assessment).where(Assessment.status == "archived",
                                                        Assessment.updated_at < now - timedelta(days=p["archivedDays"]))))
        for a in gone:
            for r in db.scalars(select(Report).where(Report.assessment_id == a.id)):
                if r.file_path:
                    (_dir() / r.file_path).unlink(missing_ok=True)
            db.delete(a)
        out["assessments"] = len(gone)
    return out


def run_once() -> dict[str, Any] | None:
    with session_factory()() as db:
        if not db.scalar(text("select pg_try_advisory_xact_lock(:k)"), {"k": LOCK_ID}):
            return None  # another process is doing it
        result = purge(db)
        if any(result.values()):
            from .security import audit

            audit(db, "retention_applied", None, detail=result)
        db.commit()
        return result


def start_scheduler() -> threading.Event:
    stop = threading.Event()

    def loop() -> None:
        while not stop.wait(60 if not loop.started else INTERVAL):  # type: ignore[attr-defined]
            loop.started = True  # type: ignore[attr-defined]
            try:
                run_once()
            except Exception:
                log.exception("retention run failed")

    loop.started = False  # type: ignore[attr-defined]
    threading.Thread(target=loop, name="retention", daemon=True).start()
    return stop
