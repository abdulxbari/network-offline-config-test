"""The job worker: `abh2 worker`. Takes queued jobs (assessment runs, report exports) from the database and runs them.

Jobs are claimed with SELECT … FOR UPDATE SKIP LOCKED, so any number of worker processes can share the queue without
taking the same job twice. Each process runs up to ABH2_WORKER_CONCURRENCY jobs at once. The retention schedule runs
here too.
"""

import logging
import signal
import threading
import time
from datetime import UTC, datetime

from sqlalchemy import select

from .config import get_settings
from .db import session_factory
from .models import Job
from .runs import execute_job

log = logging.getLogger("abh2.worker")
KINDS = ("assessment_run", "report")


def claim() -> Job | None:
    with session_factory()() as db:
        job = db.scalar(select(Job).where(Job.status == "queued", Job.kind.in_(KINDS)).order_by(Job.created_at)
                        .with_for_update(skip_locked=True).limit(1))
        if job is None:
            return None
        job.status, job.started_at, job.heartbeat_at = "running", datetime.now(UTC), datetime.now(UTC)
        db.commit()
        db.refresh(job)
        db.expunge(job)
        return job


def main() -> None:
    from .checks.engine import sync_catalog
    from .retention import start_scheduler

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    n = max(1, get_settings().worker_concurrency)
    with session_factory()() as db:
        sync_catalog(db)
    stop = threading.Event()
    retention = start_scheduler()
    from .collectors import start_scheduler as start_collectors

    collect = start_collectors()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    slots = threading.Semaphore(n)
    log.info("worker started: %d job(s) at a time", n)

    def run(job_id) -> None:
        try:
            execute_job(job_id)
        except Exception:
            log.exception("job %s failed", job_id)
        finally:
            slots.release()

    while not stop.is_set():
        if not slots.acquire(timeout=1):
            continue
        job = claim()
        if job is None:
            slots.release()
            stop.wait(1.0)
            continue
        log.info("job %s (%s) started", job.id, job.kind)
        threading.Thread(target=run, args=(job.id,), name=f"job-{job.id}", daemon=True).start()
    retention.set()
    collect.set()
    # Let running jobs finish (up to a minute) before exiting.
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline and slots._value < n:
        time.sleep(0.5)
    log.info("worker stopped")
