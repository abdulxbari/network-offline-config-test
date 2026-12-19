"""Config collectors: import saved configuration files automatically, without touching devices.

A collector reads a folder on the ABH2 server (typically where a backup tool such as Oxidized or RANCID writes, or a
read-only mount of it) and imports files that are new or changed since its last pull into an assessment. A newer export
of a device replaces the old one, so finding statuses carry over. Optionally it then starts an assessment run.

Safety: collectors only read inside the collector root (ABH2_COLLECTOR_ROOT), never follow links out of it,
read regular files only, skip .git internals, and never run anything (the Git commit is read from .git files).
"""

import fnmatch
import hashlib
import logging
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from .config import get_settings
from .db import session_factory
from .models import Assessment, Collector, CollectorPull, User
from .parsing import MAX_BYTES

log = logging.getLogger(__name__)
MAX_FILES = 500
LOCK_ID = 0x41424833  # different from retention's
TICK = 60


class CollectorError(Exception):
    pass


def root() -> Path:
    s = get_settings()
    return (s.collector_root or s.data_dir / "collect").resolve()


def safe_dir(rel: str) -> Path:
    """The collector's folder, resolved, and refused if it isn't inside the collector root."""
    base = root()
    p = (base / rel.strip().lstrip("/")).resolve()
    if p != base and not p.is_relative_to(base):
        raise CollectorError("The folder must be inside the collector folder on the server.")
    if not p.is_dir():
        raise CollectorError(f"Folder not found: {rel or '/'} (inside {base}).")
    return p


def list_folders(depth: int = 2) -> list[str]:
    base = root()
    if not base.is_dir():
        return []
    out: list[str] = []

    def walk(d: Path, level: int) -> None:
        for c in sorted(d.iterdir()):
            if c.is_dir() and not c.is_symlink() and not c.name.startswith("."):
                out.append(str(c.relative_to(base)))
                if level < depth and len(out) < 200:
                    walk(c, level + 1)

    walk(base, 1)
    return out


def git_commit(d: Path) -> str:
    """The checked-out commit of a Git working copy, read from .git files (no git command is run)."""
    g = d / ".git"
    try:
        head = (g / "HEAD").read_text().strip()
        if not head.startswith("ref: "):
            return head[:40]
        ref = head[5:]
        f = g / ref
        if f.is_file():
            return f.read_text().strip()[:40]
        packed = g / "packed-refs"
        if packed.is_file():
            for line in packed.read_text().splitlines():
                if line.endswith(" " + ref):
                    return line.split()[0][:40]
    except OSError:
        pass
    return ""


def files_in(d: Path, pattern: str) -> list[Path]:
    """Regular files under d matching the pattern (by name or relative path), never following links, skipping hidden folders."""
    out: list[Path] = []
    for p in sorted(d.rglob("*")):
        rel = p.relative_to(d)
        if any(part.startswith(".") for part in rel.parts) or p.is_symlink() or not p.is_file():
            continue
        if fnmatch.fnmatch(p.name, pattern) or fnmatch.fnmatch(str(rel), pattern):
            out.append(p)
        if len(out) > MAX_FILES:
            break
    return out


def pull(db: Session, c: Collector, trigger: str = "manual", user: User | None = None) -> CollectorPull:
    from .routers.configs import DuplicateConfig, store_config_all
    from .runs import NothingToRun, RunInProgress, start_run

    rec = CollectorPull(collector_id=c.id, trigger=trigger, found=0, changed=0, imported=0, errors=[], commit="")
    a = db.get(Assessment, c.assessment_id)
    try:
        d = safe_dir(c.path)
        files = files_in(d, c.pattern or "*")
        if len(files) > MAX_FILES:
            raise CollectorError(f"More than {MAX_FILES} files match; narrow the folder or pattern.")
    except (CollectorError, OSError) as e:
        rec.errors = [str(e)]
        c.last_status, c.last_message, c.last_pull_at = "error", str(e), datetime.now(UTC)
        from .alerts import notify

        notify(db, "collector_error", f"Collector failed: {c.name}", str(e), {"collectorId": str(c.id)})
        db.add(rec)
        return rec
    rec.commit = git_commit(d) if c.kind == "git" else ""
    state = dict(c.state or {})
    owner = user or (db.get(User, c.created_by) if c.created_by else None)
    for p in files:
        rel = str(p.relative_to(d))
        rec.found += 1
        try:
            if p.stat().st_size > MAX_BYTES:
                rec.errors.append(f"{rel}: larger than {MAX_BYTES // (1024 * 1024)} MB, skipped")
                continue
            data = p.read_bytes()
        except OSError as e:
            rec.errors.append(f"{rel}: {e.strerror or e}")
            continue
        digest = hashlib.sha256(data).hexdigest()
        if state.get(rel) == digest:
            continue
        rec.changed += 1
        try:
            with db.begin_nested():
                results = store_config_all(db, a, rel, data, owner.id if owner else None, analyse=True, replace=True, source="collector")
            rec.imported += len(results)
            for _cf, _dev, outcome, _n in results:
                if outcome.status == "failed":
                    rec.errors.append(f"{rel}: {outcome.message}")
        except DuplicateConfig:
            pass  # the same file is already in the assessment (uploaded by hand)
        except Exception as e:
            log.exception("collector import failed for %s", rel)
            rec.errors.append(f"{rel}: couldn't be imported ({type(e).__name__})")
            continue
        state[rel] = digest
    c.state = state
    c.last_pull_at = datetime.now(UTC)
    c.last_status = "warning" if rec.errors else "ok"
    c.last_message = (f"{rec.changed} changed of {rec.found} files" + (f"; {len(rec.errors)} problem(s)" if rec.errors else ""))
    rec.errors = rec.errors[:50]
    if rec.imported and c.run_after and owner is not None:
        try:
            rec.run_job_id = start_run(db, a, owner, None).id
        except (RunInProgress, NothingToRun):
            pass
    db.add(rec)
    return rec


def due(c: Collector, now: datetime) -> bool:
    return bool(c.enabled and c.interval_minutes > 0
                and (c.last_pull_at is None or now - c.last_pull_at >= timedelta(minutes=c.interval_minutes)))


def run_due() -> int:
    """Pull every collector whose interval has passed. One process at a time across the installation."""
    n = 0
    with session_factory()() as db:
        if not db.scalar(text("select pg_try_advisory_xact_lock(:k)"), {"k": LOCK_ID}):
            return 0
        now = datetime.now(UTC)
        for c in db.scalars(select(Collector).where(Collector.enabled)):
            if due(c, now):
                pull(db, c, "schedule")
                n += 1
        db.commit()
    return n


def start_scheduler() -> threading.Event:
    stop = threading.Event()

    def loop() -> None:
        while not stop.wait(TICK):
            try:
                run_due()
            except Exception:
                log.exception("collector schedule failed")
            try:
                from .integrations import run_tick

                run_tick()  # SIEM forwarding and ticket status sync
            except Exception:
                log.exception("integration schedule failed")

    threading.Thread(target=loop, name="collectors", daemon=True).start()
    return stop


def summary(c: Collector, assessment_name: str, last: CollectorPull | None) -> dict[str, Any]:
    return {"id": str(c.id), "name": c.name, "kind": c.kind, "path": c.path, "pattern": c.pattern, "assessmentId": c.assessment_id,
            "assessmentName": assessment_name, "intervalMinutes": c.interval_minutes, "runAfter": c.run_after, "enabled": c.enabled,
            "lastPullAt": c.last_pull_at.isoformat() if c.last_pull_at else None, "lastStatus": c.last_status, "lastMessage": c.last_message,
            "filesTracked": len(c.state or {}), "lastPull": pull_out(last) if last else None}


def pull_out(p: CollectorPull) -> dict[str, Any]:
    return {"id": p.id, "at": p.at.isoformat() if p.at else None, "trigger": p.trigger, "found": p.found, "changed": p.changed,
            "imported": p.imported, "errors": p.errors, "commit": p.commit, "runJobId": str(p.run_job_id) if p.run_job_id else None}
