"""Performance check: an assessment of N synthetic devices, then one full run (checks, exposure, compliance, all reports).

Usage:  uv run python scripts/perf_run.py [N]      (default 60)
Uses the development database and deletes the assessment afterwards. Prints timings and peak memory.
"""

import resource
import sys
import time
from pathlib import Path

from sqlalchemy import select

from app.db import session_factory
from app.models import Assessment, User
from app.routers.assessments import _summaries
from app.routers.configs import store_config_all
from app.runs import start_run

FIX = Path(__file__).resolve().parents[1] / "tests" / "fixtures"
SOURCES = ["asa-firewall.cfg", "ios-xe-router.cfg", "ios-switch.cfg", "fortigate.conf", "junos-srx.set", "panos.xml", "nxos-switch.cfg"]


def synthetic(i: int) -> tuple[str, bytes]:
    name = SOURCES[i % len(SOURCES)]
    text = (FIX / name).read_text()
    tag = f"perf{i:04d}"
    # Unique hostname (and so a unique file hash) for every copy.
    for old in ("asa-legacy-dmz-01", "rtr-wan-core-01", "sw-access-hq-fl2-01", "fw-branch-dxb-01", "srx-wan-01", "fw-dc-edge-01", "sw-dc-core-01"):
        text = text.replace(old, f"{old}-{tag}")
    text += f"\n! {tag}\n" if not name.endswith(".xml") else f"\n<!-- {tag} -->\n"
    return f"{tag}-{name}", text.encode()


def main() -> None:
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 60
    with session_factory()() as db:
        user = db.scalar(select(User).where(User.role == "admin"))
        a = Assessment(name=f"Performance test {n}", client="ABH2 perf", frameworks=["cis", "pci", "nist", "iso"])
        db.add(a)
        db.commit()
        aid = a.id
        t = time.perf_counter()
        for i in range(n):
            name, data = synthetic(i)
            store_config_all(db, a, name, data, user.id, analyse=False)
        db.commit()
        upload = time.perf_counter() - t
        t = time.perf_counter()
        job = start_run(db, a, user, "perf", inline=True)
        run = time.perf_counter() - t
        db.refresh(job)
        t = time.perf_counter()
        _summaries(db)
        listing = time.perf_counter() - t
        from app.analysis.summary import dashboard

        t = time.perf_counter()
        dashboard(db, aid)
        dash = time.perf_counter() - t
        res = job.result or {}
        print(f"devices: {n}")
        print(f"upload and parse: {upload:.1f} s ({upload / n * 1000:.0f} ms per device)")
        print(f"full run: {run:.1f} s, status {job.status}, {res.get('findings')} open findings, {len(res.get('reports', []))} reports")
        print(f"assessment list: {listing:.2f} s · dashboard: {dash:.2f} s")
        print(f"peak memory: {resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1024 * 1024 if sys.platform == 'darwin' else 1024):.0f} MB")
        db.delete(db.get(Assessment, aid))
        db.commit()


if __name__ == "__main__":
    main()
