"""Job queue: claims are exclusive, the worker runs runs and report exports, queued jobs aren't failed too early."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import select

from app import db as appdb
from app import runs, worker
from app.config import get_settings
from app.models import Job, User

from .conftest import CSRF, login

FIX = Path(__file__).parent / "fixtures"


def test_worker_mode_queues_and_worker_runs(client, monkeypatch):
    monkeypatch.setattr(get_settings(), "run_mode", "worker")
    login(client, "auditor")
    aid = client.post("/api/assessments", json={"name": "Q", "client": "Acme"}, headers=CSRF).json()["id"]
    client.post(f"/api/assessments/{aid}/configs?analyse=false", files={"file": ("a.cfg", (FIX / "asa-firewall.cfg").read_bytes())}, headers=CSRF)
    run = client.post(f"/api/assessments/{aid}/runs", headers=CSRF).json()
    rep = client.post(f"/api/assessments/{aid}/reports?background=true", json={"type": "executive", "format": "html"}, headers=CSRF).json()
    assert run["status"] == "queued" and rep["status"] == "queued"
    # Two claims never return the same job.
    first, second = worker.claim(), worker.claim()
    assert first and second and first.id != second.id and worker.claim() is None
    for j in (first, second):
        runs.execute_job(j.id)
    assert client.get(f"/api/jobs/{run['id']}").json()["status"] == "done"
    done = next(r for r in client.get(f"/api/assessments/{aid}/reports").json() if r["id"] == rep["id"])
    assert done["status"] == "done" and client.get(done["downloadUrl"]).status_code == 200


def test_queued_job_waits_but_not_forever(client):
    login(client, "auditor")
    aid = client.post("/api/assessments", json={"name": "Q2", "client": "Acme"}, headers=CSRF).json()["id"]
    with appdb.session_factory()() as db:
        uid = db.scalar(select(User.id))
        recent = Job(kind=runs.KIND, assessment_id=aid, status="queued", payload={"user_id": str(uid)},
                     created_at=datetime.now(UTC) - timedelta(minutes=5))
        old = Job(kind=runs.KIND, assessment_id=aid, status="queued", payload={"user_id": str(uid)},
                  created_at=datetime.now(UTC) - timedelta(hours=1))
        db.add_all([recent, old])
        db.commit()
        ids = recent.id, old.id
    assert client.get(f"/api/jobs/{ids[0]}").json()["status"] == "queued"  # a busy worker is not an error
    gone = client.get(f"/api/jobs/{ids[1]}").json()
    assert gone["status"] == "failed" and "worker" in gone["error"]
