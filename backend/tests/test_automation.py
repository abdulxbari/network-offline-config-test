"""Scheduled runs, config drift records and alerts (outbox, rules, channels)."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from app import alerts as al
from app import integrations as ig
from app import runs
from app import schedules as sch
from app.db import session_factory
from app.models import AlertMessage, Job

from .conftest import login
from .test_network import EDGE

CSRF = {"X-Requested-With": "abh2"}


def test_next_run_times():
    t = datetime(2027, 3, 10, 12, 0, tzinfo=UTC)  # a Wednesday
    daily = SimpleNamespace(frequency="daily", hour=2, minute=30, weekday=0, day_of_month=1)
    assert sch.next_run(daily, t) == datetime(2027, 3, 11, 2, 30, tzinfo=UTC)
    weekly = SimpleNamespace(frequency="weekly", hour=2, minute=0, weekday=0, day_of_month=1)
    assert sch.next_run(weekly, t) == datetime(2027, 3, 15, 2, 0, tzinfo=UTC)  # next Monday
    monthly = SimpleNamespace(frequency="monthly", hour=1, minute=0, weekday=0, day_of_month=5)
    assert sch.next_run(monthly, t) == datetime(2027, 4, 5, 1, 0, tzinfo=UTC)
    dec = SimpleNamespace(frequency="monthly", hour=1, minute=0, weekday=0, day_of_month=5)
    assert sch.next_run(dec, datetime(2027, 12, 20, tzinfo=UTC)) == datetime(2028, 1, 5, 1, 0, tzinfo=UTC)


def _assessment(client) -> str:
    aid = client.post("/api/assessments", json={"name": "Auto", "client": "Acme"}, headers=CSRF).json()["id"]
    client.post(f"/api/assessments/{aid}/configs", files={"file": ("edge.cfg", EDGE)}, headers=CSRF)
    return aid


def test_schedule_starts_a_run_when_due(client, monkeypatch):
    monkeypatch.setattr(runs, "dispatch", lambda job_id, inline=False: None)  # queue only; don't execute here
    login(client, "auditor")
    aid = _assessment(client)
    s = client.post("/api/schedules", json={"assessmentId": aid, "frequency": "daily", "hour": 3}, headers=CSRF)
    assert s.status_code == 201, s.text
    body = s.json()
    assert body["description"] == "Every day at 03:00" and datetime.fromisoformat(body["nextRunAt"]) > datetime.now(UTC)
    with session_factory()() as db:
        assert sch.run_due_schedules(db) == 0  # not due yet
        n = sch.run_due_schedules(db, now=datetime.now(UTC) + timedelta(days=1, hours=1))
        db.commit()
    assert n == 1
    after = client.get("/api/schedules").json()[0]
    assert after["lastJobId"] and after["lastMessage"] == "Run started" and datetime.fromisoformat(after["nextRunAt"]) > datetime.now(UTC)
    with session_factory()() as db:
        assert db.scalar(select(Job).where(Job.id == after["lastJobId"])).status == "queued"
    login(client, "viewer")
    assert client.post("/api/schedules", json={"assessmentId": aid}, headers=CSRF).status_code == 403


@pytest.fixture
def hooks(monkeypatch):
    posts: list[tuple[str, dict]] = []
    mails: list = []
    monkeypatch.setattr(ig, "TRANSPORT", lambda m, url, h, body, ctx: (posts.append((url, body)) or (200, {"text": "ok"})))
    monkeypatch.setattr(al, "SMTP", lambda cfg, pw, msg, ctx: mails.append((cfg["email"]["host"], pw, msg)))
    return posts, mails


def test_drift_is_recorded_and_alerted(client, hooks):
    posts, mails = hooks
    login(client, "admin")
    r = client.put("/api/alerts", json={"rules": {"config_drift": True, "new_critical_high": True},
                                        "email": {"enabled": True, "host": "relay.example.internal", "from": "abh2@example.internal",
                                                  "to": "noc@example.internal, sec@example.internal"},
                                        "slack": {"enabled": True}, "slackUrl": "https://hooks.slack.example/T000/B000/XXXX", "emailPassword": "relay-pw"},
                   headers=CSRF)
    assert r.status_code == 200, r.text
    cfg = r.json()
    assert cfg["email"]["to"] == ["noc@example.internal", "sec@example.internal"] and cfg["email"]["passwordSet"]
    assert cfg["slack"]["url"] == "" and cfg["slack"]["urlSet"] and cfg["slack"]["host"] == "hooks.slack.example"  # the token isn't shown
    aid = _assessment(client)
    newer = EDGE.replace(b"end\n", b"line vty 0 4\n transport input telnet\n!\nend\n")
    assert client.post(f"/api/assessments/{aid}/configs", files={"file": ("edge.cfg", newer)}, headers=CSRF).status_code == 201
    drift = client.get(f"/api/assessments/{aid}/drift").json()
    assert len(drift) == 1 and drift[0]["added"] == 3 and drift[0]["removed"] == 0 and drift[0]["newFindings"] >= 1
    detail = client.get(f"/api/drift/{drift[0]['id']}").json()
    assert any(r["kind"] == "add" and "telnet" in r["text"] for r in detail["diff"])
    # The alert waits in the outbox until the scheduler sends it.
    with session_factory()() as db:
        assert al.send_pending(db) == 1
        db.commit()
    assert posts[-1][0] == "https://hooks.slack.example/T000/B000/XXXX" and "Configuration changed: edge-rtr-01" in posts[-1][1]["text"]
    host, pw, msg = mails[-1]
    assert host == "relay.example.internal" and pw == "relay-pw" and msg["To"] == "noc@example.internal, sec@example.internal"
    sent = client.get("/api/alerts/messages").json()[0]
    assert sent["status"] == "sent" and sent["results"] == {"email": "ok", "slack": "ok"}


def test_failed_channel_retries_then_gives_up(client, monkeypatch):
    def broken(m, url, h, body, ctx):
        return 500, {"text": "down"}

    monkeypatch.setattr(ig, "TRANSPORT", broken)
    login(client, "admin")
    client.put("/api/alerts", json={"rules": {"run_failed": True}, "webhook": {"enabled": True}, "webhookUrl": "https://soar.example.internal/hook"},
               headers=CSRF)
    with session_factory()() as db:
        al.notify(db, "run_failed", "Assessment run failed: X", "boom")
        db.commit()
        for _ in range(3):
            al.send_pending(db)
            db.commit()
        m = db.scalar(select(AlertMessage).order_by(AlertMessage.id.desc()))
        assert m.status == "failed" and m.attempts == 3 and "500" in m.results["webhook"]
    assert not client.post("/api/alerts/test", json={"channel": "webhook"}, headers=CSRF).json()["ok"]
    assert not client.post("/api/alerts/test", json={"channel": "teams"}, headers=CSRF).json()["ok"]  # not turned on


def test_rules_off_means_no_alert(client, hooks):
    login(client, "admin")
    client.put("/api/alerts", json={"rules": {"config_drift": False}, "slack": {"enabled": True}, "slackUrl": "https://hooks.slack.example/x"},
               headers=CSRF)
    with session_factory()() as db:
        assert al.notify(db, "config_drift", "x", "y") is None
        assert al.notify(db, "run_failed", "x", "y") is not None  # on by default
    bad = client.put("/api/alerts", json={"email": {"enabled": True, "host": ""}}, headers=CSRF)
    assert bad.status_code == 422
    bad = client.put("/api/alerts", json={"teams": {"enabled": True}, "teamsUrl": "http://teams.example/x"}, headers=CSRF)
    assert bad.status_code == 422 and "https" in bad.text
