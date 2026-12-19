"""Alerts: rules decide which events become alerts; channels deliver them (email through your relay, Teams, Slack, webhook).

Events are written to an outbox (alert_messages) in the same transaction as the change that caused them, and the
scheduler delivers pending alerts every minute, retrying up to three times. Only addresses configured here are contacted.
"""

import base64
import logging
import smtplib
import ssl
from collections.abc import Callable
from datetime import UTC, datetime
from email.message import EmailMessage
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .crypto import seal, unseal
from .models import AlertMessage, AppSetting, Assessment, Finding

log = logging.getLogger(__name__)
KEY, SECRETS = "alerts", "alert_secrets"
MAX_ATTEMPTS = 3
RULES = {
    "new_critical_high": "New critical or high findings after a run",
    "config_drift": "A device's configuration changed",
    "sla_overdue": "Fixes past their due date (once a day)",
    "run_failed": "An assessment run failed or a schedule couldn't run",
    "collector_error": "A collector couldn't read its folder",
}
DEFAULTS: dict[str, Any] = {
    "rules": {k: k != "config_drift" for k in RULES},
    "email": {"enabled": False, "host": "", "port": 587, "security": "starttls", "user": "", "from": "", "to": []},
    "teams": {"enabled": False, "url": ""},
    "slack": {"enabled": False, "url": ""},
    "webhook": {"enabled": False, "url": ""},
}
CHANNELS = ("email", "teams", "slack", "webhook")


class AlertError(Exception):
    pass


def get_config(db: Session) -> dict[str, Any]:
    row = db.get(AppSetting, KEY)
    stored = row.value if row else {}
    out = {k: ({**v, **stored.get(k, {})} if isinstance(v, dict) else stored.get(k, v)) for k, v in DEFAULTS.items()}
    return out


def _secret(db: Session, name: str) -> str:
    row = db.get(AppSetting, SECRETS)
    blob = (row.value if row else {}).get(name)
    return unseal(base64.b64decode(blob), b"alerts").decode() if blob else ""


def public_config(db: Session) -> dict[str, Any]:
    cfg = get_config(db)
    sec = db.get(AppSetting, SECRETS)
    have = sec.value if sec else {}
    cfg["email"]["passwordSet"] = bool(have.get("email"))
    for ch in ("teams", "slack", "webhook"):  # webhook URLs embed a secret token: show only the host
        url = _secret(db, ch)
        cfg[ch]["url"] = ""
        cfg[ch]["urlSet"] = bool(url)
        cfg[ch]["host"] = url.split("/")[2] if url.count("/") >= 2 else ""
    return cfg


def save_config(db: Session, cfg: dict[str, Any], secrets: dict[str, str | None]) -> None:
    from .integrations import get_config as ig_config

    insecure = bool(ig_config(db)["tls"]["allowInsecureHttp"])
    clean = {k: ({kk: cfg.get(k, {}).get(kk, vv) for kk, vv in v.items()}) for k, v in DEFAULTS.items()}
    clean["rules"] = {k: bool(clean["rules"].get(k)) for k in RULES}
    e = clean["email"]
    e["to"] = [x.strip() for x in (e["to"] if isinstance(e["to"], list) else str(e["to"]).split(",")) if x.strip()][:50]
    if e["enabled"] and (not e["host"] or not e["from"] or not e["to"] or e["security"] not in ("starttls", "tls", "none")):
        raise AlertError("Email needs the mail relay, a From address and at least one recipient.")
    for ch in ("teams", "slack", "webhook"):
        url = secrets.get(ch)
        if url and not (url.startswith("https://") or (insecure and url.startswith("http://"))):
            raise AlertError(f"The {ch} address must start with https://.")
        clean[ch].pop("url", None)
        if clean[ch]["enabled"] and not (url or _secret(db, ch)):
            raise AlertError(f"Give the {ch} webhook address.")
    row = db.get(AppSetting, KEY)
    if row is None:
        db.add(AppSetting(key=KEY, value=clean))
    else:
        row.value = clean
    sec = db.get(AppSetting, SECRETS)
    value = dict(sec.value) if sec else {}
    for name, v in secrets.items():
        if v is None:
            continue
        if v == "":
            value.pop(name, None)
        else:
            value[name] = base64.b64encode(seal(v.encode(), b"alerts")).decode()
    if sec is None:
        db.add(AppSetting(key=SECRETS, value=value))
    else:
        sec.value = value


# ---------------------------------------------------------------- raising alerts
def notify(db: Session, kind: str, title: str, body: str, data: dict[str, Any] | None = None) -> AlertMessage | None:
    """Queue an alert if its rule is on and a channel is set up. Delivered by the scheduler."""
    cfg = get_config(db)
    if not cfg["rules"].get(kind) or not any(cfg[c]["enabled"] for c in CHANNELS):
        return None
    m = AlertMessage(kind=kind, title=title[:300], body=body[:4000], data=data or {}, status="pending", attempts=0, results={})
    db.add(m)
    return m


def after_run(db: Session, assessment_id: str, started: datetime) -> None:
    rows = list(db.scalars(select(Finding).where(Finding.assessment_id == assessment_id, Finding.created_at >= started,
                                                 Finding.status == "open", Finding.severity.in_(("critical", "high")))))
    if rows:
        a = db.get(Assessment, assessment_id)
        crit = sum(1 for f in rows if f.severity == "critical")
        notify(db, "new_critical_high", f"{len(rows)} new critical/high finding(s): {a.name if a else assessment_id}",
               f"The latest run of {a.client + ' · ' + a.name if a else assessment_id} found {crit} new critical and {len(rows) - crit} new high finding(s).",
               {"assessmentId": assessment_id, "count": len(rows)})


def daily_overdue(db: Session, now: datetime | None = None) -> None:
    """Once a day: one alert per assessment with fixes past their due date."""
    from .routers.remediation import _rows

    now = now or datetime.now(UTC)
    row = db.get(AppSetting, "alerts_overdue_day")
    today = now.date().isoformat()
    if row and row.value.get("day") == today:
        return
    if row is None:
        db.add(AppSetting(key="alerts_overdue_day", value={"day": today}))
    else:
        row.value = {"day": today}
    if not get_config(db)["rules"].get("sla_overdue"):
        return
    for a in db.scalars(select(Assessment).where(Assessment.status != "archived")):
        over = [i for i in _rows(db, a.id) if i["overdue"]]
        if over:
            notify(db, "sla_overdue", f"{len(over)} fix(es) overdue: {a.name}",
                   f"{a.client} · {a.name}: {len(over)} open finding(s) are past their due date. Oldest: {over[0]['title']} on {over[0]['hostname']}.",
                   {"assessmentId": a.id, "count": len(over)})


# ---------------------------------------------------------------- delivery (replaceable in tests)
def _smtp(cfg: dict[str, Any], password: str, msg: EmailMessage, ctx: ssl.SSLContext) -> None:
    e = cfg["email"]
    if e["security"] == "tls":
        server: smtplib.SMTP = smtplib.SMTP_SSL(e["host"], int(e["port"]), timeout=20, context=ctx)
    else:
        server = smtplib.SMTP(e["host"], int(e["port"]), timeout=20)
    with server:
        if e["security"] == "starttls":
            server.starttls(context=ctx)
        if e["user"]:
            server.login(e["user"], password)
        server.send_message(msg)


SMTP: Callable[[dict[str, Any], str, EmailMessage, ssl.SSLContext], None] = _smtp


def _post(db: Session, url: str, body: dict[str, Any]) -> None:
    from . import integrations as ig

    status, _data = ig.TRANSPORT("POST", url, {}, body, ig._ssl_context(ig.get_config(db)))
    if status >= 300:
        raise AlertError(f"answered {status}")


def deliver(db: Session, m: AlertMessage, only: str | None = None) -> dict[str, str]:
    cfg = get_config(db)
    results: dict[str, str] = {}
    text = f"{m.title}\n\n{m.body}"
    for ch in CHANNELS:
        if (only and ch != only) or not cfg[ch]["enabled"] or m.results.get(ch) == "ok":
            continue
        try:
            if ch == "email":
                e = cfg["email"]
                msg = EmailMessage()
                msg["Subject"], msg["From"], msg["To"] = f"[ABH2] {m.title}", e["from"], ", ".join(e["to"])
                msg.set_content(text + "\n\nSent by the ABH2 Offline Network Test Tool.")
                from .integrations import _ssl_context
                from .integrations import get_config as ig_config

                SMTP(cfg, _secret(db, "email"), msg, _ssl_context(ig_config(db)))
            elif ch == "teams":
                _post(db, _secret(db, "teams"), {"@type": "MessageCard", "@context": "https://schema.org/extensions", "summary": m.title,
                                                  "title": m.title, "text": m.body})
            elif ch == "slack":
                _post(db, _secret(db, "slack"), {"text": f"*{m.title}*\n{m.body}"})
            else:
                _post(db, _secret(db, "webhook"), {"source": "abh2", "kind": m.kind, "title": m.title, "body": m.body, "data": m.data,
                                                    "at": m.at.isoformat() if m.at else None})
            results[ch] = "ok"
        except Exception as ex:  # noqa: BLE001 - report every channel's problem, keep going
            results[ch] = str(ex)[:300] or type(ex).__name__
    return results


def send_pending(db: Session) -> int:
    sent = 0
    for m in db.scalars(select(AlertMessage).where(AlertMessage.status == "pending").order_by(AlertMessage.id).limit(50)):
        res = {**m.results, **deliver(db, m)}
        m.results, m.attempts = res, m.attempts + 1
        if res and all(v == "ok" for v in res.values()):
            m.status, m.sent_at = "sent", datetime.now(UTC)
            sent += 1
        elif m.attempts >= MAX_ATTEMPTS:
            m.status = "failed"
    return sent


def test_channel(db: Session, channel: str) -> str:
    m = AlertMessage(kind="test", title="Test alert from ABH2", body="If you can read this, alerts reach this channel.", data={}, results={},
                     at=datetime.now(UTC))
    r = deliver(db, m, only=channel)
    if not r:
        raise AlertError("That channel isn't turned on.")
    if r[channel] != "ok":
        raise AlertError(r[channel])
    return "Test alert sent."


def tick(db: Session) -> None:
    from .schedules import run_due_schedules

    run_due_schedules(db)
    daily_overdue(db)
    send_pending(db)


def recent(db: Session, limit: int = 50) -> list[dict[str, Any]]:
    return [{"id": m.id, "at": m.at.isoformat(), "kind": m.kind, "title": m.title, "body": m.body, "status": m.status, "results": m.results}
            for m in db.scalars(select(AlertMessage).order_by(AlertMessage.id.desc()).limit(limit))]


def pending_count(db: Session) -> int:
    return db.scalar(select(func.count()).select_from(AlertMessage).where(AlertMessage.status == "pending")) or 0

