"""Integrations with systems inside the customer's network: Jira and ServiceNow tickets, and a SIEM over syslog.

Nothing here reaches the internet unless an administrator points it there. Secrets (API tokens, passwords) are sealed with
the data key and never returned by the API. HTTPS is required unless an administrator explicitly allows plain HTTP; an
internal certificate authority can be trusted by pasting its PEM.

Tickets: created by hand, in bulk, or after each run for new findings at or above a severity. A periodic sync reads each
ticket's status; when it is closed, the finding is marked "ready to verify" (the next run of the updated configuration
proves the fix).

SIEM: the audit log, new findings and run results are forwarded as RFC 5424 syslog (TLS, TCP or UDP) in CEF or JSON.
A cursor in app settings records what has been sent, so nothing is sent twice and nothing is lost across restarts.
"""

import base64
import json
import logging
import socket
import ssl
import urllib.error
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote, urlparse

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .crypto import seal, unseal
from .models import AppSetting, AuditLog, Device, Finding, FindingEvent, Job, TicketLink, User

log = logging.getLogger(__name__)
KEY, SECRETS, CURSOR = "integrations", "integration_secrets", "siem_cursor"
SEV = ["critical", "high", "medium", "low", "info"]
SEV_CEF = {"critical": 10, "high": 8, "medium": 5, "low": 3, "info": 1}
SYNC_EVERY = timedelta(minutes=30)
MAX_AUTO = 50

DEFAULTS: dict[str, Any] = {
    "jira": {"enabled": False, "url": "", "project": "", "issueType": "Task", "authType": "basic", "user": "", "minSeverity": "high", "auto": False,
             "priorities": {"critical": "Highest", "high": "High", "medium": "Medium", "low": "Low", "info": "Lowest"}},
    "servicenow": {"enabled": False, "url": "", "table": "incident", "assignmentGroup": "", "user": "", "minSeverity": "high", "auto": False,
                   "urgency": {"critical": 1, "high": 1, "medium": 2, "low": 3, "info": 3}, "resolvedStates": ["6", "7"]},
    "siem": {"enabled": False, "host": "", "port": 6514, "protocol": "tls", "format": "cef",
             "events": {"audit": True, "findings": True, "runs": True}},
    "tls": {"caPem": "", "allowInsecureHttp": False},
}


class IntegrationError(Exception):
    pass


# ---------------------------------------------------------------- settings
def get_config(db: Session) -> dict[str, Any]:
    row = db.get(AppSetting, KEY)
    stored = row.value if row else {}
    return {k: {**v, **stored.get(k, {})} for k, v in DEFAULTS.items()}


def secret(db: Session, system: str) -> str:
    row = db.get(AppSetting, SECRETS)
    blob = (row.value if row else {}).get(system)
    return unseal(base64.b64decode(blob), b"integration").decode() if blob else ""


def public_config(db: Session) -> dict[str, Any]:
    cfg = get_config(db)
    sec = db.get(AppSetting, SECRETS)
    has = sec.value if sec else {}
    cfg["jira"]["tokenSet"] = bool(has.get("jira"))
    cfg["servicenow"]["passwordSet"] = bool(has.get("servicenow"))
    return cfg


def save_config(db: Session, cfg: dict[str, Any], secrets: dict[str, str | None]) -> None:
    clean = {k: {kk: cfg.get(k, {}).get(kk, vv) for kk, vv in v.items()} for k, v in DEFAULTS.items()}
    insecure = bool(clean["tls"]["allowInsecureHttp"])
    for system in ("jira", "servicenow"):
        c = clean[system]
        c["url"] = str(c["url"]).strip().rstrip("/")
        if c["enabled"]:
            u = urlparse(c["url"])
            if u.scheme not in ("https", "http") or not u.netloc or (u.scheme == "http" and not insecure):
                raise IntegrationError(f"{'Jira' if system == 'jira' else 'ServiceNow'} needs an https:// address (or allow plain HTTP under TLS).")
        if c["minSeverity"] not in SEV:
            raise IntegrationError("Choose a severity for automatic tickets.")
    if clean["jira"]["enabled"] and not clean["jira"]["project"]:
        raise IntegrationError("Give the Jira project key.")
    s = clean["siem"]
    if s["enabled"] and (not str(s["host"]).strip() or not (0 < int(s["port"]) < 65536) or s["protocol"] not in ("tls", "tcp", "udp")
                         or s["format"] not in ("cef", "json")):
        raise IntegrationError("Give the SIEM's host, port, protocol (TLS, TCP or UDP) and format (CEF or JSON).")
    pem = str(clean["tls"]["caPem"]).strip()
    if pem:
        try:
            ssl.create_default_context(cadata=pem)
        except (ssl.SSLError, ValueError):
            raise IntegrationError("The CA certificate isn't valid PEM.") from None
    old = get_config(db)
    row = db.get(AppSetting, KEY)
    if row is None:
        db.add(AppSetting(key=KEY, value=clean))
    else:
        row.value = clean
    if s["enabled"] and not old["siem"]["enabled"]:
        reset_cursor(db)  # start forwarding from now, not the whole history
    sec = db.get(AppSetting, SECRETS)
    value = dict(sec.value) if sec else {}
    for system, v in secrets.items():
        if v is None:
            continue  # unchanged
        if v == "":
            value.pop(system, None)
        else:
            value[system] = base64.b64encode(seal(v.encode(), b"integration")).decode()
    if sec is None:
        db.add(AppSetting(key=SECRETS, value=value))
    else:
        sec.value = value


# ---------------------------------------------------------------- HTTP (replaceable in tests)
def _ssl_context(cfg: dict[str, Any]) -> ssl.SSLContext:
    pem = cfg["tls"]["caPem"].strip()
    ctx = ssl.create_default_context()
    if pem:
        ctx.load_verify_locations(cadata=pem)
    return ctx


def _urllib(method: str, url: str, headers: dict[str, str], body: Any, ctx: ssl.SSLContext) -> tuple[int, Any]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={"Accept": "application/json", **headers,
                                                                         **({"Content-Type": "application/json"} if data else {})})
    try:
        with urllib.request.urlopen(req, timeout=15, context=ctx) as r:
            raw = r.read(2 * 1024 * 1024)
            try:
                return r.status, json.loads(raw) if raw else {}
            except ValueError:
                return r.status, {"text": raw.decode(errors="replace")[:500]}  # e.g. Slack webhooks answer "ok"
    except urllib.error.HTTPError as e:
        raw = e.read(64 * 1024)
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"message": raw.decode(errors="replace")[:300]}
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise IntegrationError(f"Couldn't reach {urlparse(url).netloc}: {getattr(e, 'reason', e)}") from None


TRANSPORT: Callable[[str, str, dict[str, str], Any, ssl.SSLContext], tuple[int, Any]] = _urllib


def _call(db: Session, system: str, method: str, path: str, body: Any = None) -> Any:
    cfg = get_config(db)
    c = cfg[system]
    if system == "jira" and c["authType"] == "bearer":
        auth = f"Bearer {secret(db, system)}"
    else:
        auth = "Basic " + base64.b64encode(f"{c['user']}:{secret(db, system)}".encode()).decode()
    status, data = TRANSPORT(method, c["url"] + path, {"Authorization": auth}, body, _ssl_context(cfg))
    if status >= 400:
        msg = ""
        if isinstance(data, dict):
            msg = "; ".join(data.get("errorMessages", [])) or json.dumps(data.get("errors") or data.get("error") or data.get("message") or "")[:300]
        raise IntegrationError(f"{'Jira' if system == 'jira' else 'ServiceNow'} answered {status}{': ' + msg if msg else ''}")
    return data


def test(db: Session, system: str) -> str:
    cfg = get_config(db)
    if system == "jira":
        me = _call(db, "jira", "GET", "/rest/api/2/myself")
        proj = _call(db, "jira", "GET", f"/rest/api/2/project/{quote(cfg['jira']['project'])}")
        return f"Connected as {me.get('displayName') or me.get('name', '?')}; project {proj.get('key')} ({proj.get('name')})."
    if system == "servicenow":
        _call(db, "servicenow", "GET", f"/api/now/table/{quote(cfg['servicenow']['table'])}?sysparm_limit=1&sysparm_fields=sys_id")
        return f"Connected; the {cfg['servicenow']['table']} table can be read."
    send_syslog(db, [_event("test", "ABH2 test event", 1, {"msg": "Test event from the ABH2 Offline Network Test Tool"})])
    return f"Test event sent to {cfg['siem']['host']}:{cfg['siem']['port']} over {cfg['siem']['protocol'].upper()}."


# ---------------------------------------------------------------- tickets
def _text(f: Any) -> tuple[str, str]:
    summary = f"[ABH2] {f.title} on {f.hostname}"[:250]
    lines = "\n".join(f"  {e.line}: {e.text}" for e in f.evidence[:8])
    desc = (f"{f.detail}\n\nSeverity: {f.severity} (CVSS {f.cvss})\nDevice: {f.hostname} ({f.os})\nCheck: {f.check_id}\n"
            f"\nEvidence (secrets masked):\n{lines or '  (none)'}\n\nFix: {f.remediation.summary}\n{f.remediation.cli or ''}\n"
            f"\nABH2 finding {f.id}. The fix is verified when a run of the updated configuration no longer finds it.")
    return summary, desc[:30000]


def create_ticket(db: Session, finding_id: Any, system: str, user: User | None) -> TicketLink:
    from .routers.findings import finding_rows

    cfg = get_config(db)
    if not cfg[system]["enabled"]:
        raise IntegrationError(f"{'Jira' if system == 'jira' else 'ServiceNow'} isn't set up.")
    existing = db.scalar(select(TicketLink).where(TicketLink.finding_id == finding_id, TicketLink.system == system))
    if existing:
        return existing
    rows = finding_rows(db, finding_id=finding_id)
    if not rows:
        raise IntegrationError("Finding not found.")
    f = rows[0]
    summary, desc = _text(f)
    if system == "jira":
        c = cfg["jira"]
        body = {"fields": {"project": {"key": c["project"]}, "summary": summary, "description": desc, "issuetype": {"name": c["issueType"]},
                           "priority": {"name": c["priorities"].get(f.severity, "Medium")}, "labels": ["abh2", f.check_id.lower()]}}
        data = _call(db, "jira", "POST", "/rest/api/2/issue", body)
        link = TicketLink(finding_id=f.id, system="jira", key=data["key"], url=f"{c['url']}/browse/{data['key']}", remote_status="Open")
    else:
        c = cfg["servicenow"]
        u = int(c["urgency"].get(f.severity, 2))
        body = {"short_description": summary, "description": desc, "urgency": str(u), "impact": str(u), "category": "security"}
        if c["assignmentGroup"]:
            body["assignment_group"] = c["assignmentGroup"]
        data = _call(db, "servicenow", "POST", f"/api/now/table/{quote(c['table'])}", body)["result"]
        link = TicketLink(finding_id=f.id, system="servicenow", key=data.get("number") or data["sys_id"], remote_id=data["sys_id"],
                          url=f"{c['url']}/nav_to.do?uri={quote(c['table'])}.do?sys_id={data['sys_id']}", remote_status="New")
    link.created_by = user.id if user else None
    db.add(link)
    db.add(FindingEvent(finding_id=f.id, kind="note", detail=f"Ticket {link.key} created in {'Jira' if system == 'jira' else 'ServiceNow'}",
                        user_id=user.id if user else None))
    db.flush()
    return link


def auto_tickets(db: Session, assessment_id: str) -> dict[str, Any]:
    """After a run: tickets for open findings at or above each system's threshold that don't have one yet."""
    cfg = get_config(db)
    out: dict[str, Any] = {}
    for system in ("jira", "servicenow"):
        c = cfg[system]
        if not (c["enabled"] and c["auto"]):
            continue
        floor = SEV.index(c["minSeverity"])
        have = {fid for (fid,) in db.execute(select(TicketLink.finding_id).join(Finding, Finding.id == TicketLink.finding_id)
                                             .where(Finding.assessment_id == assessment_id, TicketLink.system == system))}
        todo = [f for f in db.scalars(select(Finding).where(Finding.assessment_id == assessment_id, Finding.status == "open"))
                if SEV.index(f.severity) <= floor and f.id not in have][:MAX_AUTO]
        made, errors = 0, []
        for f in todo:
            try:
                with db.begin_nested():
                    create_ticket(db, f.id, system, None)
                made += 1
            except IntegrationError as e:
                errors.append(str(e))
                break  # the system is down or refusing: don't hammer it
        out[system] = {"created": made, "error": errors[0] if errors else None}
    return out


def sync_tickets(db: Session) -> dict[str, int]:
    """Read each open ticket's status. A closed ticket marks its open finding 'ready to verify'."""
    cfg = get_config(db)
    checked = closed = failed = 0
    for t in db.scalars(select(TicketLink).where(TicketLink.done.is_(False))):
        if not cfg[t.system]["enabled"]:
            continue
        try:
            if t.system == "jira":
                st = _call(db, "jira", "GET", f"/rest/api/2/issue/{quote(t.key)}?fields=status")["fields"]["status"]
                name, done = st.get("name", ""), st.get("statusCategory", {}).get("key") == "done"
            else:
                r = _call(db, "servicenow", "GET", f"/api/now/table/{quote(cfg['servicenow']['table'])}/{quote(t.remote_id)}?sysparm_fields=state")["result"]
                state = str(r.get("state", ""))
                name, done = f"State {state}", state in [str(x) for x in cfg["servicenow"]["resolvedStates"]]
        except (IntegrationError, KeyError, TypeError) as e:
            failed += 1
            log.warning("ticket sync failed for %s: %s", t.key, e)
            continue
        checked += 1
        t.remote_status, t.synced_at = name[:64], datetime.now(UTC)
        if done:
            t.done = True
            closed += 1
            f = db.get(Finding, t.finding_id)
            if f and f.status == "open" and f.work_state != "ready":
                f.work_state = "ready"
                db.add(FindingEvent(finding_id=f.id, kind="progress", detail=f"Ticket {t.key} closed ({name}): ready to verify"))
    return {"checked": checked, "closed": closed, "failed": failed}


# ---------------------------------------------------------------- SIEM
def _cef_escape(v: Any, header: bool = False) -> str:
    s = str(v).replace("\\", "\\\\")
    s = s.replace("|", "\\|") if header else s.replace("=", "\\=")
    return s.replace("\r", " ").replace("\n", " ")


def _event(sig: str, name: str, severity: int, ext: dict[str, Any]) -> dict[str, Any]:
    return {"sig": sig, "name": name, "severity": severity, "ext": ext}


def format_event(e: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps({"vendor": "ABH2 Technologies", "product": "Offline Network Test Tool", "event": e["sig"], "name": e["name"],
                           "severity": e["severity"], **e["ext"]}, default=str)
    ext = " ".join(f"{k}={_cef_escape(v)}" for k, v in e["ext"].items() if v not in (None, ""))
    return f"CEF:0|ABH2 Technologies|Offline Network Test Tool|1.1|{_cef_escape(e['sig'], True)}|{_cef_escape(e['name'], True)}|{e['severity']}|{ext}"


def _frame(msg: str) -> bytes:
    ts = datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    host = socket.gethostname()[:255] or "-"
    return f"<110>1 {ts} {host} abh2 - - - {msg}".encode()  # facility 13 (log audit), severity 6


def send_syslog(db: Session, events: list[dict[str, Any]]) -> None:
    cfg = get_config(db)
    s = cfg["siem"]
    if not events:
        return
    frames = [_frame(format_event(e, s["format"])) for e in events]
    host, port = str(s["host"]).strip(), int(s["port"])
    try:
        if s["protocol"] == "udp":
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sk:
                for fr in frames:
                    sk.sendto(fr[:8192], (host, port))
            return
        raw = socket.create_connection((host, port), timeout=10)
        conn = _ssl_context(cfg).wrap_socket(raw, server_hostname=host) if s["protocol"] == "tls" else raw
        with conn:
            conn.sendall(b"".join(str(len(fr)).encode() + b" " + fr for fr in frames))  # RFC 6587 octet counting
    except (OSError, ssl.SSLError) as e:
        raise IntegrationError(f"Couldn't send to the SIEM at {host}:{port}: {e}") from None


def reset_cursor(db: Session) -> None:
    now = datetime.now(UTC).isoformat()
    value = {"audit": db.scalar(select(func.max(AuditLog.id))) or 0, "findings": now, "runs": now}
    row = db.get(AppSetting, CURSOR)
    if row is None:
        db.add(AppSetting(key=CURSOR, value=value))
    else:
        row.value = value


def forward_siem(db: Session, limit: int = 500) -> int:
    """Send what happened since the last forward. Returns the number of events sent."""
    cfg = get_config(db)
    s = cfg["siem"]
    if not s["enabled"]:
        return 0
    row = db.get(AppSetting, CURSOR)
    if row is None:
        reset_cursor(db)
        row = db.get(AppSetting, CURSOR)
    cur = dict(row.value)  # type: ignore[union-attr]
    events: list[dict[str, Any]] = []
    names = {u.id: u.email for u in db.scalars(select(User))}
    if s["events"].get("audit"):
        rows = list(db.scalars(select(AuditLog).where(AuditLog.id > cur["audit"]).order_by(AuditLog.id).limit(limit)))
        for a in rows:
            events.append(_event(a.action, a.action.replace("_", " ").capitalize(), 3,
                                 {"rt": a.at.isoformat(), "suser": names.get(a.user_id, ""), "src": a.ip or "", "cs1Label": "target",
                                  "cs1": f"{a.target_type or ''}:{a.target_id or ''}", "msg": json.dumps(a.detail, default=str)[:1000]}))
        if rows:
            cur["audit"] = rows[-1].id
    if s["events"].get("findings"):
        since = datetime.fromisoformat(cur["findings"])
        rows2 = db.execute(select(Finding, Device.hostname).join(Device, Device.id == Finding.device_id)
                           .where(Finding.created_at > since).order_by(Finding.created_at).limit(limit)).all()
        for f, host in rows2:
            events.append(_event(f.check_id, "New finding", SEV_CEF.get(f.severity, 3),
                                 {"rt": f.created_at.isoformat(), "dvchost": host, "cs1Label": "assessment", "cs1": f.assessment_id,
                                  "cs2Label": "severity", "cs2": f.severity, "msg": f.detail[:1000], "externalId": str(f.id)}))
        if rows2:
            cur["findings"] = rows2[-1][0].created_at.isoformat()
    if s["events"].get("runs"):
        since = datetime.fromisoformat(cur["runs"])
        jobs = list(db.scalars(select(Job).where(Job.kind == "assessment_run", Job.finished_at > since).order_by(Job.finished_at).limit(limit)))
        for j in jobs:
            events.append(_event(f"run_{j.status}", f"Assessment run {j.status}", 5 if j.status == "failed" else 2,
                                 {"rt": j.finished_at.isoformat() if j.finished_at else "", "cs1Label": "assessment", "cs1": j.assessment_id,
                                  "externalId": str(j.id), "msg": (j.error or "")[:500]}))
        if jobs:
            cur["runs"] = jobs[-1].finished_at.isoformat()  # type: ignore[union-attr]
    if events:
        send_syslog(db, events)  # raises: the cursor only moves when the SIEM accepted them
        row.value = cur  # type: ignore[union-attr]
    return len(events)


_LAST_SYNC: dict[str, datetime] = {}


def tick(db: Session) -> None:
    """Called once a minute by the scheduler: forward to the SIEM; every 30 minutes, sync ticket statuses."""
    try:
        forward_siem(db)
    except IntegrationError as e:
        log.warning("%s", e)
    now = datetime.now(UTC)
    if now - _LAST_SYNC.get("tickets", datetime.min.replace(tzinfo=UTC)) >= SYNC_EVERY:
        _LAST_SYNC["tickets"] = now
        cfg = get_config(db)
        if cfg["jira"]["enabled"] or cfg["servicenow"]["enabled"]:
            sync_tickets(db)


LOCK_ID = 0x41424834  # one forwarder across the installation


def run_tick() -> None:
    from sqlalchemy import text

    from .db import session_factory

    with session_factory()() as db:
        if not db.scalar(text("select pg_try_advisory_xact_lock(:k)"), {"k": LOCK_ID}):
            return
        tick(db)
        db.commit()
        from .alerts import tick as alert_tick

        alert_tick(db)  # scheduled runs, daily overdue check, alert delivery
        db.commit()
