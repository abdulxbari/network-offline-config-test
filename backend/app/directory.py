"""Directory sign-in (LDAP / Active Directory).

An admin configures the directory in Settings. Sign-in then works like this:
  1. Bind with the service account and search for the user (the username is escaped before it goes into the filter).
  2. Bind as the user's DN with the password they typed (an empty password is refused: it would be an anonymous bind).
  3. Map group membership to a role: admin, auditor or viewer group. Users in none of them can't sign in.
  4. Create or update the local account (auth_source "ldap", no usable local password). Roles follow the directory at
     every sign-in, so removing someone from the group removes their access.

The service account password is stored encrypted with the data key. LDAPS or StartTLS with certificate validation is
required for anything but a loopback test server.
"""

import base64
import ssl
from typing import Any

from sqlalchemy.orm import Session

from .crypto import seal, unseal
from .models import AppSetting

KEY = "ldap"
DEFAULTS: dict[str, Any] = {
    "enabled": False, "url": "", "startTls": False, "bindDn": "", "baseDn": "",
    "userFilter": "(|(sAMAccountName={username})(userPrincipalName={username})(mail={username}))",
    "adminGroup": "", "auditorGroup": "", "viewerGroup": "", "hasBindPassword": False,
}


class DirectoryError(Exception):
    pass


def get_config(db: Session, with_secret: bool = False) -> dict[str, Any]:
    row = db.get(AppSetting, KEY)
    cfg = {**DEFAULTS, **(row.value if row else {})}
    secret = cfg.pop("bindPassword", None)
    cfg["hasBindPassword"] = bool(secret)
    if with_secret:
        cfg["bindPassword"] = unseal(base64.b64decode(secret), b"ldap").decode() if secret else ""
    return cfg


def save_config(db: Session, cfg: dict[str, Any], bind_password: str | None) -> dict[str, Any]:
    row = db.get(AppSetting, KEY)
    old = dict(row.value) if row else {}
    new = {k: cfg.get(k, DEFAULTS[k]) for k in DEFAULTS if k != "hasBindPassword"}
    url = str(new["url"]).strip()
    if new["enabled"]:
        if not url.startswith(("ldaps://", "ldap://")):
            raise DirectoryError("The server address must start with ldaps:// or ldap://.")
        if url.startswith("ldap://") and not new["startTls"] and "://127.0.0.1" not in url and "://localhost" not in url:
            raise DirectoryError("Use ldaps:// or turn on StartTLS: passwords must not cross the network in clear text.")
        if not new["baseDn"] or not any(new[g] for g in ("adminGroup", "auditorGroup", "viewerGroup")):
            raise DirectoryError("Set the search base and at least one group.")
    new["bindPassword"] = (base64.b64encode(seal(bind_password.encode(), b"ldap")).decode() if bind_password
                           else old.get("bindPassword"))
    if row is None:
        db.add(AppSetting(key=KEY, value=new))
    else:
        row.value = new
    return get_config_from(new)


def get_config_from(raw: dict[str, Any]) -> dict[str, Any]:
    out = {**DEFAULTS, **raw}
    out["hasBindPassword"] = bool(out.pop("bindPassword", None))
    return out


def _server(cfg: dict[str, Any]):
    from ldap3 import NONE, Server, Tls

    tls = Tls(validate=ssl.CERT_REQUIRED, version=ssl.PROTOCOL_TLS_CLIENT)
    return Server(cfg["url"], get_info=NONE, connect_timeout=5, use_ssl=cfg["url"].startswith("ldaps://"), tls=tls)


def _connect(cfg: dict[str, Any], user: str, password: str):
    """Open and bind a connection. Replaced in tests by an in-memory directory."""
    from ldap3 import Connection

    conn = Connection(_server(cfg), user=user, password=password, receive_timeout=10, raise_exceptions=False)
    if cfg.get("startTls") and not conn.start_tls():
        raise DirectoryError("StartTLS failed. Check the directory server's certificate.")
    if not conn.bind():
        return None
    return conn


def authenticate(db: Session, username: str, password: str) -> dict[str, str]:
    """{email, name, role} for a valid directory user, or raise DirectoryError."""
    from ldap3.utils.conv import escape_filter_chars

    cfg = get_config(db, with_secret=True)
    if not cfg["enabled"]:
        raise DirectoryError("Directory sign-in is off.")
    if not password:
        raise DirectoryError("Email or password is incorrect.")
    svc = _connect(cfg, cfg["bindDn"], cfg["bindPassword"])
    if svc is None:
        raise DirectoryError("The directory service account could not sign in. Ask an admin to check the settings.")
    try:
        flt = cfg["userFilter"].replace("{username}", escape_filter_chars(username.strip()))
        svc.search(cfg["baseDn"], flt, attributes=["mail", "displayName", "cn", "memberOf", "userPrincipalName"])
        entries = list(svc.entries)
    finally:
        svc.unbind()
    if len(entries) != 1:
        raise DirectoryError("Email or password is incorrect.")
    e = entries[0]
    user_conn = _connect(cfg, e.entry_dn, password)
    if user_conn is None:
        raise DirectoryError("Email or password is incorrect.")
    user_conn.unbind()

    def attr(name: str) -> list[str]:
        return [str(v) for v in (e[name].values if name in e.entry_attributes else [])]

    groups = {g.lower() for g in attr("memberOf")}
    role = next((r for r, key in (("admin", "adminGroup"), ("auditor", "auditorGroup"), ("viewer", "viewerGroup"))
                 if cfg[key] and cfg[key].lower() in groups), None)
    if role is None:
        raise DirectoryError("Your directory account isn't in a group that may use this tool.")
    email = (attr("mail") or attr("userPrincipalName") or [username])[0].strip().lower()
    name = (attr("displayName") or attr("cn") or [email])[0]
    return {"email": email, "name": name[:120], "role": role, "dn": e.entry_dn}
