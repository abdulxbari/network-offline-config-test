"""Custom checks: the organisation's own checks, written in the check builder without code.

A custom check has conditions the configuration must meet, optionally inside every block of a scope (such as each
"line vty"). Conditions: must contain a line, must not contain a line, must match / must not match a regular
expression, or a number in a line must be at most / at least / exactly a value. Each condition that isn't met is a
finding. Custom checks join the catalogue like built-in checks, so they appear in findings, compliance, priorities,
remediation and reports.

Every process keeps the custom checks in memory; a revision number in app settings tells it to reload after a change.
"""

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import baselines as bl
from ..models import AppSetting, CustomCheck
from . import catalog
from .catalog import ALL_ROLES, CheckDef
from .rules import Hit

REV_KEY = "custom_checks_rev"
PREFIX = "CUS-"
DEFAULT_CVSS = {"critical": 9.0, "high": 7.5, "medium": 5.0, "low": 3.0, "info": 0.0}
CONDITION_KINDS = ("contains", "not_contains", "regex", "not_regex", "value")
_STATE: dict[str, Any] = {"rev": None, "rules": {}}


def to_rules(scope: str, conditions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Conditions as baseline rules (app/baselines.py evaluates both)."""
    out = []
    for i, c in enumerate(conditions):
        kind = {"contains": "required", "not_contains": "forbidden", "regex": "required", "not_regex": "forbidden", "value": "value"}[c["kind"]]
        r: dict[str, Any] = {"id": f"c{i + 1}", "kind": kind, "pattern": c["pattern"], "scope": scope, "regex": c["kind"] in ("regex", "not_regex")}
        if kind == "value":
            r.update(op=c.get("op"), value=c.get("value"), zeroUnlimited=bool(c.get("zeroUnlimited")))
        out.append(r)
    return out


def scored(severity: str, vector: str) -> tuple[str, float]:
    if vector:
        from ..cvss import base_score, rating

        score = base_score(vector if vector.startswith("CVSS:") else f"CVSS:3.1/{vector}")
        return rating(score), score
    return severity, DEFAULT_CVSS[severity]


def to_def(row: CustomCheck) -> CheckDef:
    severity, cvss = scored(row.severity, row.vector)
    return CheckDef(row.id, row.title, severity, cvss, "Custom checks", tuple(row.roles) or ALL_ROLES, row.description,
                    row.impact or "Set by your organisation.", row.fix or "See the check's description.",
                    {"ios": row.cli} if row.cli else {}, tuple(tuple(x) for x in row.compliance), version=row.version,
                    platforms=tuple(row.platforms), vector=row.vector)


def revision(db: Session) -> int:
    row = db.get(AppSetting, REV_KEY)
    return int(row.value.get("rev", 0)) if row else 0


def bump(db: Session) -> None:
    row = db.get(AppSetting, REV_KEY)
    if row is None:
        db.add(AppSetting(key=REV_KEY, value={"rev": 1}))
    else:
        row.value = {"rev": int(row.value.get("rev", 0)) + 1}


def refresh(db: Session, force: bool = False) -> None:
    """Load enabled custom checks into the catalogue if they changed since this process last looked."""
    rev = revision(db)
    if not force and rev == _STATE["rev"]:
        return
    rows = list(db.scalars(select(CustomCheck).where(CustomCheck.enabled).order_by(CustomCheck.id)))
    catalog.CUSTOM_CHECKS[:] = [to_def(r) for r in rows]
    _STATE["rules"] = {r.id: to_rules(r.scope, r.conditions) for r in rows}
    _STATE["rev"] = rev
    catalog.rebuild()
    from ..analysis.compliance import invalidate_catalog

    invalidate_catalog()


def evaluate(check_id: str, rules: list[dict[str, Any]], text: str, vendor: str, cli: str = "") -> list[Hit]:
    _total, _met, devs = bl.evaluate(rules, text, vendor)
    hits = []
    for d in devs:
        where = f" in {d.scope}" if d.scope else ""
        what = {"missing": "Required line missing", "forbidden": "Line that must not appear is present", "value": "Value outside the allowed range"}[d.kind]
        hits.append(Hit(check_id, [d.line] if d.line else [], f"{what}{where}: expected {d.expected}; found {d.found}.",
                        f"{d.rule_id}:{d.scope}"[:120], cli=cli or d.fix))
    return hits


def custom_hits(role: str, os_name: str, vendor: str, text: str) -> list[Hit]:
    """Findings from every enabled custom check that applies to this device."""
    out = []
    for c in catalog.CUSTOM_CHECKS:
        if c.applies(role, os_name):
            out += evaluate(c.id, _STATE["rules"].get(c.id, []), text, vendor, c.cli.get("ios", ""))
    return out


def next_id(db: Session) -> str:
    ids = [r for (r,) in db.execute(select(CustomCheck.id))]
    nums = [int(x[len(PREFIX):]) for x in ids if x.startswith(PREFIX) and x[len(PREFIX):].isdigit()]
    return f"{PREFIX}{(max(nums) + 1) if nums else 1:03d}"
