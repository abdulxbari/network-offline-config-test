"""Change validation: what a proposed configuration would change, before it is deployed.

The proposed file is checked with the same rules as an assessment run and placed in the network model in the
device's place. The result lists findings it would add or remove, traffic between networks it would open or
close, and a pass/fail verdict for a change process or CI pipeline. Nothing is stored except a summary.
"""

import difflib
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..advisories import features_of
from ..baselines import device_hits
from ..checks.catalog import CHECK_BY_ID, CHECKS, refresh_if_changed
from ..checks.custom import custom_hits
from ..checks.custom import refresh as refresh_custom
from ..checks.rules import Hit, run_rules
from ..models import Device, ScoringOverride
from ..parsing.model import DeviceFacts
from ..parsing.peers import peers_of
from ..redact import redact_line
from . import topology as topo

POLICIES = {
    "high": "Fail on any new critical or high finding, or newly allowed risky traffic",
    "any": "Fail on any new finding or newly allowed traffic",
    "none": "Report only (never fails)",
}
SEV_ORDER = ["critical", "high", "medium", "low", "info"]
MAX_DIFF_LINES = 3000


def hits_for(facts: DeviceFacts, text: str) -> dict[tuple[str, str], Hit]:
    facts.features = features_of(facts, text)
    facts.peers = peers_of(facts, text)
    refresh_if_changed()
    applicable = {c.id for c in CHECKS if c.applies(facts.role, facts.os)}
    out: dict[tuple[str, str], Hit] = {}
    for h in run_rules(facts):
        if h.check_id in applicable:
            out.setdefault((h.check_id, h.instance_key), h)
    return out


def _finding(h: Hit, sev: dict[str, str], raw: list[str]) -> dict[str, Any]:
    c = CHECK_BY_ID[h.check_id]
    lines = sorted({n for n in h.lines if 0 < n <= len(raw)})[:6]
    return {"checkId": c.id, "title": c.title, "severity": sev.get(c.id, c.severity), "detail": h.detail, "category": c.category,
            "lines": [{"line": n, "text": redact_line(raw[n - 1].rstrip())} for n in lines]}


def _flow_key(f: dict[str, Any]) -> tuple[str, str]:
    return f["from"], f["to"]


def compare_flows(before: list[dict[str, Any]], after: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    b = {_flow_key(f): f for f in before}
    a = {_flow_key(f): f for f in after}
    view = lambda f: {"from": f["fromName"], "to": f["toName"], "services": f["services"], "risky": f["risky"]}
    opened = [view(a[k]) for k in a if k not in b]
    closed = [view(b[k]) for k in b if k not in a]
    changed = []
    for k in a.keys() & b.keys():
        if a[k]["services"] != b[k]["services"] or a[k]["risky"] != b[k]["risky"]:
            changed.append({**view(a[k]), "servicesBefore": b[k]["services"], "riskyBefore": b[k]["risky"]})
    key = lambda x: (not x["risky"], x["from"], x["to"])
    return {"opened": sorted(opened, key=key), "closed": sorted(closed, key=key), "changed": sorted(changed, key=key)}


def text_diff(current: str, proposed: str, flagged: dict[int, list[str]]) -> tuple[list[dict[str, Any]], bool]:
    """Unified diff of the two configs (secrets masked). Added lines a new finding points at are flagged."""
    old = [redact_line(x) for x in current.splitlines()]
    new = [redact_line(x) for x in proposed.splitlines()]
    out: list[dict[str, Any]] = []
    sm = difflib.SequenceMatcher(a=old, b=new, autojunk=False)
    for group in sm.get_grouped_opcodes(3):
        first = group[0]
        out.append({"kind": "hunk", "text": f"@@ line {first[1] + 1} → line {first[3] + 1} @@"})
        for tag, i1, i2, j1, j2 in group:
            if tag == "equal":
                out += [{"kind": "ctx", "text": old[i], "old": i + 1, "new": j1 + (i - i1) + 1} for i in range(i1, i2)]
                continue
            if tag in ("replace", "delete"):
                out += [{"kind": "del", "text": old[i], "old": i + 1} for i in range(i1, i2)]
            if tag in ("replace", "insert"):
                for j in range(j1, j2):
                    row: dict[str, Any] = {"kind": "add", "text": new[j], "new": j + 1}
                    if j + 1 in flagged:
                        row["risk"] = "; ".join(flagged[j + 1])
                    out.append(row)
        if len(out) > MAX_DIFF_LINES:
            return out[:MAX_DIFF_LINES], True
    return out, False


def validate(db: Session, device: Device, current_facts: DeviceFacts, current_text: str, proposed: DeviceFacts,
             proposed_text: str, fail_on: str) -> dict[str, Any]:
    refresh_custom(db)
    sev = {o.check_id: o.severity for o in db.scalars(select(ScoringOverride))}
    before = hits_for(current_facts, current_text)
    after = hits_for(proposed, proposed_text)
    # The organisation's baselines and custom checks too, so a change that drifts from the approved build is caught.
    for facts, text, hits in ((current_facts, current_text, before), (proposed, proposed_text, after)):
        for h in custom_hits(facts.role, facts.os, facts.vendor, text):
            hits.setdefault((h.check_id, h.instance_key), h)
        for h in device_hits(db, facts.os, facts.role, facts.vendor, device.hostname, text):
            hits.setdefault((h.check_id, h.instance_key), h)
    raw_old, raw_new = current_text.splitlines(), proposed_text.splitlines()
    # Same finding in both: same instance, or (when only its line moved) the same check and description.
    only_b = [k for k in before if k not in after]
    only_a = [k for k in after if k not in before]
    moved: dict[tuple[str, str], list[tuple[str, str]]] = {}
    for k in only_b:
        moved.setdefault((k[0], before[k].detail), []).append(k)
    new_keys = []
    for k in only_a:
        twins = moved.get((k[0], after[k].detail))
        if twins:
            only_b.remove(twins.pop(0))
        else:
            new_keys.append(k)
    new = [_finding(after[k], sev, raw_new) for k in new_keys]
    resolved = [_finding(before[k], sev, raw_old) for k in only_b]
    by_sev = lambda f: (SEV_ORDER.index(f["severity"]), f["title"])
    new.sort(key=by_sev)
    resolved.sort(key=by_sev)

    # The network as it is, and with the proposed config in this device's place.
    others = [(str(d.id), d.hostname, DeviceFacts.model_validate(d.model), d.criticality)
              for d in db.scalars(select(Device).where(Device.assessment_id == device.assessment_id, Device.id != device.id)) if d.model]
    me = str(device.id)
    g_before = topo.build([*others, (me, device.hostname, current_facts, device.criticality)])
    g_after = topo.build([*others, (me, device.hostname, proposed, device.criticality)])
    flows = compare_flows(topo.flows(g_before, limit=400), topo.flows(g_after, limit=400))

    flagged: dict[int, list[str]] = {}
    for f in new:
        for ln in f["lines"]:
            flagged.setdefault(ln["line"], []).append(f["title"])
    diff, truncated = text_diff(current_text, proposed_text, flagged)

    reasons: list[str] = []
    severe = [f for f in new if f["severity"] in ("critical", "high")]
    risky_open = [f for f in flows["opened"] if f["risky"]] + [f for f in flows["changed"] if f["risky"] and not f["riskyBefore"]]
    if fail_on == "high":
        if severe:
            reasons.append(f"{len(severe)} new critical or high finding{'s' if len(severe) > 1 else ''}")
        if risky_open:
            reasons.append(f"{len(risky_open)} newly allowed risky flow{'s' if len(risky_open) > 1 else ''}")
    elif fail_on == "any":
        if new:
            reasons.append(f"{len(new)} new finding{'s' if len(new) > 1 else ''}")
        if flows["opened"]:
            reasons.append(f"{len(flows['opened'])} newly allowed flow{'s' if len(flows['opened']) > 1 else ''}")
    verdict = "report" if fail_on == "none" else ("fail" if reasons else "pass")

    warnings = []
    if proposed.hostname.split("/")[0] != device.hostname.split("/")[0]:
        warnings.append(f"The proposed file's hostname is {proposed.hostname}, not {device.hostname}. Check you chose the right device.")
    if proposed.os != current_facts.os:
        warnings.append(f"The proposed file is {proposed.os}; the current config is {current_facts.os}.")
    warnings += [w for w in proposed.warnings if w not in current_facts.warnings]

    return {
        "verdict": verdict, "exitCode": 1 if verdict == "fail" else 0, "policy": fail_on, "policyText": POLICIES[fail_on],
        "reasons": reasons, "warnings": warnings,
        "device": {"id": me, "hostname": device.hostname, "os": current_facts.os},
        "proposed": {"hostname": proposed.hostname, "os": proposed.os, "version": proposed.version},
        "counts": {"new": len(new), "resolved": len(resolved), "unchanged": len(after) - len(new),
                   "opened": len(flows["opened"]), "closed": len(flows["closed"]), "changed": len(flows["changed"])},
        "newFindings": new, "resolvedFindings": resolved, "flows": flows,
        "diff": diff, "diffTruncated": truncated,
    }
