"""Hardening baselines: your organisation's "golden" configuration as rules, and each device tested against them.

A baseline is a list of rules for one platform:
- required: the line must be present (in every block of a scope, such as each "line vty", when a scope is given);
- forbidden: the line must not appear (anywhere, or inside the scope's blocks);
- value: a line with a number, such as "exec-timeout {n} 0", whose number must be at most / at least / exactly a value.
  With zeroUnlimited, 0 means "no limit" (as for timeouts) and fails an "at most" rule.
Lines are compared with whitespace collapsed. A rule can be a regular expression instead of a literal line.

Configs are read as indented text (Cisco, FortiOS, Junos set-style). PAN-OS XML exports aren't line-based:
use the "set" format export for PAN-OS baselines.
"""

import re
from dataclasses import dataclass, field
from typing import Any, Literal

from .redact import redact_line

Kind = Literal["required", "forbidden", "value"]
NUM = "{n}"
_SKIP_PREFIXES = ("!", "#", "Building configuration", "Current configuration", "end", "version ", "hostname ", "set hostname ",
                  "set system host-name ", "description ", "set description ", "certificate ", "quit", "exit-address-family",
                  "set alias ", "set comment", "next", "Last configuration change", "! Last", "ntp clock-period", "boot-",
                  "license ", "snmp-server location", "snmp-server contact", "ip domain name", "ip domain-name", "platform ",
                  "set system location", "set snmp location", "set snmp contact", "set system domain-name")
_IGNORE_SCOPES = ("interface ", "crypto pki", "banner ", "edit ", "router bgp", "router ospf", "object", "access-list",
                  "ip access-list", "class-map", "policy-map", "route-map")
_VALUE_HINTS = re.compile(r"^(exec-timeout|session-timeout|timeout|login block-for|security passwords min-length|logging buffered|"
                          r"set admintimeout|set admin-lockout-threshold|set admin-lockout-duration|ip ssh time-out|ip ssh authentication-retries|"
                          r"set system login retry-options|password-policy|minimum-length)\b")


def norm(line: str) -> str:
    return " ".join(line.split())


@dataclass
class Block:
    header: str
    line: int
    children: list[tuple[int, str]] = field(default_factory=list)  # (line number, normalised text), all levels below


def parse(text: str) -> tuple[list[tuple[int, str]], list[Block]]:
    """Top-level lines and every block (a line followed by more-indented lines). Blocks nest: each block lists all lines under it."""
    lines = text.splitlines()
    top: list[tuple[int, str]] = []
    blocks: list[Block] = []
    stack: list[tuple[int, Block]] = []  # (indent, block)
    for n, raw in enumerate(lines, 1):
        if not raw.strip():
            continue
        indent = len(raw) - len(raw.lstrip(" \t"))
        text_n = norm(raw)
        while stack and indent <= stack[-1][0]:
            stack.pop()
        for _i, b in stack:
            b.children.append((n, text_n))
        if indent == 0:
            top.append((n, text_n))
        nxt = next((x for x in lines[n:] if x.strip()), "")
        if len(nxt) - len(nxt.lstrip(" \t")) > indent:
            b = Block(text_n, n)
            blocks.append(b)
            stack.append((indent, b))
    return top, blocks


def _matcher(rule: dict[str, Any]) -> re.Pattern[str]:
    pat = rule["pattern"]
    if rule.get("regex"):
        return re.compile(pat)
    if rule["kind"] == "value":
        parts = [re.escape(p) for p in norm(pat).split(NUM)]
        return re.compile("^" + r"(\d+)".join(parts) + "$")
    return re.compile("^" + re.escape(norm(pat)) + "$")


def validate_rule(rule: dict[str, Any]) -> str | None:
    """A problem with the rule, or None."""
    if rule.get("kind") not in ("required", "forbidden", "value"):
        return "Each rule is required, forbidden or a value rule."
    if not str(rule.get("pattern", "")).strip():
        return "A rule has no line."
    if rule["kind"] == "value":
        if rule["pattern"].count(NUM) != 1 and not rule.get("regex"):
            return f"Value rule '{rule['pattern']}' must contain {NUM} once, where the number goes."
        if rule.get("op") not in ("le", "ge", "eq") or not isinstance(rule.get("value"), int):
            return f"Value rule '{rule['pattern']}' needs a comparison (at most, at least, exactly) and a whole number."
    try:
        _matcher(rule)
    except re.error as e:
        return f"'{rule['pattern']}' isn't a valid regular expression: {e}"
    return None


OP_TEXT = {"le": "at most", "ge": "at least", "eq": "exactly"}


@dataclass
class Deviation:
    rule_id: str
    kind: str  # missing | forbidden | value
    expected: str
    found: str
    line: int | None
    scope: str
    fix: str

    def as_dict(self) -> dict[str, Any]:
        return {"ruleId": self.rule_id, "kind": self.kind, "expected": self.expected, "found": self.found, "line": self.line,
                "scope": self.scope, "fix": self.fix}


def _undo(line: str, vendor: str) -> str:
    if vendor == "juniper" and line.startswith("set "):
        return "delete " + line[4:]
    if vendor == "fortinet" and line.startswith("set "):
        return "unset " + line[4:].split()[0]
    return "no " + line


def evaluate(rules: list[dict[str, Any]], text: str, vendor: str) -> tuple[int, int, list[Deviation]]:
    """(requirements checked, requirements met, deviations). A scoped rule counts once per matching block."""
    top, blocks = parse(text)
    every = [(n, t) for n, t in enumerate((norm(x) for x in text.splitlines()), 1) if t]
    total = met = 0
    out: list[Deviation] = []
    for r in rules:
        rx = _matcher(r)
        scope = norm(r.get("scope") or "")
        targets = [b for b in blocks if b.header.startswith(scope)] if scope else None
        if scope and not targets:
            if r["kind"] == "forbidden":
                total += 1
                met += 1
            else:  # a required scope that doesn't exist at all
                total += 1
                out.append(Deviation(r["id"], "missing", f"{scope} … {r['pattern']}", "Block not in the configuration", None, scope,
                                     f"{scope}\n {r['pattern'].replace(NUM, str(r.get('value', '')))}"))
            continue
        areas = [(b.header, b.children, b.line) for b in targets] if targets is not None else [("", top if r["kind"] != "forbidden" else every, None)]
        for header, lines, bline in areas:
            total += 1
            hits = [(n, t) for n, t in lines if rx.search(t)]
            where = f" in {header}" if header else ""
            if r["kind"] == "required":
                if hits:
                    met += 1
                else:
                    fix = f"{header}\n {r['pattern']}" if header else r["pattern"]
                    out.append(Deviation(r["id"], "missing", r["pattern"], f"Not present{where}", bline, header, fix))
            elif r["kind"] == "forbidden":
                if not hits:
                    met += 1
                else:
                    for n, t in hits:
                        fix = f"{header}\n {_undo(t, vendor)}" if header else _undo(t, vendor)
                        out.append(Deviation(r["id"], "forbidden", f"Not allowed: {r['pattern']}", redact_line(t), n, header, fix))
            else:
                limit, op = int(r["value"]), r["op"]
                if not hits:
                    target = r["pattern"].replace(NUM, str(limit))
                    out.append(Deviation(r["id"], "value", f"{r['pattern'].replace(NUM, 'n')} with n {OP_TEXT[op]} {limit}", f"Not set{where}",
                                         bline, header, f"{header}\n {target}" if header else target))
                    continue
                bad = []
                for n, t in hits:
                    m = rx.search(t)
                    v = int(m.group(1)) if m and m.groups() else None
                    if v == 0 and r.get("zeroUnlimited") and op == "le":
                        v = None  # 0 means "never" (e.g. exec-timeout 0 0): fails an upper limit
                    ok = v is not None and ((op == "le" and v <= limit) or (op == "ge" and v >= limit) or (op == "eq" and v == limit))
                    if not ok:
                        bad.append((n, t))
                if bad:
                    n, t = bad[0]
                    target = r["pattern"].replace(NUM, str(limit))
                    out.append(Deviation(r["id"], "value", f"{r['pattern'].replace(NUM, 'n')} with n {OP_TEXT[op]} {limit}", redact_line(t), n,
                                         header, f"{header}\n {target}" if header else target))
                else:
                    met += 1
    return total, met, out


def suggest(text: str) -> list[dict[str, Any]]:
    """Turn a golden configuration into proposed rules: one per meaningful line, with the block it belongs to.
    Device-specific lines (names, addresses, descriptions, interfaces) and lines holding secrets are proposed as 'ignore'."""
    lines = text.splitlines()
    out: list[dict[str, Any]] = []
    stack: list[tuple[int, str]] = []
    banner_end: str | None = None
    for n, raw in enumerate(lines, 1):
        if not raw.strip():
            continue
        indent = len(raw) - len(raw.lstrip(" \t"))
        t = norm(raw)
        if banner_end is not None:  # banner text: free text, never a rule
            if banner_end in t:
                banner_end = None
            continue
        if t.startswith("banner "):
            w = t.split()
            delim = w[2][:2] if len(w) > 2 and w[2].startswith("^") else (w[2][:1] if len(w) > 2 else "")
            rest = t.split(delim, 1)[1] if delim and delim in t else ""
            if delim and delim not in rest:
                banner_end = delim
            out.append({"line": n, "text": t, "scope": "", "kind": "ignore", "reason": "Banner text; set a banner rule by hand if you need one"})
            continue
        while stack and indent <= stack[-1][0]:
            stack.pop()
        scope = stack[0][1] if stack else ""
        nxt = next((x for x in lines[n:] if x.strip()), "")
        opens = len(nxt) - len(nxt.lstrip(" \t")) > indent
        if opens:
            stack.append((indent, t))
        if opens and not stack[:-1]:
            continue  # a block header on its own isn't a rule; its lines carry it as their scope
        kind = "required"
        reason = ""
        if t.startswith(_SKIP_PREFIXES) or t in ("end", "!"):
            kind, reason = "ignore", "Device-specific or structural line"
        elif redact_line(t) != t:
            kind, reason = "ignore", "Holds a secret; never stored in a baseline"
        elif scope and scope.startswith(_IGNORE_SCOPES):
            kind, reason = "ignore", "Inside a device-specific block"
        elif re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", t):
            kind, reason = "ignore", "Contains an address; usually differs per device"
        item: dict[str, Any] = {"line": n, "text": t, "scope": _scope_key(scope), "kind": kind, "reason": reason}
        if kind == "required" and _VALUE_HINTS.search(t) and re.search(r"\d+", t):
            num = int(re.search(r"\d+", t).group(0))  # type: ignore[union-attr]
            timeout = "timeout" in t or "time-out" in t
            item.update(kind="value", pattern=re.sub(r"\d+", NUM, t, count=1), op="le" if timeout else "ge", value=num, zeroUnlimited=timeout)
        out.append(item)
    return out


def _scope_key(header: str) -> str:
    """'line vty 0 4' and 'line vty 5 15' share the rule scope 'line vty'."""
    if not header:
        return ""
    w = header.split()
    if w[0] == "line" and len(w) >= 2:
        return f"line {w[1]}"
    return header


# ---------------------------------------------------------------- applying baselines to devices
KIND_TEXT = {"missing": "required line missing", "forbidden": "forbidden line present", "value": "setting outside the allowed value"}


def applies(b: Any, os_name: str, role: str, hostname: str) -> bool:
    from fnmatch import fnmatchcase

    return bool(b.enabled and b.platform == os_name and (not b.roles or role in b.roles)
                and fnmatchcase(hostname.lower(), (b.hostname_pattern or "*").lower()))


def baselines_for(db: Any, os_name: str, role: str, hostname: str) -> list[Any]:
    from sqlalchemy import select

    from .models import Baseline

    return [b for b in db.scalars(select(Baseline).where(Baseline.platform == os_name).order_by(Baseline.name)) if applies(b, os_name, role, hostname)]


def device_hits(db: Any, os_name: str, role: str, vendor: str, hostname: str, text: str) -> list[Any]:
    """One ABH-BASE-001 hit per deviation from each baseline that applies to the device."""
    from .checks.rules import Hit

    hits = []
    for b in baselines_for(db, os_name, role, hostname):
        _total, _met, devs = evaluate(b.rules, text, vendor)
        for d in devs:
            where = f" ({d.scope})" if d.scope else ""
            key = f"{b.id}:{d.rule_id}:{d.scope}"[:120]
            hits.append(Hit("ABH-BASE-001", [d.line] if d.line else [], f"{b.name}: {KIND_TEXT[d.kind]}{where}. Expected {d.expected}; found {d.found}.",
                            key, cli=d.fix))
    return hits
