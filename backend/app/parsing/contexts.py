"""Split multi-context exports into one configuration per virtual firewall.

* FortiGate with VDOMs: the global section (interfaces, admins, SNMP, logging…) plus one VDOM's section. Interfaces
  belonging to other VDOMs are left out.
* PAN-OS with several virtual systems: the whole device configuration with only one vsys kept.

Each part is analysed as its own device ("hostname/vdom"), stored as its own file, so the evidence line numbers
refer to exactly the text shown in the source view.
"""

import copy
import re

from lxml import etree


def _blocks(lines: list[str]) -> list[tuple[int, int]]:
    """Top-level 'config …' blocks as (start, end) line indexes (inclusive), FortiOS nesting aware."""
    out, depth, start = [], 0, None
    for i, raw in enumerate(lines):
        s = raw.strip()
        if s.startswith("config "):
            if depth == 0:
                start = i
            depth += 1
        elif s == "edit" or s.startswith("edit "):
            depth += 1
        elif s in ("end", "next"):
            depth -= 1
            if depth == 0 and s == "end" and start is not None:
                out.append((start, i))
                start = None
    return out


def _vdom_sections(lines: list[str], start: int, end: int) -> dict[str, list[str]]:
    """Inside a top-level 'config vdom' block: the lines of each 'edit <vdom>' … 'next'."""
    out: dict[str, list[str]] = {}
    depth, name, buf = 0, None, []
    for raw in lines[start + 1:end]:
        s = raw.strip()
        if depth == 0 and (s.startswith("edit ")):
            name, buf, depth = s[5:].strip().strip('"'), [], 1
            continue
        if s.startswith(("config ", "edit ")):
            depth += 1
        elif s in ("end", "next"):
            depth -= 1
            if depth == 0 and s == "next":
                out[name or "?"] = out.get(name or "?", []) + buf
                name = None
                continue
        if name is not None:
            buf.append(raw)
    return out


def _filter_interfaces(global_lines: list[str], vdom: str) -> list[str]:
    """Drop interface entries assigned to another VDOM from 'config system interface'."""
    out, i = [], 0
    while i < len(global_lines):
        s = global_lines[i].strip()
        if s == "config system interface":
            out.append(global_lines[i])
            i += 1
            depth = 1
            entry: list[str] = []
            while i < len(global_lines) and depth > 0:
                t = global_lines[i].strip()
                if t.startswith("edit ") and depth == 1:
                    entry = [global_lines[i]]
                    depth += 1
                elif depth >= 2:
                    entry.append(global_lines[i])
                    if t.startswith("config ") or (t.startswith("edit ") and depth > 1):
                        depth += 1
                    elif t in ("end", "next"):
                        depth -= 1
                        if depth == 1:
                            m = re.search(r'set vdom "?([^"\n]+)"?', "\n".join(entry))
                            if (m.group(1) if m else "root") == vdom:
                                out.extend(entry)
                            entry = []
                else:
                    out.append(global_lines[i])
                    if t == "end":
                        depth -= 1
                i += 1
            continue
        out.append(global_lines[i])
        i += 1
    return out


def split_fortios(text: str) -> list[tuple[str, str]] | None:
    """[(vdom, derived text)] for a multi-VDOM export, or None for a single-VDOM one."""
    lines = text.split("\n")
    blocks = _blocks(lines)
    glob = next(((s, e) for s, e in blocks if lines[s].strip() == "config global"), None)
    vdom_blocks = [(s, e) for s, e in blocks if lines[s].strip() == "config vdom"]
    if not glob or not vdom_blocks:
        return None
    sections: dict[str, list[str]] = {}
    for s, e in vdom_blocks:
        for name, body in _vdom_sections(lines, s, e).items():
            sections.setdefault(name, []).extend(body)
    names = [n for n, body in sections.items() if any(x.strip() for x in body)]
    if len(names) < 1:
        return None
    header = [x for x in lines[:blocks[0][0]] if x.startswith("#")]
    global_body = lines[glob[0] + 1:glob[1]]
    out = []
    for n in names:
        body = _filter_interfaces(global_body, n) + sections[n]
        out.append((n, "\n".join([*header, f"#vdom={n}", *body]) + "\n"))
    return out


def split_panos(data: bytes) -> list[tuple[str, bytes]] | None:
    """[(vsys, derived XML)] when a PAN-OS config has more than one virtual system."""
    try:
        root = etree.fromstring(data, etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False))
    except etree.XMLSyntaxError:
        return None
    vsyses = root.findall("devices/entry/vsys/entry")
    if len(vsyses) < 2:
        return None
    out = []
    for v in vsyses:
        name = v.get("name") or "vsys"
        tree = copy.deepcopy(root)
        for other in tree.findall("devices/entry/vsys/entry"):
            if other.get("name") != name:
                other.getparent().remove(other)
        out.append((name, etree.tostring(tree, pretty_print=True, xml_declaration=True, encoding="UTF-8")))
    return out
