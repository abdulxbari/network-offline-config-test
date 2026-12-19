"""CVSS v3.1 base and environmental scores (FIRST specification, section 7), from a vector string.

Every check in the catalogue carries a base vector; its score is computed here rather than typed in, so the severity
in reports is exactly the CVSS rating of the vector. Environmental scoring lets an assessment weigh a device's
importance (confidentiality / integrity / availability requirements) without changing the base vector.
"""

import math
import re

W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
    "REQ": {"H": 1.5, "M": 1.0, "L": 0.5, "X": 1.0},
}
VECTOR = re.compile(r"^CVSS:3\.1/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[HLN]/I:[HLN]/A:[HLN]$")


def roundup(x: float) -> float:
    """Round up to one decimal, avoiding floating-point artefacts (spec appendix A)."""
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def parse(vector: str) -> dict[str, str]:
    if not VECTOR.match(vector):
        raise ValueError(f"Not a CVSS v3.1 base vector: {vector}")
    return dict(p.split(":") for p in vector.split("/")[1:])


def _pr(v: str, scope_changed: bool) -> float:
    return {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[v]


def base_score(vector: str) -> float:
    m = parse(vector)
    changed = m["S"] == "C"
    iss = 1 - (1 - W["CIA"][m["C"]]) * (1 - W["CIA"][m["I"]]) * (1 - W["CIA"][m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    expl = 8.22 * W["AV"][m["AV"]] * W["AC"][m["AC"]] * _pr(m["PR"], changed) * W["UI"][m["UI"]]
    if impact <= 0:
        return 0.0
    return roundup(min(1.08 * (impact + expl), 10)) if changed else roundup(min(impact + expl, 10))


def environmental_score(vector: str, cr: str = "X", ir: str = "X", ar: str = "X") -> float:
    """Base metrics unmodified; security requirements CR/IR/AR from the asset's importance (H/M/L, X = not defined)."""
    m = parse(vector)
    changed = m["S"] == "C"
    miss = min(1 - (1 - W["CIA"][m["C"]] * W["REQ"][cr]) * (1 - W["CIA"][m["I"]] * W["REQ"][ir]) * (1 - W["CIA"][m["A"]] * W["REQ"][ar]), 0.915)
    impact = 7.52 * (miss - 0.029) - 3.25 * (miss * 0.9731 - 0.02) ** 13 if changed else 6.42 * miss
    expl = 8.22 * W["AV"][m["AV"]] * W["AC"][m["AC"]] * _pr(m["PR"], changed) * W["UI"][m["UI"]]
    if impact <= 0:
        return 0.0
    return roundup(min(1.08 * (impact + expl), 10)) if changed else roundup(min(impact + expl, 10))


def rating(score: float) -> str:
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else "info"
