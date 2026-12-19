"""Small SVG figures for reports: a zone-access diagram per device, and trend charts. Pure SVG, no scripts.

All text placed in the SVG is escaped; output is used inline in the HTML/PDF reports.
"""

from html import escape
from math import cos, pi, sin
from typing import Any

INK, GRAPHITE, CONCRETE, OFF = "#0e0f12", "#4a4e56", "#e6e6e3", "#f6f6f4"
CRIT, HIGH, OK, LOW = "#b93a0c", "#8a5200", "#17613d", "#1f4e8c"


def zone_diagram(dev: dict[str, Any]) -> str:
    """Zones around a circle, least trusted at the left; an arrow for every zone pair that permits traffic.

    Red: fully open into a more-trusted zone. Amber: fully open otherwise. Blue: restricted (specific services).
    Blocked pairs have no arrow.
    """
    zones = sorted(dev["zones"], key=lambda z: (z["level"], z["name"]))
    n = len(zones)
    if n < 2:
        return ""
    w, h = 640, 300 if n <= 4 else 380
    cx, cy, rx, ry = w / 2, h / 2 + 6, w / 2 - 110, h / 2 - 52
    pos: dict[str, tuple[float, float]] = {}
    for i, z in enumerate(zones):
        a = pi + i * (2 * pi / n)  # start at the left (least trusted)
        pos[z["name"]] = (cx + rx * cos(a), cy + ry * sin(a))
    level = {z["name"]: z["level"] for z in zones}
    bw, bh = 118, 40

    def edge(x1: float, y1: float, x2: float, y2: float) -> tuple[float, float]:
        """Point where the line from the box centre (x1,y1) towards (x2,y2) leaves the box."""
        dx, dy = x2 - x1, y2 - y1
        if dx == 0 and dy == 0:
            return x1, y1
        t = min(abs((bw / 2 + 4) / dx) if dx else 1e9, abs((bh / 2 + 4) / dy) if dy else 1e9)
        return x1 + dx * t, y1 + dy * t

    arrows = []
    for src, row in dev["matrix"].items():
        for dst, cell in row.items():
            if src == dst or cell["access"] not in ("allowed", "restricted") or src not in pos or dst not in pos:
                continue
            risky = cell["access"] == "allowed" and level[src] < level[dst]
            colour = CRIT if risky else HIGH if cell["access"] == "allowed" else LOW
            (x1, y1), (x2, y2) = pos[src], pos[dst]
            # Offset both directions of a pair so they don't overlap.
            nx, ny = -(y2 - y1), x2 - x1
            ln = max((nx * nx + ny * ny) ** 0.5, 1)
            ox, oy = 5 * nx / ln, 5 * ny / ln
            sx, sy = edge(x1 + ox, y1 + oy, x2 + ox, y2 + oy)
            ex, ey = edge(x2 + ox, y2 + oy, x1 + ox, y1 + oy)
            dash = "" if cell["access"] == "allowed" else ' stroke-dasharray="5 3"'
            label = escape(f"{src} → {dst}: {'any service' if cell['access'] == 'allowed' else ', '.join(cell['services'][:3])}")
            arrows.append(f'<line x1="{sx:.1f}" y1="{sy:.1f}" x2="{ex:.1f}" y2="{ey:.1f}" stroke="{colour}" stroke-width="{2.2 if risky else 1.6}"'
                          f'{dash} marker-end="url(#a{colour[1:]})"><title>{label}</title></line>')

    boxes = []
    for z in zones:
        x, y = pos[z["name"]]
        trust = "untrusted" if z["level"] <= 10 else "trusted" if z["level"] >= 80 else "partly trusted"
        fill = "#fbeee9" if z["level"] <= 10 else "#e8f1ec" if z["level"] >= 80 else OFF
        boxes.append(f'<rect x="{x - bw / 2:.1f}" y="{y - bh / 2:.1f}" width="{bw}" height="{bh}" fill="{fill}" stroke="{INK}" stroke-width="1"/>'
                     f'<text x="{x:.1f}" y="{y - 3:.1f}" text-anchor="middle" font-size="11" font-weight="700" fill="{INK}">{escape(z["name"][:18])}</text>'
                     f'<text x="{x:.1f}" y="{y + 11:.1f}" text-anchor="middle" font-size="8.5" fill="{GRAPHITE}">{trust}</text>')

    markers = "".join(f'<marker id="a{c[1:]}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
                      f'<path d="M0,0 L10,5 L0,10 z" fill="{c}"/></marker>' for c in (CRIT, HIGH, LOW))
    legend = (f'<g font-size="8.5" fill="{GRAPHITE}"><line x1="10" y1="{h - 12}" x2="34" y2="{h - 12}" stroke="{CRIT}" stroke-width="2.2"/>'
              f'<text x="38" y="{h - 9}">fully open into a more-trusted zone</text>'
              f'<line x1="210" y1="{h - 12}" x2="234" y2="{h - 12}" stroke="{HIGH}" stroke-width="1.6"/><text x="238" y="{h - 9}">fully open</text>'
              f'<line x1="310" y1="{h - 12}" x2="334" y2="{h - 12}" stroke="{LOW}" stroke-width="1.6" stroke-dasharray="5 3"/>'
              f'<text x="338" y="{h - 9}">specific services only</text><text x="470" y="{h - 9}">no arrow: blocked</text></g>')
    title = escape(f"Zone access on {dev['hostname']}")
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="{title}" '
            f'font-family="Archivo, Arial, sans-serif"><title>{title}</title><defs>{markers}</defs>{"".join(arrows)}{"".join(boxes)}{legend}</svg>')


def trend_chart(points: list[dict[str, Any]]) -> str:
    """Bars for open findings (critical + high darker) and a line for compliance %, oldest left."""
    if len(points) < 2:
        return ""
    w, h, left, bottom, top = 640, 210, 40, 40, 16
    plot_w, plot_h = w - left - 50, h - bottom - top
    mx = max(max(p["open"] for p in points), 1)
    step = plot_w / len(points)
    bw = min(46, step * 0.55)
    parts, line = [], []
    for i, p in enumerate(points):
        x = left + step * i + (step - bw) / 2
        hh = plot_h * p["open"] / mx
        ch = plot_h * p["critHigh"] / mx
        parts.append(f'<rect x="{x:.1f}" y="{top + plot_h - hh:.1f}" width="{bw:.1f}" height="{hh:.1f}" fill="{CONCRETE}"/>'
                     f'<rect x="{x:.1f}" y="{top + plot_h - ch:.1f}" width="{bw:.1f}" height="{ch:.1f}" fill="{CRIT}"/>'
                     f'<text x="{x + bw / 2:.1f}" y="{top + plot_h - hh - 4:.1f}" text-anchor="middle" font-size="9" fill="{INK}">{p["open"]}</text>'
                     f'<text x="{x + bw / 2:.1f}" y="{h - bottom + 14:.1f}" text-anchor="middle" font-size="8.5" fill="{GRAPHITE}">{escape(p["label"][:16])}</text>'
                     f'<text x="{x + bw / 2:.1f}" y="{h - bottom + 25:.1f}" text-anchor="middle" font-size="8" fill="{GRAPHITE}">{escape(p["date"])}</text>')
        if p.get("compliance") is not None:
            line.append((x + bw / 2, top + plot_h * (1 - p["compliance"] / 100), p["compliance"]))
    if len(line) >= 2:
        d = " ".join(f"{'M' if i == 0 else 'L'}{x:.1f},{y:.1f}" for i, (x, y, _) in enumerate(line))
        parts.append(f'<path d="{d}" fill="none" stroke="{OK}" stroke-width="2"/>')
        parts.extend(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3" fill="{OK}"/><text x="{x + 8:.1f}" y="{y + 3:.1f}" font-size="9" font-weight="700" '
                     f'fill="{OK}" stroke="#fff" stroke-width="3" paint-order="stroke">{v}%</text>'
                     for x, y, v in line)
    axis = (f'<line x1="{left}" y1="{top + plot_h}" x2="{w - 40}" y2="{top + plot_h}" stroke="{INK}" stroke-width="1"/>'
            f'<line x1="{left + 190}" y1="6" x2="{left + 204}" y2="6" stroke="{OK}" stroke-width="2"/>'
            f'<text x="{left + 208}" y="10" font-size="8.5" fill="{GRAPHITE}">compliance %</text>'
            f'<rect x="{left}" y="2" width="9" height="9" fill="{CONCRETE}"/><text x="{left + 13}" y="10" font-size="8.5" fill="{GRAPHITE}">open findings</text>'
            f'<rect x="{left + 90}" y="2" width="9" height="9" fill="{CRIT}"/><text x="{left + 103}" y="10" font-size="8.5" fill="{GRAPHITE}">critical + high</text>')
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="Open findings and compliance over time" '
            f'font-family="Archivo, Arial, sans-serif"><title>Open findings and compliance over time</title>{axis}{"".join(parts)}</svg>')
