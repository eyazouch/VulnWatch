"""Graphiques SVG autonomes pour les scénarios (aucune dépendance : pas de matplotlib).

Règles suivies (méthode « dataviz ») : un seul axe vertical, une ou deux séries au plus,
couleurs fixes (bleu puis orange, paire validée pour les daltoniens), barres fines aux
extrémités arrondies posées sur la ligne de base, lignes de 2 px avec marqueurs de 8 px,
quadrillage discret, légende dès deux séries, texte dans les couleurs de texte (jamais
celles des séries), infobulle native (<title>) sur chaque marque.
"""

from __future__ import annotations

from datetime import date
from html import escape

SERIES = ["#2a78d6", "#eb6834"]           # bleu, orange (palette de référence, ordre fixe)
SURFACE, TEXT, MUTED, GRID = "#fcfcfb", "#0b0b0b", "#52514e", "#e4e3df"
W, H = 900, 400
M = {"l": 64, "r": 44, "t": 56, "b": 92}     # marge droite : étiquettes de fin de courbe


def _nice_max(v: float, ticks: int = 4) -> float:
    """Maximum de l'axe tel que chaque graduation tombe sur un pas rond (1, 2, 2,5 ou 5 × 10^k)."""
    import math

    if v <= 0:
        return 1
    raw = v / ticks
    mag = 10 ** math.floor(math.log10(raw))
    step = next(s * mag for s in (1, 2, 2.5, 5, 10) if raw <= s * mag)
    return step * ticks


def _short(label: str, n: int = 16) -> str:
    return label if len(label) <= n else label[: n - 1] + "…"


def _fmt(v) -> str:
    if isinstance(v, float) and not v.is_integer():
        return f"{v:.2f}".rstrip("0").replace(".", ",")
    return f"{int(v):,}".replace(",", " ")


def render(spec: dict, cols: list[str], rows: list[tuple], title: str = "") -> str:
    xi = cols.index(spec["x"])
    ys = [cols.index(c) for c in spec["y"]][:2]
    labels = [r[xi].strftime("%d/%m") if isinstance(r[xi], date) else str(r[xi]) for r in rows]
    vals = [[float(r[i] or 0) for r in rows] for i in ys]
    vmax = _nice_max(max((max(v) for v in vals if v), default=1))
    pw, ph = W - M["l"] - M["r"], H - M["t"] - M["b"]
    n = max(len(rows), 1)
    y = lambda v: M["t"] + ph - ph * v / vmax  # noqa: E731
    # largeur adaptable (diapositive, README, écran étroit) : le viewBox garde les proportions
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="100%" '
           f'style="max-width:{W}px;height:auto" '
           f'font-family="Segoe UI, Arial, sans-serif" role="img" aria-label="{escape(title)}">',
           f'<rect width="{W}" height="{H}" fill="{SURFACE}"/>',
           f'<text x="{M["l"]}" y="24" font-size="16" font-weight="600" fill="{TEXT}">{escape(title)}</text>',
           f'<text x="{M["l"]}" y="44" font-size="12" fill="{MUTED}">{escape(spec.get("label", ""))}</text>']
    for k in range(5):                                            # quadrillage discret
        v = vmax * k / 4
        out.append(f'<line x1="{M["l"]}" x2="{W - M["r"]}" y1="{y(v):.1f}" y2="{y(v):.1f}" '
                   f'stroke="{GRID}" stroke-width="1"/>')
        out.append(f'<text x="{M["l"] - 8}" y="{y(v) + 4:.1f}" font-size="11" fill="{MUTED}" '
                   f'text-anchor="end">{_fmt(v)}</text>')
    slot = pw / n
    every = max(1, round(n / 24))                                  # au plus ~24 étiquettes
    for i, lab in enumerate(labels):
        if i % every:
            continue
        cx = M["l"] + slot * (i + 0.5)
        rot = n > 8
        out.append(f'<text x="{cx:.1f}" y="{H - M["b"] + 16}" font-size="11" fill="{MUTED}" '
                   f'text-anchor="{"end" if rot else "middle"}"'
                   f'{f" transform=\"rotate(-45 {cx:.1f} {H - M["b"] + 16})\"" if rot else ""}>'
                   f'{escape(_short(lab))}</text>')
    if spec["type"] == "bar":
        k = len(vals)
        bw = max(2.0, min(28.0, slot * 0.7 / k - 2))
        for s, series in enumerate(vals):
            for i, v in enumerate(series):
                x0 = M["l"] + slot * (i + 0.5) - (k * (bw + 2) - 2) / 2 + s * (bw + 2)
                top, base = y(v), y(0)
                r = min(4, bw / 2, max(0, base - top))
                path = (f"M{x0:.1f},{base:.1f} V{top + r:.1f} Q{x0:.1f},{top:.1f} {x0 + r:.1f},{top:.1f} "
                        f"H{x0 + bw - r:.1f} Q{x0 + bw:.1f},{top:.1f} {x0 + bw:.1f},{top + r:.1f} "
                        f"V{base:.1f} Z")
                out.append(f'<path d="{path}" fill="{SERIES[s]}"><title>{escape(labels[i])} — '
                           f'{escape(spec["y"][s])} : {_fmt(v)}</title></path>')
    else:
        for s, series in enumerate(vals):
            pts = [(M["l"] + slot * (i + 0.5), y(v)) for i, v in enumerate(series)]
            out.append(f'<polyline fill="none" stroke="{SERIES[s]}" stroke-width="2" '
                       f'points="{" ".join(f"{a:.1f},{b:.1f}" for a, b in pts)}"/>')
            for (a, b), v, lab in zip(pts, series, labels):
                out.append(f'<circle cx="{a:.1f}" cy="{b:.1f}" r="4" fill="{SERIES[s]}" stroke="{SURFACE}" '
                           f'stroke-width="2"><title>{escape(lab)} — {escape(spec["y"][s])} : {_fmt(v)}</title></circle>')
            out.append(f'<text x="{pts[-1][0] + 6:.1f}" y="{pts[-1][1] + 4:.1f}" font-size="11" '
                       f'fill="{TEXT}">{escape(spec["y"][s])}</text>')
    out.append(f'<line x1="{M["l"]}" x2="{W - M["r"]}" y1="{y(0):.1f}" y2="{y(0):.1f}" stroke="{MUTED}" stroke-width="1"/>')
    if len(vals) > 1:                                               # légende dès deux séries
        lx = W - M["r"] - 260
        for s, name in enumerate(spec["y"][:2]):
            out.append(f'<rect x="{lx + s * 130}" y="16" width="12" height="12" rx="3" fill="{SERIES[s]}"/>')
            out.append(f'<text x="{lx + s * 130 + 18}" y="26" font-size="12" fill="{TEXT}">{escape(name)}</text>')
    out.append("</svg>")
    return "\n".join(out)
