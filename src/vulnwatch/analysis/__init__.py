"""Exécution des scénarios d'analyse : SQL sur la couche gold → CSV + rapport Markdown."""

from __future__ import annotations

import csv
import logging
from datetime import datetime
from pathlib import Path

import pyarrow as pa
import pyarrow.compute as pc

from vulnwatch import lake
from vulnwatch.settings import PROJECT_ROOT, Settings, get_settings
from vulnwatch.storage import duckdb_connect

log = logging.getLogger(__name__)
RESULTS = PROJECT_ROOT / "analyses" / "results"
REPORT = PROJECT_ROOT / "docs" / "analyses.md"


def _previous_write_version(dt) -> int | None:
    """Version de la table juste avant la dernière écriture de données (on ignore les
    opérations sans données : contrainte, propriétés, VACUUM)."""
    writes = sorted(e["version"] for e in dt.history() if e["operation"] in ("WRITE", "MERGE", "UPDATE"))
    return writes[-2] if len(writes) >= 2 else None


def prepare(con, settings: Settings) -> dict:
    """Marqueurs SQL → tables gold (+ version précédente pour le voyage dans le temps)."""
    u = {k: lake.table_uri("gold", n, settings) for k, n in
         (("pp", "patch_priority"), ("vr", "vendor_risk"), ("trend", "cve_trend_monthly"), ("drift", "epss_drift"))}
    # table gold absente (ex. pas encore deux jours EPSS → pas de dérive) : marqueur à None,
    # les requêtes qui en ont besoin sont signalées au lieu d'échouer
    marks = {k: (f"delta_scan('{v}')" if lake.open_table(v, settings) is not None else None)
             for k, v in u.items()}
    day = con.execute(f"SELECT max(snapshot_date) FROM {marks['pp']}").fetchall()[0][0]
    marks["day"] = str(day)
    dt = lake.open_table(u["pp"], settings)
    prev = _previous_write_version(dt)
    info = {"day": str(day), "pp_version": dt.version(), "pp_prev_version": prev}
    if prev is not None:
        old = lake.open_table(u["pp"], settings, version=prev).to_pyarrow_dataset().to_table(
            filter=pc.field("snapshot_date") == pa.scalar(day))
        con.register("pp_prev", old)
        marks["pp_prev"] = "pp_prev"
    return {"marks": marks, "info": info}


def _write_csv(path: Path, cols: list[str], rows: list[tuple]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:   # BOM : Excel lit les accents
        w = csv.writer(fh, delimiter=";")
        w.writerow(cols)
        w.writerows(rows)


def _md_cell(v) -> str:
    if v is None:
        return "—"
    if isinstance(v, bool):
        return "oui" if v else "non"
    if isinstance(v, float):
        return f"{v:,.4g}".replace(",", " ") if abs(v) < 1e6 else f"{v:,.0f}".replace(",", " ")
    if isinstance(v, int):
        return f"{v:,}".replace(",", " ")
    return str(v).replace("|", "\\|")


def run(settings: Settings | None = None, only: list[int] | None = None,
        results_dir: Path | None = None, report_path: Path | None = None) -> list[dict]:
    from vulnwatch.analysis.charts import render
    from vulnwatch.analysis.scenarios import SCENARIOS

    s = settings or get_settings()
    results_dir = results_dir or RESULTS
    report_path = report_path or REPORT
    con = duckdb_connect(s)
    ctx = prepare(con, s)
    marks, info = ctx["marks"], ctx["info"]
    out, md = [], [
        "# Scénarios d'analyse", "",
        f"_Généré le {datetime.now():%d/%m/%Y à %H:%M} par `python pipeline.py analyses`. "
        f"Toutes les requêtes portent sur la couche **gold** uniquement. Dernier jour classé : "
        f"**{info['day']}** ; gold.patch_priority en version {info['pp_version']} "
        f"(version précédente comparée : {info['pp_prev_version']}). "
        f"Les résultats complets sont dans `analyses/results/` (CSV, séparateur « ; »)._", ""]
    for sc in SCENARIOS:
        if only and sc.number not in only:
            continue
        md += [f"## {sc.number}. {sc.question}", ""]
        if sc.lakehouse:
            md += [f"> **Fonctionnalité lakehouse démontrée :** {sc.lakehouse}", ""]
        results = []
        for k, q in enumerate(sc.queries, start=1):
            sql = q.sql.strip()
            missing = [k for k, v in marks.items() if v is None and "{" + k + "}" in sql]
            if "{pp_prev}" in sql and "pp_prev" not in marks:
                missing.append("pp_prev")
            if missing:
                md += [f"**{q.title}** — _non calculable : {', '.join(missing)} absent(e) "
                       f"(pas encore assez de données)._", ""]
                continue
            for key, val in marks.items():
                if val is not None:
                    sql = sql.replace("{" + key + "}", val)
            cur = con.execute(sql)
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            name = f"{sc.number:02d}_{sc.slug}" + (f"_{k}" if len(sc.queries) > 1 else "")
            _write_csv(results_dir / f"{name}.csv", cols, rows)
            md += [f"**{q.title}**", "", "```sql", _display_sql(q.sql), "```", ""]
            md += ["| " + " | ".join(cols) + " |", "|" + "|".join("---" for _ in cols) + "|"]
            md += ["| " + " | ".join(_md_cell(v) for v in r) + " |" for r in rows[:25]]
            if len(rows) > 25:
                md.append(f"| … {len(rows) - 25} lignes de plus dans `analyses/results/{name}.csv` |")
            md.append("")
            if q.chart:
                svg = render(q.chart, cols, rows, title=q.title)
                (results_dir / f"{name}.svg").write_text(svg, encoding="utf-8")
                md += [f"![{q.title}](../analyses/results/{name}.svg)", ""]
            results.append({"query": q.title, "columns": cols, "rows": rows})
        md += ["**Interprétation.** " + sc.interpretation, "", "**Limite.** " + sc.limit, ""]
        out.append({"scenario": sc, "results": results})
        log.info("[analyses] %d. %s", sc.number, sc.question)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text("\n".join(md), encoding="utf-8")
    con.close()
    return out


def _display_sql(sql: str) -> str:
    """SQL tel qu'il s'écrit pour un humain : marqueurs → noms de tables gold."""
    names = {"{pp}": "gold.patch_priority", "{vr}": "gold.vendor_risk", "{trend}": "gold.cve_trend_monthly",
             "{drift}": "gold.epss_drift", "{pp_prev}": "gold.patch_priority VERSION AS OF <précédente>",
             "{day}": "<dernier jour>"}
    lines = [ln for ln in sql.strip("\n").splitlines()]
    indent = min((len(ln) - len(ln.lstrip()) for ln in lines if ln.strip()), default=0)
    text = "\n".join(ln[indent:] for ln in lines)
    for k, v in names.items():
        text = text.replace(k, v)
    return text
