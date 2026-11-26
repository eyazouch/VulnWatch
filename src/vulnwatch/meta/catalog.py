"""Catalogue des tables, généré automatiquement (étape 7 de l'énoncé).

Tout vient des tables Delta elles-mêmes, sans lire les données :
- schéma, partitions, contraintes, propriétés      → métadonnées de la table ;
- version, date de création, dernière opération    → journal de transactions ;
- lignes, fichiers, taille, taux de NULL par colonne → statistiques du journal (add actions) ;
- tables amont                                     → meta.lineage_log ;
- descriptions                                     → config/catalog.toml (dictionnaire).
Une colonne sans description est signalée « non documentée » : contrôle de gouvernance.

Sorties : meta.catalog_tables, meta.catalog_columns (Delta) et docs/catalogue.md.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path

import pyarrow as pa
import pyarrow.compute as pc

from vulnwatch import lake
from vulnwatch.settings import PROJECT_ROOT, Settings, get_settings

log = logging.getLogger(__name__)

TABLES = [
    ("bronze", "raw_cve"), ("bronze", "raw_epss"), ("bronze", "raw_kev"),
    ("silver", "cve"), ("silver", "cve_cvss"), ("silver", "cve_products"), ("silver", "cve_cwe"),
    ("silver", "epss_daily"), ("silver", "kev"), ("silver", "dim_vendor"), ("silver", "dim_cwe"),
    ("silver", "quarantine"),
    ("gold", "patch_priority"), ("gold", "vendor_risk"), ("gold", "cve_trend_monthly"),
    ("gold", "epss_drift"),
    ("meta", "batch_registry"), ("meta", "quality_log"), ("meta", "lineage_log"),
    ("meta", "erasure_register"),
]

TABLE_SCHEMA = pa.schema([
    ("table_name", pa.string()), ("layer", pa.string()), ("description", pa.string()),
    ("grain", pa.string()), ("location", pa.string()), ("table_id", pa.string()),
    ("version", pa.int64()), ("created_at", pa.timestamp("ms", tz="UTC")),
    ("last_modified_at", pa.timestamp("ms", tz="UTC")), ("last_operation", pa.string()),
    ("partition_columns", pa.list_(pa.string())), ("rows", pa.int64()), ("files", pa.int64()),
    ("size_mb", pa.float64()), ("columns", pa.int64()), ("undocumented_columns", pa.list_(pa.string())),
    ("constraints", pa.list_(pa.string())), ("upstream", pa.list_(pa.string())),
    ("generated_at", pa.timestamp("ms", tz="UTC")),
])
COLUMN_SCHEMA = pa.schema([
    ("table_name", pa.string()), ("position", pa.int32()), ("column_name", pa.string()),
    ("data_type", pa.string()), ("nullable", pa.bool_()), ("is_partition", pa.bool_()),
    ("description", pa.string()), ("documented", pa.bool_()), ("null_pct", pa.float64()),
    ("generated_at", pa.timestamp("ms", tz="UTC")),
])


def _type_name(t) -> str:
    """Type Delta lisible : string, long, timestamp, array<struct<…>>…"""
    s = getattr(t, "type", None)
    if isinstance(s, str):
        return s
    return str(t).replace("PrimitiveType(", "").replace(")", "").replace('"', "")


def _describe(settings: Settings, full: str, column: str) -> str | None:
    cat = settings.catalog
    return (cat.get("table_columns", {}).get(full, {}).get(column)
            or cat.get("columns", {}).get(column))


def _upstream(settings: Settings, table_id: str) -> list[str]:
    dt = lake.open_table(lake.table_uri("meta", "lineage_log", settings), settings)
    if dt is None or "target_table_id" not in [f.name for f in dt.schema().fields]:
        return []
    t = dt.to_pyarrow_dataset().to_table(columns=["source", "source_kind", "target_table_id"],
                                         filter=pc.field("target_table_id") == table_id)
    sources = set()
    for src, kind in zip(t.column("source").to_pylist(), t.column("source_kind").to_pylist()):
        # les fichiers d'atterrissage sont résumés par source (cve/epss/kev)
        sources.add(src if kind == "delta_table" else f"landing/{src.split('/')[0]}")
    return sorted(sources)


def build(settings: Settings | None = None) -> tuple[pa.Table, pa.Table]:
    s = settings or get_settings()
    now = datetime.now(timezone.utc)
    tables, columns = [], []
    for layer, name in TABLES:
        full = f"{layer}.{name}"
        uri = lake.table_uri(layer, name, s)
        dt = lake.open_table(uri, s)
        if dt is None:
            continue
        meta = dt.metadata()
        hist = dt.history()
        first = min(hist, key=lambda e: e["version"])
        last = max(hist, key=lambda e: e["version"])
        actions = pa.table(dt.get_add_actions(flatten=True))
        n_rows = pc.sum(actions.column("num_records")).as_py() or 0 if actions.num_rows else 0
        size = pc.sum(actions.column("size_bytes")).as_py() or 0 if actions.num_rows else 0
        parts = list(meta.partition_columns)
        constraints = [f"{k.removeprefix('delta.constraints.')}: {v}"
                       for k, v in meta.configuration.items() if k.startswith("delta.constraints.")]
        info = s.catalog.get("tables", {}).get(full, {})
        undocumented = []
        for pos, f in enumerate(dt.schema().fields, start=1):
            desc = _describe(s, full, f.name)
            if not desc:
                undocumented.append(f.name)
            nulls = None
            col = f"null_count.{f.name}"
            if col in actions.column_names and n_rows:
                nulls = round(100.0 * (pc.sum(actions.column(col)).as_py() or 0) / n_rows, 2)
            columns.append({"table_name": full, "position": pos, "column_name": f.name,
                            "data_type": _type_name(f.type), "nullable": f.nullable,
                            "is_partition": f.name in parts, "description": desc,
                            "documented": desc is not None, "null_pct": nulls, "generated_at": now})
        tables.append({
            "table_name": full, "layer": layer, "description": info.get("description"),
            "grain": info.get("grain"), "location": uri, "table_id": meta.id, "version": dt.version(),
            "created_at": datetime.fromtimestamp(first["timestamp"] / 1000, tz=timezone.utc),
            "last_modified_at": datetime.fromtimestamp(last["timestamp"] / 1000, tz=timezone.utc),
            "last_operation": last["operation"], "partition_columns": parts, "rows": n_rows,
            "files": actions.num_rows, "size_mb": round(size / 1e6, 2),
            "columns": len(dt.schema().fields), "undocumented_columns": undocumented,
            "constraints": constraints, "upstream": _upstream(s, meta.id), "generated_at": now})
    return (pa.Table.from_pylist(tables, schema=TABLE_SCHEMA),
            pa.Table.from_pylist(columns, schema=COLUMN_SCHEMA))


def write_markdown(tables: pa.Table, columns: pa.Table, path: Path) -> None:
    t_rows, c_rows = tables.to_pylist(), columns.to_pylist()
    gen = t_rows[0]["generated_at"].strftime("%d/%m/%Y à %H:%M UTC") if t_rows else ""
    out = ["# Catalogue des tables VulnWatch", "",
           f"_Généré automatiquement le {gen} par `python pipeline.py catalog`, à partir des "
           f"tables Delta (schéma, journal, statistiques) et du dictionnaire `config/catalog.toml`. "
           f"Ne pas modifier à la main._", "",
           "| table | description | grain | partition | version | lignes | fichiers | Mo | amont |",
           "|---|---|---|---|---|---|---|---|---|"]
    for t in t_rows:
        rows = format(t["rows"], ",").replace(",", " ")
        out.append(f"| `{t['table_name']}` | {t['description'] or '—'} | {t['grain'] or '—'} | "
                   f"{', '.join(t['partition_columns']) or '—'} | {t['version']} | {rows} | "
                   f"{t['files']} | {t['size_mb']} | {', '.join(t['upstream']) or '—'} |")
    undoc = [(t["table_name"], c) for t in t_rows for c in t["undocumented_columns"]]
    out += ["", f"**Colonnes non documentées : {len(undoc)}**"
            + ("" if not undoc else " — " + ", ".join(f"`{t}.{c}`" for t, c in undoc)), ""]
    for t in t_rows:
        out += [f"## `{t['table_name']}`", "", t["description"] or "", ""]
        meta_line = [f"créée le {t['created_at']:%d/%m/%Y %H:%M}",
                     f"version {t['version']} ({t['last_operation']}, {t['last_modified_at']:%d/%m %H:%M})"]
        if t["constraints"]:
            meta_line.append("contraintes : " + "; ".join(f"`{c}`" for c in t["constraints"]))
        out += ["_" + " · ".join(meta_line) + "_", "",
                "| # | colonne | type | NULL % | description |", "|---|---|---|---|---|"]
        for c in (c for c in c_rows if c["table_name"] == t["table_name"]):
            flag = " 🔑 partition" if c["is_partition"] else ""
            desc = c["description"] or "**⚠ non documentée**"
            nulls = "—" if c["null_pct"] is None else f"{c['null_pct']:g}"
            out.append(f"| {c['position']} | `{c['column_name']}`{flag} | {c['data_type']} | "
                       f"{nulls} | {desc} |")
        out.append("")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(out), encoding="utf-8")


def run(settings: Settings | None = None, doc_path: Path | None = None) -> tuple[int, int, int]:
    """Génère le catalogue. Renvoie (tables, colonnes, colonnes non documentées)."""
    s = settings or get_settings()
    tables, columns = build(s)
    lake.overwrite_table(lake.table_uri("meta", "catalog_tables", s), tables, s)
    lake.overwrite_table(lake.table_uri("meta", "catalog_columns", s), columns, s)
    write_markdown(tables, columns, doc_path or PROJECT_ROOT / "docs" / "catalogue.md")
    undocumented = sum(len(x) for x in tables.column("undocumented_columns").to_pylist())
    return tables.num_rows, columns.num_rows, undocumented
