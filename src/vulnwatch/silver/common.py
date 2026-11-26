"""Mécanique commune de la couche silver.

- Traitement INCRÉMENTAL : seuls les lots bronze absents du registre meta.batch_registry
  (statut « done ») sont traités, dans l'ordre chronologique.
- Le registre est écrit EN DERNIER pour chaque lot : un lot interrompu sera repris.
- Identifiant technique (_sk) : entier 64 bits dérivé de la clé métier par hachage
  (md5 tronqué). Il est stable d'un lancement à l'autre, sans table de correspondance :
  la même CVE a le même cve_sk dans silver.cve, silver.epss_daily et silver.kev.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone

import pyarrow as pa

from vulnwatch import lake
from vulnwatch.meta import lineage
from vulnwatch.settings import Settings, get_settings
from vulnwatch.storage import duckdb_connect

log = logging.getLogger(__name__)
STEP = "bronze→silver"

REGISTRY_SCHEMA = pa.schema([
    ("run_id", pa.string()),
    ("step", pa.string()),
    ("source_table", pa.string()),
    ("batch_id", pa.string()),
    ("source_version", pa.int64()),
    ("status", pa.string()),             # done | blocked
    ("rows_in", pa.int64()),
    ("rows_written", pa.int64()),
    ("rows_quarantined", pa.int64()),
    ("processed_at", pa.timestamp("us", tz="UTC")),
])

MACROS = r"""
CREATE OR REPLACE MACRO sk(x) AS CAST(('0x' || substr(md5(CAST(x AS VARCHAR)), 1, 15)) AS BIGINT);
CREATE OR REPLACE MACRO vendor_key(x) AS CASE
    WHEN x IS NULL OR lower(trim(x)) IN ('', 'n/a', 'na', 'unknown', 'unspecified') THEN NULL
    ELSE nullif(regexp_replace(lower(trim(x)), '[^a-z0-9]+', '', 'g'), '') END;
CREATE OR REPLACE MACRO severity_of(score) AS CASE
    WHEN score IS NULL THEN NULL WHEN score >= 9 THEN 'CRITICAL' WHEN score >= 7 THEN 'HIGH'
    WHEN score >= 4 THEN 'MEDIUM' WHEN score > 0 THEN 'LOW' ELSE 'NONE' END;
"""


def session(settings: Settings | None = None):
    """Connexion DuckDB du traitement silver : mémoire bornée (portable 8 Go) + macros."""
    import os

    con = duckdb_connect(settings)
    con.execute(f"SET memory_limit = '{os.environ.get('VW_DUCKDB_MEMORY', '2GB')}'")
    con.execute("SET preserve_insertion_order = false")
    con.execute(MACROS)
    return con


def done_batches(source_table: str, settings: Settings | None = None) -> set[str]:
    uri = lake.table_uri("meta", "batch_registry", settings)
    dt = lake.open_table(uri, settings)
    if dt is None:
        return set()
    t = dt.to_pyarrow_dataset().to_table(columns=["step", "source_table", "batch_id", "status"])
    return {b for st, src, b, status in zip(*(t.column(c).to_pylist() for c in
                                                 ("step", "source_table", "batch_id", "status")))
            if st == STEP and src == source_table and status == "done"}


def pending_batches(source_table: str, sort_key=None, settings: Settings | None = None) -> list[str]:
    uri = lake.table_uri("bronze", source_table, settings)
    present = lake.partition_values(uri, "_batch_id", settings)
    todo = present - done_batches(source_table, settings)
    return sorted(todo, key=sort_key) if sort_key else sorted(todo)


@dataclass
class Written:
    table: str              # ex. "cve" (couche silver)
    version: int | None
    rows: int
    metrics: dict | None = None


def finish_batch(source_table: str, batch_id: str, source_version: int, status: str,
                 rows_in: int, written: list[Written], rows_quarantined: int,
                 settings: Settings | None = None) -> None:
    """Lignage (bronze vN → silver vM) puis registre : le lot est alors « traité »."""
    s = settings or get_settings()
    lineage.record([
        lineage.LineageEntry(step=STEP, source_kind="delta_table", source=f"bronze.{source_table}",
                             source_version=source_version, target_table=f"silver.{w.table}",
                             target_version=w.version, batch_id=batch_id, rows=w.rows)
        for w in written if w.version is not None
    ], s)
    row = {"run_id": lineage.RUN_ID, "step": STEP, "source_table": source_table,
           "batch_id": batch_id, "source_version": source_version, "status": status,
           "rows_in": rows_in, "rows_written": sum(w.rows for w in written if w.table != "quarantine"),
           "rows_quarantined": rows_quarantined, "processed_at": datetime.now(timezone.utc)}
    lake.append_rows(lake.table_uri("meta", "batch_registry", s),
                     pa.Table.from_pylist([row], schema=REGISTRY_SCHEMA), s)


def commit_meta(batch_id: str, source: str) -> dict:
    return {"vulnwatch.batch_id": batch_id, "vulnwatch.source": source,
            "vulnwatch.run_id": lineage.RUN_ID}
