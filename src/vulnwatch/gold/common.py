"""Mécanique commune de la couche gold : quelles partitions recalculer ?

Le journal de lignage sait, pour chaque table gold, quelle version de chaque table
silver a servi au dernier calcul. On compare avec les versions actuelles :
- source inchangée          → seules les partitions NOUVELLES sont calculées ;
- source modifiée            → les partitions concernées sont recalculées ;
- table gold absente          → tout est calculé.
Chaque recalcul est un « overwrite + prédicat » : une seule transaction, et les
partitions non concernées ne sont pas réécrites.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime

import pyarrow as pa

from vulnwatch import lake
from vulnwatch.meta import lineage
from vulnwatch.settings import Settings, get_settings

log = logging.getLogger(__name__)
STEP = "silver→gold"


@dataclass
class LastBuild:
    at: datetime | None                 # date du dernier calcul (None : jamais calculée)
    versions: dict[str, int]            # source → version utilisée AU DERNIER calcul
                                        # (pas la plus grande : un silver --rebuild repart à 0)


def last_build(con, target: str, settings: Settings | None = None) -> LastBuild:
    uri = lake.table_uri("meta", "lineage_log", settings)
    if lake.open_table(uri, settings) is None:
        return LastBuild(None, {})
    tid = lineage.table_id(target, settings)
    if tid is None:
        return LastBuild(None, {})
    # seulement les calculs de la table gold ACTUELLE (pas d'une table supprimée puis recréée)
    rows = con.execute(f"""
        SELECT source, arg_max(source_version, recorded_at), max(recorded_at)
        FROM delta_scan('{uri}') WHERE target_table = '{target}' AND source_kind = 'delta_table'
          AND target_table_id = '{tid}'
        GROUP BY source""").fetchall()
    if not rows:
        return LastBuild(None, {})
    return LastBuild(max(r[2] for r in rows), {r[0]: r[1] for r in rows})


def current_versions(sources: list[str], settings: Settings | None = None) -> dict[str, int]:
    out = {}
    for full in sources:
        layer, name = full.split(".")
        dt = lake.open_table(lake.table_uri(layer, name, settings), settings)
        out[full] = dt.version() if dt is not None else -1
    return out


def changed_sources(last: LastBuild, current: dict[str, int]) -> list[str]:
    return [s for s, v in current.items() if last.versions.get(s) != v]


def counting(reader: pa.RecordBatchReader, counter: dict) -> pa.RecordBatchReader:
    """Laisse passer un flux de lots en comptant les lignes (mémoire bornée)."""
    def gen() -> Iterator[pa.RecordBatch]:
        for b in reader:
            counter["rows"] = counter.get("rows", 0) + b.num_rows
            yield b
    return pa.RecordBatchReader.from_batches(reader.schema, gen())


def write_partitions(con, target_table: str, sql: str, column: str, values: list[str],
                     sources: dict[str, int], settings: Settings | None = None) -> tuple[int, int]:
    """Exécute `sql` (qui ne doit produire QUE les partitions `values`) et remplace ces
    partitions dans gold.<target_table>. Renvoie (version, lignes)."""
    s = settings or get_settings()
    counter: dict = {}
    reader = counting(con.sql(sql).to_arrow_reader(100_000), counter)
    uri = lake.table_uri("gold", target_table, s)
    v = lake.overwrite_partitions(uri, reader, column, values, s, commit_properties={
        "vulnwatch.run_id": lineage.RUN_ID, "vulnwatch.partitions": f"{len(values)}",
        "vulnwatch.sources": ",".join(f"{k}@v{ver}" for k, ver in sources.items())})
    lineage.record([lineage.LineageEntry(
        step=STEP, source_kind="delta_table", source=src, source_version=ver,
        target_table=f"gold.{target_table}", target_version=v, rows=counter.get("rows", 0))
        for src, ver in sources.items()], s)
    return v, counter.get("rows", 0)
