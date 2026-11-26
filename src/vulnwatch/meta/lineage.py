"""Journal de lignage : « quelle version de quelle source a produit quelle version
de quelle table » (exigence de l'étape 7 de l'énoncé).

Table Delta meta/lineage_log, une ligne par écriture :
    run_id, step, source_kind, source, source_version, source_sha256,
    target_table, target_version, batch_id, rows, recorded_at
- source_kind = "landing_file" : la source est un fichier de la zone d'atterrissage
  (source = sa clé, source_sha256 = son empreinte) ;
- source_kind = "delta_table" : la source est une table Delta (source_version renseignée).

target_table_id / source_table_id : identifiant unique que Delta attribue à une table à sa
création. Un numéro de version ne suffit pas : après « silver --rebuild », la table recréée
repart de la version 0 (constaté le 26/11/2026 : deux « silver.cve v8 » différentes).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

import pyarrow as pa

from vulnwatch.lake import table_uri
from vulnwatch.settings import Settings, get_settings

RUN_ID = uuid.uuid4().hex[:12]   # un identifiant par lancement du pipeline

SCHEMA = pa.schema([
    ("run_id", pa.string()),
    ("step", pa.string()),
    ("source_kind", pa.string()),
    ("source", pa.string()),
    ("source_version", pa.int64()),
    ("source_sha256", pa.string()),
    ("target_table", pa.string()),
    ("target_version", pa.int64()),
    ("batch_id", pa.string()),
    ("rows", pa.int64()),
    ("recorded_at", pa.timestamp("us", tz="UTC")),
    ("source_table_id", pa.string()),
    ("target_table_id", pa.string()),
])


@dataclass
class LineageEntry:
    step: str
    source_kind: str
    source: str
    target_table: str
    target_version: int
    batch_id: str | None = None
    rows: int | None = None
    source_version: int | None = None
    source_sha256: str | None = None


def record(entries: list[LineageEntry], settings: Settings | None = None) -> None:
    if not entries:
        return
    s = settings or get_settings()
    now = datetime.now(timezone.utc)
    rows = [{**e.__dict__, "run_id": RUN_ID, "recorded_at": now,
             "source_table_id": table_id(e.source, s) if e.source_kind == "delta_table" else None,
             "target_table_id": table_id(e.target_table, s)} for e in entries]
    from vulnwatch.lake import append_rows

    append_rows(table_uri("meta", "lineage_log", s), pa.Table.from_pylist(rows, schema=SCHEMA), s)


def table_id(full_name: str, settings: Settings | None = None) -> str | None:
    """« silver.cve » → identifiant unique Delta de la table actuelle (None si absente)."""
    from vulnwatch.lake import open_table

    layer, _, name = full_name.partition(".")
    try:
        dt = open_table(table_uri(layer, name, settings), settings)
    except ValueError:
        return None
    return dt.metadata().id if dt is not None else None
