"""Accès aux tables Delta du lakehouse (bronze, silver, gold, meta).

Une table s'adresse par (couche, nom) : table_uri("bronze", "raw_epss")
→ s3://lakehouse/bronze/raw_epss. En test, VW_LAKE_ROOT pointe vers un dossier local :
le même code écrit alors des tables Delta sur disque, sans Docker.
"""

from __future__ import annotations

import logging
from pathlib import Path

import pyarrow as pa
from deltalake import DeltaTable, write_deltalake
from deltalake.exceptions import TableNotFoundError

from vulnwatch.settings import Settings, get_settings
from vulnwatch.storage import delta_storage_options

log = logging.getLogger(__name__)

LAYERS = ("bronze", "silver", "gold", "meta")


def table_uri(layer: str, name: str, settings: Settings | None = None) -> str:
    if layer not in LAYERS:
        raise ValueError(f"couche inconnue : {layer}")
    root = (settings or get_settings()).lake_root
    if root.startswith("s3://"):
        return f"{root}/{layer}/{name}"
    return (Path(root) / layer / name).as_posix()


def storage_options(uri: str, settings: Settings | None = None) -> dict[str, str] | None:
    return delta_storage_options(settings) if uri.startswith("s3://") else None


def open_table(uri: str, settings: Settings | None = None, version: int | None = None
               ) -> DeltaTable | None:
    try:
        return DeltaTable(uri, version=version, storage_options=storage_options(uri, settings))
    except TableNotFoundError:
        return None


def partition_values(uri: str, column: str, settings: Settings | None = None) -> set[str]:
    """Valeurs de partition présentes, lues dans le journal Delta (aucun fichier de
    données n'est ouvert). Sert à l'idempotence : un lot déjà écrit n'est pas réécrit."""
    dt = open_table(uri, settings)
    if dt is None:
        return set()
    actions = pa.table(dt.get_add_actions(flatten=True))
    col = f"partition.{column}"
    if col not in actions.column_names:
        return set()
    return {v for v in actions.column(col).to_pylist() if v is not None}


def append_batch(
    uri: str,
    data: pa.Table | pa.RecordBatchReader,
    batch_id: str,
    *,
    partition_by: str = "_batch_id",
    replace: bool = False,
    settings: Settings | None = None,
    commit_properties: dict | None = None,
) -> int:
    """Ajoute un lot comme UNE transaction Delta (tout ou rien) et renvoie la version créée.

    - schema_mode="merge" : une colonne nouvelle dans le lot est ajoutée à la table,
      les lignes des lots antérieurs la lisent à NULL (démo « évolution de schéma »).
    - replace=True : le lot existant est d'abord supprimé (DELETE sur sa partition),
      puis réécrit. Deux versions dans l'historique, mais jamais de doublon.
    """
    from deltalake import CommitProperties

    so = storage_options(uri, settings)
    if replace:
        dt = open_table(uri, settings)
        if dt is not None:
            dt.delete(f"{partition_by} = '{batch_id}'")
            log.info("  lot %s supprimé avant réécriture", batch_id)
    props = CommitProperties(custom_metadata=commit_properties) if commit_properties else None
    write_deltalake(
        uri, data, mode="append", schema_mode="merge", partition_by=[partition_by],
        storage_options=so, commit_properties=props,
    )
    dt = open_table(uri, settings)
    assert dt is not None
    return dt.version()
