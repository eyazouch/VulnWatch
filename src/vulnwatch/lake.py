"""Accès aux tables Delta du lakehouse (bronze, silver, gold, meta).

Une table s'adresse par (couche, nom) : table_uri("bronze", "raw_epss")
→ s3://lakehouse/bronze/raw_epss. En test, VW_LAKE_ROOT pointe vers un dossier local :
le même code écrit alors des tables Delta sur disque, sans Docker.

Performance (constaté le 26/11/2026) : ouvrir une table relit tout son journal
(_delta_log, un fichier JSON par version) avec un nouveau client HTTP. Sur un passage
silver complet, cela a ouvert 15 000 connexions et épuisé les ports TCP de Windows
(erreur 10048). D'où deux règles :
- chaque table est ouverte UNE fois par processus, puis rafraîchie de façon incrémentale
  (seules les nouvelles versions sont lues, et les connexions sont réutilisées) ;
- un point de reprise (checkpoint) est écrit toutes les 10 versions : une lecture part
  du dernier checkpoint au lieu de relire tout l'historique.
"""

from __future__ import annotations

import logging
from pathlib import Path

import pyarrow as pa
from deltalake import CommitProperties, DeltaTable, write_deltalake
from deltalake.exceptions import TableNotFoundError

from vulnwatch.settings import Settings, get_settings
from vulnwatch.storage import delta_storage_options

log = logging.getLogger(__name__)

LAYERS = ("bronze", "silver", "gold", "meta")
TABLE_CONFIG = {"delta.checkpointInterval": "10"}
_OPEN: dict[str, DeltaTable] = {}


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
    """Table à jour (version=None, objet partagé) ou figée à une version (voyage dans le
    temps, nouvel objet). None si la table n'existe pas encore."""
    if version is not None:
        try:
            return DeltaTable(uri, version=version, storage_options=storage_options(uri, settings))
        except TableNotFoundError:
            return None
    dt = _OPEN.get(uri)
    if dt is not None:
        dt.update_incremental()
        return dt
    try:
        dt = DeltaTable(uri, storage_options=storage_options(uri, settings))
    except TableNotFoundError:
        return None
    if dt.metadata().configuration.get("delta.checkpointInterval") != TABLE_CONFIG["delta.checkpointInterval"]:
        # tables créées avant ce réglage : une version « SET TBLPROPERTIES » de plus
        dt.alter.set_table_properties(TABLE_CONFIG)
    _OPEN[uri] = dt
    return dt


def forget(uri: str | None = None) -> None:
    """Oublie les tables ouvertes (après une suppression de table, ou entre deux tests)."""
    if uri is None:
        _OPEN.clear()
    else:
        _OPEN.pop(uri, None)


def drop_table(uri: str, settings: Settings | None = None) -> bool:
    """Supprime une table ENTIÈRE (données + journal). Réservé aux tables dérivées
    qu'on recalcule (silver --rebuild) : jamais pour bronze ni pour les journaux meta."""
    import shutil

    forget(uri)
    if uri.startswith("s3://"):
        from vulnwatch.storage import s3_filesystem
        fs = s3_filesystem(settings)
        path = uri.removeprefix("s3://")
        from pyarrow.fs import FileType
        if fs.get_file_info(path).type == FileType.NotFound:
            return False
        fs.delete_dir(path)
        return True
    p = Path(uri)
    if p.exists():
        shutil.rmtree(p)
        return True
    return False


def _props(meta: dict | None):
    return CommitProperties(custom_metadata=meta) if meta else None


def _write(uri: str, data, settings: Settings | None, **kwargs) -> int:
    """Écrit via l'objet table partagé (ou crée la table) et renvoie la nouvelle version."""
    dt = open_table(uri, settings)
    if dt is None:
        kwargs.pop("predicate", None)        # création : il n'y a encore rien à remplacer
        write_deltalake(uri, data, configuration=TABLE_CONFIG,
                        storage_options=storage_options(uri, settings), **kwargs)
        return open_table(uri, settings).version()
    write_deltalake(dt, data, **kwargs)
    dt.update_incremental()
    return dt.version()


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
    # toujours en texte (une partition DATE revient sous forme datetime.date) : les
    # comparaisons avec des dates « AAAA-MM-JJ » fonctionnent alors sans surprise
    return {str(v) for v in actions.column(col).to_pylist() if v is not None}


def append_rows(uri: str, data: pa.Table, settings: Settings | None = None,
                partition_by: list[str] | None = None, commit_properties: dict | None = None
                ) -> int:
    """Ajout simple (journaux, quarantaine). Renvoie la version créée."""
    return _write(uri, data, settings, mode="append", schema_mode="merge",
                  partition_by=partition_by, commit_properties=_props(commit_properties))


def overwrite_table(uri: str, data: pa.Table, settings: Settings | None = None,
                    commit_properties: dict | None = None) -> int:
    """Remplacement complet (dimensions recalculées). L'ancienne version reste lisible
    par voyage dans le temps."""
    return _write(uri, data, settings, mode="overwrite", schema_mode="overwrite",
                  commit_properties=_props(commit_properties))


def overwrite_partition(uri: str, data: pa.Table, column: str, value: str,
                        settings: Settings | None = None, commit_properties: dict | None = None
                        ) -> int:
    """Remplace UNE partition (overwrite + prédicat) : rejouer un lot ne crée pas de doublon."""
    return _write(uri, data, settings, mode="overwrite", predicate=f"{column} = '{value}'",
                  partition_by=[column], commit_properties=_props(commit_properties))


def overwrite_partitions(uri: str, data, column: str, values: list[str],
                         settings: Settings | None = None, commit_properties: dict | None = None
                         ) -> int:
    """Recalcule PLUSIEURS partitions en UNE transaction (overwrite + prédicat IN) :
    les autres partitions de la table ne sont pas touchées. `data` peut être un flux
    (RecordBatchReader) pour borner la mémoire."""
    in_list = ", ".join(f"'{v}'" for v in values)
    return _write(uri, data, settings, mode="overwrite", predicate=f"{column} IN ({in_list})",
                  partition_by=[column], commit_properties=_props(commit_properties))


def merge_upsert(uri: str, data: pa.Table, keys: list[str], *, update_predicate: str | None = None,
                 settings: Settings | None = None, commit_properties: dict | None = None
                 ) -> tuple[int, dict]:
    """MERGE (upsert) en une transaction : met à jour les lignes existantes (si
    update_predicate est vrai), insère les nouvelles. Renvoie (version, métriques)."""
    dt = open_table(uri, settings)
    if dt is None:
        v = _write(uri, data, settings, mode="append", commit_properties=_props(commit_properties))
        return v, {"num_target_rows_inserted": data.num_rows, "created": True}
    on = " AND ".join(f"t.{k} = s.{k}" for k in keys)
    metrics = (dt.merge(source=data, predicate=on, source_alias="s", target_alias="t",
                        commit_properties=_props(commit_properties))
               .when_matched_update_all(predicate=update_predicate)
               .when_not_matched_insert_all()
               .execute())
    dt.update_incremental()
    return dt.version(), metrics


def sync_children(con, uri: str, new_rows: pa.Table, keys: list[str], scope_ids: pa.Table,
                  scope_col: str = "cve_id", settings: Settings | None = None,
                  commit_properties: dict | None = None) -> tuple[int | None, dict]:
    """Remplace, pour les CVE du périmètre, leurs lignes filles (CVSS, produits, CWE)
    par `new_rows`, en UN SEUL MERGE (donc atomique) :
      - ligne nouvelle            → insérée ;
      - ligne existante et encore présente → mise à jour ;
      - ligne existante disparue de la fiche corrigée → supprimée.
    """
    dt = open_table(uri, settings)
    if dt is None:
        if new_rows.num_rows == 0:
            return None, {}
        v = _write(uri, new_rows, settings, mode="append", commit_properties=_props(commit_properties))
        return v, {"num_target_rows_inserted": new_rows.num_rows, "created": True}
    con.register("__new", new_rows)
    con.register("__scope", scope_ids)
    same_key = " AND ".join(f"n.{k} = t.{k}" for k in keys)
    source = con.sql(f"""
        SELECT *, 'U' AS _op FROM __new
        UNION ALL BY NAME
        SELECT t.*, 'D' AS _op FROM delta_scan('{uri}') t
        WHERE t.{scope_col} IN (SELECT {scope_col} FROM __scope)
          AND NOT EXISTS (SELECT 1 FROM __new n WHERE {same_key})
    """).to_arrow_table()
    con.unregister("__new")
    con.unregister("__scope")
    if source.num_rows == 0:
        return None, {}
    cols = [f.name for f in dt.schema().fields]
    on = " AND ".join(f"t.{k} = s.{k}" for k in keys)
    metrics = (dt.merge(source=source, predicate=on, source_alias="s", target_alias="t",
                        commit_properties=_props(commit_properties))
               .when_matched_delete(predicate="s._op = 'D'")
               .when_matched_update(updates={c: f"s.{c}" for c in cols}, predicate="s._op = 'U'")
               .when_not_matched_insert(updates={c: f"s.{c}" for c in cols},
                                        predicate="s._op = 'U'")
               .execute())
    dt.update_incremental()
    return dt.version(), metrics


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
    if replace:
        dt = open_table(uri, settings)
        if dt is not None:
            dt.delete(f"{partition_by} = '{batch_id}'")
            log.info("  lot %s supprimé avant réécriture", batch_id)
    return _write(uri, data, settings, mode="append", schema_mode="merge",
                  partition_by=[partition_by], commit_properties=_props(commit_properties))
