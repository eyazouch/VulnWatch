"""Mécanique commune de la couche bronze.

Règles (étape 2 de l'énoncé) :
- une table Delta par source (raw_cve, raw_epss, raw_kev), partitionnée par _batch_id ;
- un lot = une unité de la zone d'atterrissage (un manifeste) = une transaction Delta ;
- colonnes techniques ajoutées à chaque ligne : _source_file, _ingested_at, _batch_id ;
- noms normalisés en snake_case, types normalisés (dates, nombres) ;
- nouvelles colonnes acceptées (schema_mode="merge") ;
- ingestion idempotente : un lot déjà présent dans la table est ignoré.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime, timezone

import pyarrow as pa

from vulnwatch import lake
from vulnwatch.landing.common import LandingZone, Manifest
from vulnwatch.meta import lineage
from vulnwatch.settings import Settings, get_settings

log = logging.getLogger(__name__)

TECH_FIELDS = [
    pa.field("_source_file", pa.string(), nullable=False),
    pa.field("_ingested_at", pa.timestamp("us", tz="UTC"), nullable=False),
    pa.field("_batch_id", pa.string(), nullable=False),
]


# ---------------------------------------------------------------------------
# Normalisation (fonctions pures, testées)
# ---------------------------------------------------------------------------
_CAMEL_1 = re.compile(r"(.)([A-Z][a-z]+)")
_CAMEL_2 = re.compile(r"([a-z0-9])([A-Z])")


def snake_case(name: str) -> str:
    """cveID → cve_id, knownRansomwareCampaignUse → known_ransomware_campaign_use."""
    s = _CAMEL_1.sub(r"\1_\2", name.strip())
    s = _CAMEL_2.sub(r"\1_\2", s)
    s = re.sub(r"[^0-9a-zA-Z]+", "_", s)
    return s.strip("_").lower()


def parse_timestamp(value) -> datetime | None:
    """Horodatage ISO 8601 tolérant (Z, +0000, +00:00, sans fuseau = UTC).
    Une valeur illisible devient None : le contrôle se fait en silver (règles qualité)."""
    if value is None or value == "":
        return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    m = re.match(r"^(.*[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?)([+-]\d{2})(\d{2})$", text)
    if m:  # +0000 → +00:00 (format des fichiers EPSS)
        text = f"{m.group(1)}{m.group(2)}:{m.group(3)}"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def batch_id_of(logical_key: str) -> str:
    """epss/2025-03-17 → epss_2025-03-17 ; cve/delta/2026-11-26/1000Z → cve_delta_2026-11-26_1000Z."""
    return logical_key.strip("/").replace("/", "_")


def with_tech_columns(table: pa.Table, source_file: str, batch_id: str,
                      ingested_at: datetime) -> pa.Table:
    n = table.num_rows
    for f, values in zip(TECH_FIELDS, ([source_file] * n, [ingested_at] * n, [batch_id] * n)):
        table = table.append_column(f, pa.array(values, type=f.type))
    return table


# ---------------------------------------------------------------------------
# Exécution d'une source
# ---------------------------------------------------------------------------
@dataclass
class BatchResult:
    batch_id: str
    rows: int
    version: int | None      # None = lot ignoré (déjà présent)


@dataclass
class BronzeSource:
    """Décrit une source : comment lire un manifeste et dans quel ordre traiter les lots."""
    name: str                                   # cve | epss | kev
    table: str                                  # raw_cve | …
    read: Callable[[LandingZone, Manifest, datetime], Iterator[pa.Table]]
    sort_key: Callable[[Manifest], tuple] = lambda m: (m.logical_key,)
    # Schéma fixe connu à l'avance → écriture EN FLUX (mémoire bornée, une seule
    # transaction). Utilisé pour raw_cve (226 000 fiches JSON dans un lot).
    stream_schema: pa.Schema | None = None


def run_source(src: BronzeSource, force: bool = False, only: list[str] | None = None,
               settings: Settings | None = None) -> list[BatchResult]:
    s = settings or get_settings()
    zone = LandingZone(s)
    uri = lake.table_uri("bronze", src.table, s)
    manifests = sorted(zone.list_manifests(src.name), key=src.sort_key)
    if only:
        manifests = [m for m in manifests if batch_id_of(m.logical_key) in only]
    done = lake.partition_values(uri, "_batch_id", s)
    results: list[BatchResult] = []

    for m in manifests:
        batch_id = batch_id_of(m.logical_key)
        if batch_id in done and not force:
            log.debug("[bronze.%s] %s déjà présent", src.table, batch_id)
            results.append(BatchResult(batch_id, 0, None))
            continue
        ingested_at = datetime.now(timezone.utc)
        counter = {"rows": 0}
        if src.stream_schema is not None:
            schema = pa.schema(list(src.stream_schema) + TECH_FIELDS)

            def batches(m=m, ingested_at=ingested_at, schema=schema):
                for t in src.read(zone, m, ingested_at):
                    counter["rows"] += t.num_rows
                    yield from t.cast(schema).to_batches()

            data = pa.RecordBatchReader.from_batches(schema, batches())
        else:
            tables = list(src.read(zone, m, ingested_at))
            counter["rows"] = sum(t.num_rows for t in tables)
            if counter["rows"] == 0:
                log.warning("[bronze.%s] %s : aucune ligne, lot ignoré", src.table, batch_id)
                continue
            # Les parties d'un même lot peuvent différer (colonne absente d'un fichier) :
            # on les unifie, une colonne manquante devient NULL.
            data = pa.concat_tables(tables, promote_options="default")
        version = lake.append_batch(
            uri, data, batch_id, replace=batch_id in done, settings=s,
            commit_properties={"vulnwatch.batch_id": batch_id,
                               "vulnwatch.source": m.logical_key,
                               "vulnwatch.run_id": lineage.RUN_ID},
        )
        lineage.record([
            lineage.LineageEntry(
                step="landing→bronze", source_kind="landing_file", source=o.key,
                source_sha256=o.sha256, target_table=f"bronze.{src.table}",
                target_version=version, batch_id=batch_id, rows=o.records,
            ) for o in m.objects
        ], s)
        rows = counter["rows"]
        log.info("[bronze.%s] %s : %d lignes → version %d", src.table, batch_id, rows, version)
        results.append(BatchResult(batch_id, rows, version))

    written = [r for r in results if r.version is not None]
    log.info("[bronze.%s] terminé : %d lot(s) écrit(s), %d déjà présent(s)",
             src.table, len(written), len(results) - len(written))
    return results
