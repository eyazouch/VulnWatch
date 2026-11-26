"""bronze.raw_cve : un lot par base complète ou par delta horaire.

Les fiches CVE sont des JSON très imbriqués et hétérogènes (dataVersion 5.0, 5.1, 5.2 ;
blocs facultatifs « adp », « metrics », « credits »…). En bronze, on garde donc :
- les métadonnées d'identification, extraites, normalisées et typées ;
- la fiche COMPLÈTE, inchangée, dans la colonne record_json.
Le dépliage (CVSS, produits, CWE, crédits) se fait en silver, en SQL (DuckDB json).
Pour l'effacement RGPD, record_json est la colonne à réécrire.
"""

from __future__ import annotations

import gzip
import json
from collections.abc import Iterator
from datetime import datetime

import pyarrow as pa

from vulnwatch.bronze.common import BronzeSource, batch_id_of, parse_timestamp, with_tech_columns
from vulnwatch.landing.common import LandingZone, Manifest

TS = pa.timestamp("us", tz="UTC")
SCHEMA = pa.schema([
    ("cve_id", pa.string()),
    ("state", pa.string()),
    ("data_type", pa.string()),
    ("data_version", pa.string()),
    ("assigner_org_id", pa.string()),
    ("assigner_short_name", pa.string()),
    ("date_reserved", TS),
    ("date_published", TS),
    ("date_updated", TS),
    ("date_rejected", TS),
    ("record_json", pa.large_string()),
])
ROWS_PER_CHUNK = 10_000   # mémoire bornée : ~10 000 fiches à la fois


def to_row(line: str) -> dict:
    rec = json.loads(line)
    meta = rec.get("cveMetadata") or {}
    return {
        "cve_id": meta.get("cveId"),
        "state": meta.get("state"),
        "data_type": rec.get("dataType"),
        "data_version": None if rec.get("dataVersion") is None else str(rec["dataVersion"]),
        "assigner_org_id": meta.get("assignerOrgId"),
        "assigner_short_name": meta.get("assignerShortName"),
        "date_reserved": parse_timestamp(meta.get("dateReserved")),
        "date_published": parse_timestamp(meta.get("datePublished")),
        "date_updated": parse_timestamp(meta.get("dateUpdated")),
        "date_rejected": parse_timestamp(meta.get("dateRejected")),
        "record_json": line.rstrip("\n"),
    }


def read(zone: LandingZone, m: Manifest, ingested_at: datetime) -> Iterator[pa.Table]:
    batch_id = batch_id_of(m.logical_key)
    for obj in m.objects:
        chunk: list[dict] = []
        with gzip.open(zone.path(obj.key), "rt", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    chunk.append(to_row(line))
                if len(chunk) >= ROWS_PER_CHUNK:
                    yield with_tech_columns(pa.Table.from_pylist(chunk, SCHEMA), obj.key,
                                            batch_id, ingested_at)
                    chunk = []
        if chunk:
            yield with_tech_columns(pa.Table.from_pylist(chunk, SCHEMA), obj.key,
                                    batch_id, ingested_at)


def sort_key(m: Manifest) -> tuple:
    """Ordre chronologique : base du jour J, puis ses deltas heure par heure, puis J+1."""
    parts = m.logical_key.split("/")          # cve/baseline/J  ou  cve/delta/J/HHMMZ
    kind, day = parts[1], parts[2]
    return (day, 0 if kind == "baseline" else 1, parts[3] if len(parts) > 3 else "")


SOURCE = BronzeSource(name="cve", table="raw_cve", read=read, sort_key=sort_key,
                      stream_schema=SCHEMA)
