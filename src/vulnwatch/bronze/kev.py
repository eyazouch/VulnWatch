"""bronze.raw_kev : un lot par instantané quotidien du catalogue CISA KEV.

Les clés JSON sont normalisées en snake_case (cveID → cve_id, vendorProject →
vendor_project…). Une clé inconnue (ajoutée un jour par la CISA) est conservée telle
quelle en texte : schema_mode="merge" l'ajoute à la table.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import date, datetime

import pyarrow as pa

from vulnwatch.bronze.common import BronzeSource, batch_id_of, snake_case, with_tech_columns
from vulnwatch.landing.common import LandingZone, Manifest

KNOWN_TYPES = {
    "date_added": pa.date32(),
    "due_date": pa.date32(),
    "cwes": pa.list_(pa.string()),
}


def _to_date(v):
    try:
        return date.fromisoformat(str(v)[:10]) if v else None
    except ValueError:
        return None


def normalize(doc: dict) -> pa.Table:
    vulns = doc.get("vulnerabilities") or []
    rows = [{snake_case(k): v for k, v in item.items()} for item in vulns]
    columns = sorted({k for r in rows for k in r},
                     key=lambda c: (c != "cve_id", c))   # cve_id en premier
    arrays, fields = [], []
    for col in columns:
        typ = KNOWN_TYPES.get(col, pa.string())
        values = [r.get(col) for r in rows]
        if typ == pa.date32():
            values = [_to_date(v) for v in values]
        elif typ == pa.string():
            values = [None if v is None else (v if isinstance(v, str) else json.dumps(v))
                      for v in values]
        arrays.append(pa.array(values, type=typ))
        fields.append(pa.field(col, typ))
    table = pa.Table.from_arrays(arrays, schema=pa.schema(fields))
    n = table.num_rows
    table = table.append_column("catalog_version", pa.array([doc.get("catalogVersion")] * n, pa.string()))
    return table.append_column(
        "date_released", pa.array([doc.get("dateReleased")] * n, pa.string()))


def read(zone: LandingZone, m: Manifest, ingested_at: datetime) -> Iterator[pa.Table]:
    for obj in m.objects:
        with open(zone.path(obj.key), encoding="utf-8") as fh:
            doc = json.load(fh)
        yield with_tech_columns(normalize(doc), obj.key, batch_id_of(m.logical_key), ingested_at)


SOURCE = BronzeSource(name="kev", table="raw_kev", read=read)
