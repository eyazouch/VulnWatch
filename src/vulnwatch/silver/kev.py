"""bronze.raw_kev → silver.kev : une ligne par CVE exploitée (MERGE sur cve_id).

Chaque instantané quotidien met à jour le catalogue (une entrée peut être modifiée,
par exemple l'usage par des rançongiciels passe de Unknown à Known).
Colonnes dérivées : cve_sk, vendor_key, remediation_days, ransomware_known.
"""

from __future__ import annotations

import logging

from vulnwatch import lake, quality
from vulnwatch.silver.common import Written, commit_meta, finish_batch, pending_batches
from vulnwatch.settings import Settings, get_settings

log = logging.getLogger(__name__)

SQL = """
WITH k AS (SELECT {columns} FROM delta_scan('{uri}') WHERE _batch_id = '{batch}')
SELECT sk(cve_id) AS cve_sk, cve_id, vendor_project, vendor_key(vendor_project) AS vendor_key,
       product, vulnerability_name, date_added, due_date,
       CAST(date_diff('day', date_added, due_date) AS INTEGER) AS remediation_days,
       known_ransomware_campaign_use, known_ransomware_campaign_use = 'Known' AS ransomware_known,
       cwes, short_description, required_action, notes, catalog_version,
       '{batch}' AS _silver_batch_id, now() AS _silver_updated_at
FROM k
QUALIFY row_number() OVER (PARTITION BY cve_id ORDER BY date_added DESC) = 1
"""

# Colonnes attendues et leur type. Le catalogue CISA a déjà évolué (cwes ajouté en 2023) :
# une colonne absente du lot est lue à NULL au lieu de faire échouer le traitement.
EXPECTED = {
    "cve_id": "VARCHAR", "vendor_project": "VARCHAR", "product": "VARCHAR",
    "vulnerability_name": "VARCHAR", "date_added": "DATE", "due_date": "DATE",
    "known_ransomware_campaign_use": "VARCHAR", "cwes": "VARCHAR[]",
    "short_description": "VARCHAR", "required_action": "VARCHAR", "notes": "VARCHAR",
    "catalog_version": "VARCHAR",
}


def select_columns(available: set[str]) -> str:
    return ", ".join(c if c in available else f"CAST(NULL AS {t}) AS {c}"
                     for c, t in EXPECTED.items())


def process_batch(con, batch_id: str, settings: Settings) -> dict:
    bronze_uri = lake.table_uri("bronze", "raw_kev", settings)
    bronze = lake.open_table(bronze_uri, settings)
    bronze_version = bronze.version()
    available = {f.name for f in bronze.schema().fields}
    data = con.sql(SQL.format(uri=bronze_uri, batch=batch_id,
                              columns=select_columns(available))).to_arrow_table()
    q = quality.evaluate(con, "kev", data, batch_id, settings=settings)
    quality.write_outcome([q], settings)
    if q.blocked:
        finish_batch("raw_kev", batch_id, bronze_version, "blocked", data.num_rows, [],
                     q.rows_quarantined, settings)
        return {"batch": batch_id, "status": "blocked", "rows_in": data.num_rows}
    v, metrics = lake.merge_upsert(lake.table_uri("silver", "kev", settings), q.clean, ["cve_id"],
                                   settings=settings,
                                   commit_properties=commit_meta(batch_id, f"bronze.raw_kev@v{bronze_version}"))
    finish_batch("raw_kev", batch_id, bronze_version, "done", data.num_rows,
                 [Written("kev", v, q.clean.num_rows, metrics)], q.rows_quarantined, settings)
    log.info("[silver.kev] %s : %d entrées, %d en quarantaine → version %d",
             batch_id, q.clean.num_rows, q.rows_quarantined, v)
    return {"batch": batch_id, "status": "done", "rows_in": data.num_rows,
            "quarantined": q.rows_quarantined}


def run(con, settings: Settings | None = None) -> list[dict]:
    s = settings or get_settings()
    return [process_batch(con, b, s) for b in pending_batches("raw_kev", settings=s)]
