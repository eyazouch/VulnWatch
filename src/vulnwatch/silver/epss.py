"""bronze.raw_epss → silver.epss_daily : un score par CVE et par jour.

Table partitionnée par score_date. Un lot = un jour = une partition, écrite par
« overwrite + prédicat » : rejouer un jour remplace la partition, sans doublon.
Colonnes dérivées : cve_sk, epss_band (classe de risque), model_version normalisé.
"""

from __future__ import annotations

import logging

from vulnwatch import lake, quality
from vulnwatch.silver.common import Written, commit_meta, finish_batch, pending_batches
from vulnwatch.settings import Settings, get_settings

log = logging.getLogger(__name__)

SQL = """
SELECT sk(cve_id) AS cve_sk, cve_id, file_date AS score_date, epss, percentile,
       coalesce(model_version, 'v2021 (non publié)') AS model_version,
       CASE WHEN epss >= 0.10 THEN 'élevé (≥ 10 %)'
            WHEN epss >= 0.01 THEN 'moyen (1–10 %)'
            WHEN epss IS NOT NULL THEN 'faible (< 1 %)' END AS epss_band,
       '{batch}' AS _silver_batch_id
FROM delta_scan('{uri}') WHERE _batch_id = '{batch}'
QUALIFY row_number() OVER (PARTITION BY cve_id ORDER BY epss DESC NULLS LAST) = 1
"""


def process_batch(con, batch_id: str, settings: Settings) -> dict:
    bronze_uri = lake.table_uri("bronze", "raw_epss", settings)
    target = lake.table_uri("silver", "epss_daily", settings)
    bronze_version = lake.open_table(bronze_uri, settings).version()
    data = con.sql(SQL.format(uri=bronze_uri, batch=batch_id)).to_arrow_table()
    rows_in = data.num_rows
    q = quality.evaluate(con, "epss_daily", data, batch_id, settings=settings)
    quality.write_outcome([q], settings)
    if q.blocked:
        finish_batch("raw_epss", batch_id, bronze_version, "blocked", rows_in, [],
                     q.rows_quarantined, settings)
        return {"batch": batch_id, "status": "blocked", "rows_in": rows_in}
    day = batch_id.removeprefix("epss_")
    v = lake.overwrite_partition(target, q.clean, "score_date", day, settings,
                                 commit_properties=commit_meta(batch_id, f"bronze.raw_epss@v{bronze_version}"))
    finish_batch("raw_epss", batch_id, bronze_version, "done", rows_in,
                 [Written("epss_daily", v, q.clean.num_rows)], q.rows_quarantined, settings)
    log.info("[silver.epss_daily] %s : %d lignes, %d en quarantaine → version %d",
             batch_id, q.clean.num_rows, q.rows_quarantined, v)
    return {"batch": batch_id, "status": "done", "rows_in": rows_in, "quarantined": q.rows_quarantined}


def run(con, settings: Settings | None = None) -> list[dict]:
    s = settings or get_settings()
    return [process_batch(con, b, s) for b in pending_batches("raw_epss", settings=s)]
