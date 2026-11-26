"""Dimensions de référence, recalculées entièrement après chaque passage silver
(petites tables : quelques milliers de lignes). L'identifiant technique est un hachage
de la clé : il ne change pas d'un recalcul à l'autre.

- silver.dim_vendor : un éditeur par vendor_key (nom normalisé : minuscules, sans
  ponctuation). « Microsoft », « microsoft » et « Microsoft  » ne font qu'un. Le nom
  affiché est l'orthographe la plus fréquente.
- silver.dim_cwe : un type de faiblesse par cwe_id (CWE-79…), avec son libellé.
"""

from __future__ import annotations

import logging

from vulnwatch import lake
from vulnwatch.meta import lineage
from vulnwatch.settings import Settings, get_settings

log = logging.getLogger(__name__)

SQL_VENDOR = """
WITH v AS (
    SELECT vendor_key, vendor AS name, 'cve' AS src, cve_id FROM delta_scan('{products}')
    WHERE vendor_key IS NOT NULL
    UNION ALL
    SELECT vendor_key, vendor_project, 'kev', cve_id FROM delta_scan('{kev}') WHERE vendor_key IS NOT NULL
)
SELECT sk(vendor_key) AS vendor_sk, vendor_key,
       mode(name) AS vendor_name,
       count(DISTINCT name)::INTEGER AS spellings_count,
       list(DISTINCT name ORDER BY name)[1:5] AS sample_spellings,
       count(DISTINCT cve_id) FILTER (WHERE src = 'cve')::INTEGER AS cve_count,
       count(DISTINCT cve_id) FILTER (WHERE src = 'kev')::INTEGER AS kev_count,
       now() AS _silver_updated_at
FROM v GROUP BY vendor_key
"""

SQL_CWE = """
WITH c AS (
    SELECT cwe_id, regexp_replace(cwe_text, '^CWE-\\d+\\s*[:\\-]?\\s*', '') AS name, cve_id, 'cve' AS src
    FROM delta_scan('{cwe}')
    UNION ALL
    SELECT unnest(cwes), NULL, cve_id, 'kev' FROM delta_scan('{kev}')
)
SELECT sk(cwe_id) AS cwe_sk, cwe_id, mode(nullif(name, '')) AS cwe_name,
       count(DISTINCT cve_id) FILTER (WHERE src = 'cve')::INTEGER AS cve_count,
       count(DISTINCT cve_id) FILTER (WHERE src = 'kev')::INTEGER AS kev_count,
       now() AS _silver_updated_at
FROM c WHERE regexp_full_match(cwe_id, 'CWE-\\d+') GROUP BY cwe_id
"""


def run(con, settings: Settings | None = None) -> list[tuple[str, int, int]]:
    s = settings or get_settings()
    uris = {n: lake.table_uri("silver", n, s) for n in ("cve_products", "cve_cwe", "kev")}
    tables = {n: lake.open_table(u, s) for n, u in uris.items()}
    if any(t is None for t in tables.values()):
        log.info("[silver.dim_*] tables sources incomplètes, dimensions non calculées")
        return []
    out = []
    for dim, sql, sources in (
        ("dim_vendor", SQL_VENDOR.format(products=uris["cve_products"], kev=uris["kev"]),
         ("cve_products", "kev")),
        ("dim_cwe", SQL_CWE.format(cwe=uris["cve_cwe"], kev=uris["kev"]), ("cve_cwe", "kev")),
    ):
        data = con.sql(sql).to_arrow_table()
        v = lake.overwrite_table(lake.table_uri("silver", dim, s), data, s,
                                 commit_properties={"vulnwatch.run_id": lineage.RUN_ID,
                                                    "vulnwatch.source": ",".join(sources)})
        lineage.record([lineage.LineageEntry(
            step="silver→silver", source_kind="delta_table", source=f"silver.{src}",
            source_version=tables[src].version(), target_table=f"silver.{dim}",
            target_version=v, rows=data.num_rows) for src in sources], s)
        log.info("[silver.%s] %d lignes → version %d", dim, data.num_rows, v)
        out.append((dim, data.num_rows, v))
    return out
