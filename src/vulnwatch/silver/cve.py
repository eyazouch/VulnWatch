"""bronze.raw_cve → silver.cve (+ cve_cvss, cve_products, cve_cwe).

Pour chaque lot (base du jour ou delta horaire), dans l'ordre chronologique :
1. dédoublonnage dans le lot (une fiche par cve_id, la plus récente) ;
2. on ne garde que les fiches NOUVELLES ou PLUS RÉCENTES que silver (dateUpdated) :
   les deltas étant cumulatifs, une fiche inchangée n'est pas réécrite ;
3. dépliage du JSON en SQL (DuckDB) : scores CVSS, produits, CWE, crédits ;
4. règles qualité → quarantaine ; lot refusé si une règle bloquante dépasse son seuil ;
5. MERGE dans silver.cve (clé cve_id) ; tables filles synchronisées par MERGE ;
6. lignage + registre.
"""

from __future__ import annotations

import logging

import pyarrow as pa

from vulnwatch import lake, quality
from vulnwatch.silver.common import Written, commit_meta, finish_batch, pending_batches
from vulnwatch.settings import Settings, get_settings

log = logging.getLogger(__name__)

CREDIT_TYPE = '[{"lang":"VARCHAR","type":"VARCHAR","value":"VARCHAR"}]'

# Rang d'une mesure CVSS : la version la plus récente gagne, puis l'émetteur (cna)
# devant un tiers (adp : CISA, Red Hat…).
SQL_CVSS = """
WITH m AS (
    SELECT cve_id, 'cna' AS provider,
           unnest(CAST(json_extract(r, '$.containers.cna.metrics') AS JSON[])) AS m FROM e
    UNION ALL
    SELECT cve_id, coalesce(a->>'$.providerMetadata.shortName', 'adp'),
           unnest(CAST(json_extract(a, '$.metrics') AS JSON[]))
    FROM (SELECT cve_id, unnest(CAST(json_extract(r, '$.containers.adp') AS JSON[])) AS a FROM e)
), v AS (
    SELECT cve_id, provider, k.ver, json_extract(m, '$.' || k.key) AS c
    FROM m, (VALUES ('cvssV4_0', '4.0'), ('cvssV3_1', '3.1'), ('cvssV3_0', '3.0'),
                    ('cvssV2_0', '2.0')) AS k(key, ver)
    WHERE json_extract(m, '$.' || k.key) IS NOT NULL
)
SELECT sk(cve_id) AS cve_sk, cve_id, provider, ver AS cvss_version,
       max(TRY_CAST(c->>'baseScore' AS DOUBLE)) AS base_score,
       upper(any_value(c->>'baseSeverity')) AS base_severity,
       any_value(c->>'vectorString') AS vector_string,
       '{batch}' AS _silver_batch_id
FROM v GROUP BY cve_id, provider, ver
"""

SQL_PRODUCTS = """
SELECT sk(cve_id) AS cve_sk, cve_id,
       coalesce(a->>'vendor', '') AS vendor, coalesce(a->>'product', '') AS product,
       vendor_key(a->>'vendor') AS vendor_key,
       any_value(a->>'defaultStatus') AS default_status,
       sum(coalesce(json_array_length(a->'versions'), 0))::INTEGER AS versions_count,
       '{batch}' AS _silver_batch_id
FROM (SELECT cve_id, unnest(CAST(json_extract(r, '$.containers.cna.affected') AS JSON[])) AS a FROM e)
GROUP BY cve_id, a->>'vendor', a->>'product'
"""

SQL_CWE = """
SELECT sk(cve_id) AS cve_sk, cve_id, d->>'cweId' AS cwe_id, any_value(d->>'description') AS cwe_text,
       '{batch}' AS _silver_batch_id
FROM (SELECT cve_id, unnest(CAST(json_extract(p, '$.descriptions') AS JSON[])) AS d
      FROM (SELECT cve_id, unnest(CAST(json_extract(r, '$.containers.cna.problemTypes') AS JSON[])) AS p
            FROM e))
WHERE d->>'cweId' IS NOT NULL
GROUP BY cve_id, d->>'cweId'
"""

SQL_CVE = """
WITH best AS (
    SELECT cve_id, arg_max({{'score': base_score, 'ver': cvss_version, 'sev': base_severity,
                             'src': provider}},
                          CAST(cvss_version AS DOUBLE) * 10 + CAST(provider = 'cna' AS INTEGER)) AS b,
           bool_or(cvss_version = '4.0') AS has_v4
    FROM cvss WHERE base_score IS NOT NULL GROUP BY cve_id
), cw AS (SELECT cve_id, list(cwe_id ORDER BY cwe_id) AS cwe_ids FROM cwe GROUP BY cve_id),
   pr AS (SELECT cve_id, count(DISTINCT vendor_key)::INTEGER AS vendor_count FROM products GROUP BY cve_id)
SELECT sk(e.cve_id) AS cve_sk, e.cve_id, e.state, e.data_version, e.assigner_short_name,
       e.date_reserved, e.date_published, e.date_updated, e.date_rejected,
       r->>'$.containers.cna.title' AS title,
       coalesce(r->>'$.containers.cna.descriptions[0].value',
                r->>'$.containers.cna.rejectedReasons[0].value') AS description,
       best.b.score AS cvss_score, best.b.ver AS cvss_version,
       coalesce(best.b.sev, severity_of(best.b.score)) AS cvss_severity,
       best.b.src AS cvss_source, coalesce(best.has_v4, false) AS has_cvss_v4,
       cw.cwe_ids, coalesce(pr.vendor_count, 0) AS vendor_count,
       json_transform(json_extract(r, '$.containers.cna.credits'), '{credit_type}') AS credits,
       coalesce(len(json_transform(json_extract(r, '$.containers.cna.credits'), '{credit_type}')), 0)
           ::INTEGER AS credits_count,
       CAST(date_trunc('month', e.date_published) AS DATE) AS published_month,
       CAST(date_diff('day', e.date_reserved, e.date_published) AS INTEGER) AS days_reserved_to_published,
       e.state = 'REJECTED' AS is_rejected,
       '{batch}' AS _silver_batch_id, now() AS _silver_updated_at
FROM e LEFT JOIN best USING (cve_id) LEFT JOIN cw USING (cve_id) LEFT JOIN pr USING (cve_id)
"""


def sort_key(batch_id: str) -> tuple:
    # cve_baseline_2026-11-26 | cve_delta_2026-11-26_1000Z
    parts = batch_id.split("_")
    return (parts[2], 0 if parts[1] == "baseline" else 1, parts[3] if len(parts) > 3 else "")


def process_batch(con, batch_id: str, settings: Settings) -> dict:
    bronze_uri = lake.table_uri("bronze", "raw_cve", settings)
    cve_uri = lake.table_uri("silver", "cve", settings)
    bronze_version = lake.open_table(bronze_uri, settings).version()

    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE b AS
        SELECT cve_id, state, data_version, assigner_short_name, date_reserved, date_published,
               date_updated, date_rejected, record_json
        FROM delta_scan('{bronze_uri}') WHERE _batch_id = '{batch_id}'
        QUALIFY row_number() OVER (PARTITION BY cve_id ORDER BY date_updated DESC NULLS LAST) = 1""")
    rows_in = con.execute("SELECT count(*) FROM b").fetchall()[0][0]

    # Fiches nouvelles ou plus récentes que silver. Exception : une fiche déjà écrite PAR CE
    # MÊME LOT (reprise après une coupure) est retraitée, pour finir les tables filles.
    newer = ""
    if lake.open_table(cve_uri, settings) is not None:
        newer = f"""WHERE NOT EXISTS (
            SELECT 1 FROM delta_scan('{cve_uri}') t
            WHERE t.cve_id = b.cve_id AND t.date_updated >= b.date_updated
              AND t._silver_batch_id <> '{batch_id}')"""
    con.execute(f"CREATE OR REPLACE TEMP TABLE e AS "
                f"SELECT b.* EXCLUDE (record_json), record_json::JSON AS r FROM b {newer}")
    con.execute("DROP TABLE b")
    effective = con.execute("SELECT count(*) FROM e").fetchall()[0][0]

    for name, sql in (("cvss", SQL_CVSS), ("products", SQL_PRODUCTS), ("cwe", SQL_CWE)):
        con.execute(f"CREATE OR REPLACE TEMP TABLE {name} AS {sql.format(batch=batch_id)}")

    # Qualité, dans cet ordre : d'abord les mesures CVSS (une mesure en quarantaine ne doit
    # pas devenir le score principal de la fiche), puis les fiches CVE elles-mêmes.
    q_cvss = quality.evaluate(con, "cve_cvss", con.sql("SELECT * FROM cvss").to_arrow_table(),
                              batch_id, settings=settings)
    con.register("__cvss_ok", q_cvss.clean)
    con.execute("CREATE OR REPLACE TEMP TABLE cvss AS SELECT * FROM __cvss_ok")
    con.unregister("__cvss_ok")
    cve_rows = con.sql(SQL_CVE.format(batch=batch_id, credit_type=CREDIT_TYPE)).to_arrow_table()
    q_cve = quality.evaluate(con, "cve", cve_rows, batch_id, settings=settings)
    quality.write_outcome([q_cve, q_cvss], settings)
    # Lignes mises en quarantaine : fiches CVE + mesures CVSS (une ligne fautive = une fois,
    # même si elle viole plusieurs règles).
    q_measures = len({(r["record_key"], r["payload"]) for r in q_cvss.quarantine.to_pylist()})
    quarantined = q_cve.rows_quarantined + q_measures
    if q_cve.blocked or q_cvss.blocked:
        finish_batch("raw_cve", batch_id, bronze_version, "blocked", rows_in, [], quarantined, settings)
        con.execute("DROP TABLE e; DROP TABLE cvss; DROP TABLE products; DROP TABLE cwe")
        return {"batch": batch_id, "status": "blocked", "rows_in": rows_in}

    # Une fiche en quarantaine n'entre pas en silver, ni ses lignes filles.
    con.register("__rejected", pa.table({"cve_id": pa.array(sorted(q_cve.failed_keys), pa.string())}))
    keep = "WHERE cve_id NOT IN (SELECT cve_id FROM __rejected)"
    scope = con.sql(f"SELECT DISTINCT cve_id FROM e {keep}").to_arrow_table()
    meta = commit_meta(batch_id, f"bronze.raw_cve@v{bronze_version}")

    written: list[Written] = []
    if q_cve.clean.num_rows:
        v, metrics = lake.merge_upsert(
            cve_uri, q_cve.clean, ["cve_id"],
            update_predicate="s.date_updated >= t.date_updated OR t.date_updated IS NULL",
            settings=settings, commit_properties=meta)
        written.append(Written("cve", v, q_cve.clean.num_rows, metrics))
    cvss_clean = q_cvss.clean
    if q_cve.failed_keys and cvss_clean.num_rows:
        con.register("__cvss", cvss_clean)
        cvss_clean = con.sql(f"SELECT * FROM __cvss {keep}").to_arrow_table()
        con.unregister("__cvss")
    children = {
        "cve_cvss": (cvss_clean, ["cve_id", "provider", "cvss_version"]),
        "cve_products": (con.sql(f"SELECT * FROM products {keep}").to_arrow_table(),
                         ["cve_id", "vendor", "product"]),
        "cve_cwe": (con.sql(f"SELECT * FROM cwe {keep}").to_arrow_table(), ["cve_id", "cwe_id"]),
    }
    for table, (rows, keys) in children.items():
        v, metrics = lake.sync_children(con, lake.table_uri("silver", table, settings), rows, keys,
                                        scope, settings=settings, commit_properties=meta)
        written.append(Written(table, v, rows.num_rows, metrics))

    con.unregister("__rejected")
    con.execute("DROP TABLE e; DROP TABLE cvss; DROP TABLE products; DROP TABLE cwe")
    finish_batch("raw_cve", batch_id, bronze_version, "done", rows_in, written, quarantined, settings)
    cve_metrics = next((w.metrics for w in written if w.table == "cve"), {}) or {}
    log.info("[silver.cve] %s : %d fiches dans le lot, %d nouvelles/corrigées, quarantaine : "
             "%d fiche(s) + %d mesure(s) CVSS (MERGE : %s insérées, %s mises à jour)",
             batch_id, rows_in, effective, q_cve.rows_quarantined, q_measures,
             cve_metrics.get("num_target_rows_inserted", 0), cve_metrics.get("num_target_rows_updated", 0))
    return {"batch": batch_id, "status": "done", "rows_in": rows_in, "effective": effective,
            "quarantined": quarantined, "metrics": cve_metrics}


def run(con, settings: Settings | None = None) -> list[dict]:
    s = settings or get_settings()
    return [process_batch(con, b, s) for b in pending_batches("raw_cve", sort_key, s)]
