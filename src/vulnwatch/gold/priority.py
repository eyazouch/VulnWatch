"""gold.patch_priority et gold.vendor_risk : « quoi corriger d'abord, et chez quel éditeur ».

gold.patch_priority — une ligne par CVE publiée et par jour EPSS (partition snapshot_date).
    Score 0-100 = 100 × (CVSS / 10) × probabilité, où probabilité = 1 si la faille est dans
    KEV à cette date, sinon son EPSS du jour. Niveaux P1 à P4 et seuils : config/gold.toml.
    Un classement du 16/03/2025 ne voit que les failles publiées et les entrées KEV
    ajoutées à cette date : on peut rejouer « ce qu'on savait ce jour-là ».

gold.vendor_risk — par éditeur et par jour : nombre de failles, gravité, exploitation,
    somme des scores de priorité (risk_score) et rang.
"""

from __future__ import annotations

import logging

from vulnwatch import lake
from vulnwatch.gold.common import (
    changed_sources,
    current_versions,
    last_build,
    write_partitions,
)
from vulnwatch.settings import Settings, get_settings

log = logging.getLogger(__name__)

SOURCES = ["silver.cve", "silver.kev", "silver.cve_products", "silver.dim_vendor", "silver.epss_daily"]

SQL_PRIORITY = """
WITH c AS (
    SELECT cve_sk, cve_id, title, cvss_score, cvss_severity, cvss_version,
           CAST(date_published AS DATE) AS published_on
    FROM delta_scan('{cve}') WHERE state = 'PUBLISHED'
), v AS (
    SELECT p.cve_id, min(d.vendor_name) AS vendor_name, count(DISTINCT p.vendor_key) AS vendors
    FROM delta_scan('{products}') p JOIN delta_scan('{dim_vendor}') d USING (vendor_key)
    GROUP BY p.cve_id
), e AS (
    SELECT cve_id, score_date, epss, percentile, model_version
    FROM delta_scan('{epss}') WHERE score_date IN ({dates})
), days AS (SELECT DISTINCT score_date AS snapshot_date FROM e),
base AS (
    SELECT days.snapshot_date, c.cve_sk, c.cve_id, c.title,
           coalesce(v.vendor_name, k.vendor_project) AS vendor_name,   -- éditeur absent de la fiche : celui de KEV
           c.cvss_score, c.cvss_severity, c.cvss_version, c.cvss_score IS NULL AS cvss_missing,
           e.epss, e.percentile, e.model_version AS epss_model_version,
           coalesce(k.date_added <= days.snapshot_date, false) AS in_kev,
           CASE WHEN k.date_added <= days.snapshot_date THEN k.date_added END AS kev_date_added,
           CASE WHEN k.date_added <= days.snapshot_date THEN k.due_date END AS kev_due_date,
           coalesce(k.ransomware_known AND k.date_added <= days.snapshot_date, false) AS ransomware_known
    FROM days
    JOIN c ON c.published_on <= days.snapshot_date            -- la faille existait ce jour-là
    LEFT JOIN e ON e.cve_id = c.cve_id AND e.score_date = days.snapshot_date
    LEFT JOIN delta_scan('{kev}') k ON k.cve_id = c.cve_id
    LEFT JOIN v ON v.cve_id = c.cve_id
), scored AS (
    SELECT *,
        round(100 * coalesce(cvss_score, {cvss_missing}) / 10
                  * CASE WHEN in_kev THEN 1.0 ELSE coalesce(epss, 0) END, 2) AS priority_score,
        CASE WHEN in_kev THEN 'P1'
             WHEN coalesce(epss, 0) >= {p2_epss} AND coalesce(cvss_score, 0) >= {p2_cvss} THEN 'P2'
             WHEN coalesce(epss, 0) >= {p3_epss} OR coalesce(cvss_score, 0) >= {p3_cvss} THEN 'P3'
             ELSE 'P4' END AS priority_tier
    FROM base
)
SELECT *,
    CASE priority_tier WHEN 'P1' THEN {sla_p1} WHEN 'P2' THEN {sla_p2}
                       WHEN 'P3' THEN {sla_p3} ELSE {sla_p4} END AS sla_days,
    CAST(row_number() OVER (PARTITION BY snapshot_date
         ORDER BY priority_tier, ransomware_known DESC, priority_score DESC,
                  epss DESC NULLS LAST, cvss_score DESC NULLS LAST, cve_id) AS INTEGER) AS rank_in_day
FROM scored
"""

SQL_VENDOR = """
WITH pp AS (SELECT * FROM delta_scan('{priority}') WHERE snapshot_date IN ({dates})),
     -- éditeurs d'une CVE : ceux de sa fiche, plus celui du catalogue KEV (même clé normalisée)
     p AS (SELECT cve_id, vendor_key FROM delta_scan('{products}') WHERE vendor_key IS NOT NULL
           UNION
           SELECT cve_id, vendor_key FROM delta_scan('{kev}') WHERE vendor_key IS NOT NULL)
SELECT pp.snapshot_date, d.vendor_sk, d.vendor_key, d.vendor_name,
       count(*)::INTEGER AS cve_count,
       count(*) FILTER (WHERE pp.cvss_severity = 'CRITICAL')::INTEGER AS critical_count,
       round(avg(pp.cvss_score), 2) AS avg_cvss,
       round(avg(pp.epss), 5) AS avg_epss,
       max(pp.epss) AS max_epss,
       count(*) FILTER (WHERE pp.in_kev)::INTEGER AS kev_count,
       count(*) FILTER (WHERE pp.ransomware_known)::INTEGER AS ransomware_count,
       count(*) FILTER (WHERE pp.priority_tier = 'P1')::INTEGER AS p1_count,
       count(*) FILTER (WHERE pp.priority_tier = 'P2')::INTEGER AS p2_count,
       round(sum(pp.priority_score), 2) AS risk_score,
       CAST(rank() OVER (PARTITION BY pp.snapshot_date ORDER BY sum(pp.priority_score) DESC) AS INTEGER)
           AS risk_rank
FROM pp JOIN p USING (cve_id) JOIN delta_scan('{dim_vendor}') d USING (vendor_key)
GROUP BY pp.snapshot_date, d.vendor_sk, d.vendor_key, d.vendor_name
"""


def epss_days_reprocessed_since(con, since, settings: Settings) -> set[str]:
    """Jours EPSS (re)traités en silver après le dernier calcul gold (registre des lots)."""
    uri = lake.table_uri("meta", "batch_registry", settings)
    rows = con.execute(f"""
        SELECT DISTINCT replace(batch_id, 'epss_', '') FROM delta_scan('{uri}')
        WHERE source_table = 'raw_epss' AND status = 'done'
          AND processed_at > TIMESTAMPTZ '{since.isoformat()}'""").fetchall()
    return {r[0] for r in rows}


def partitions_to_build(con, target: str, candidates: list[str], structural: list[str],
                        settings: Settings) -> list[str]:
    """Partitions à (re)calculer pour `target` parmi `candidates` (jours EPSS).
    structural : sources dont tout changement oblige à tout recalculer."""
    uri = lake.table_uri("gold", target, settings)
    existing = lake.partition_values(uri, "snapshot_date", settings)
    last = last_build(con, f"gold.{target}", settings)
    if last.at is None or not existing:
        return candidates
    changed = changed_sources(last, current_versions(SOURCES, settings))
    if any(s in changed for s in structural):
        log.info("[gold.%s] sources modifiées (%s) : recalcul de toutes les partitions",
                 target, ", ".join(changed))
        return candidates
    todo = {d for d in candidates if d not in existing}
    if "silver.epss_daily" in changed:
        todo |= epss_days_reprocessed_since(con, last.at, settings) & set(candidates)
    return sorted(todo)


def run(con, settings: Settings | None = None) -> list[tuple[str, int, int, int]]:
    s = settings or get_settings()
    cfg = s.gold["priority"]
    u = {n: lake.table_uri("silver", n, s) for n in ("cve", "kev", "cve_products", "dim_vendor", "epss_daily")}
    if any(lake.open_table(x, s) is None for x in u.values()):
        log.warning("[gold] tables silver manquantes : lancez d'abord « pipeline.py silver »")
        return []
    candidates = [str(r[0]) for r in con.execute(f"""
        SELECT DISTINCT score_date FROM delta_scan('{u['epss_daily']}')
        WHERE score_date >= DATE '{cfg['start_date']}' ORDER BY 1""").fetchall()]
    out = []

    todo = partitions_to_build(con, "patch_priority", candidates,
                               ["silver.cve", "silver.kev", "silver.cve_products", "silver.dim_vendor"], s)
    versions = current_versions(SOURCES, s)
    prio_uri = lake.table_uri("gold", "patch_priority", s)
    if todo:
        sla = cfg["sla_days"]
        sql = SQL_PRIORITY.format(
            cve=u["cve"], products=u["cve_products"], dim_vendor=u["dim_vendor"], epss=u["epss_daily"],
            kev=u["kev"], dates=", ".join(f"DATE '{d}'" for d in todo),
            cvss_missing=cfg["cvss_when_missing"], p2_epss=cfg["p2_min_epss"], p2_cvss=cfg["p2_min_cvss"],
            p3_epss=cfg["p3_min_epss"], p3_cvss=cfg["p3_min_cvss"],
            sla_p1=sla["P1"], sla_p2=sla["P2"], sla_p3=sla["P3"], sla_p4=sla["P4"])
        v, rows = write_partitions(con, "patch_priority", sql, "snapshot_date", todo, versions, s)
        log.info("[gold.patch_priority] %d jour(s) recalculé(s), %d lignes → version %d", len(todo), rows, v)
        out.append(("patch_priority", len(todo), rows, v))
    else:
        log.info("[gold.patch_priority] à jour, rien à recalculer")

    # Les risques par éditeur se déduisent du classement : jours recalculés ci-dessus, plus
    # ceux du classement qui manqueraient encore (reprise après une interruption).
    pp = lake.open_table(prio_uri, s)
    if pp is None:
        return out
    vr_todo = sorted(set(todo) | (lake.partition_values(prio_uri, "snapshot_date", s)
                                  - lake.partition_values(lake.table_uri("gold", "vendor_risk", s),
                                                          "snapshot_date", s)))
    if vr_todo:
        sql = SQL_VENDOR.format(priority=prio_uri, products=u["cve_products"], dim_vendor=u["dim_vendor"],
                                kev=u["kev"], dates=", ".join(f"DATE '{d}'" for d in vr_todo))
        sources = {"gold.patch_priority": pp.version(), "silver.cve_products": versions["silver.cve_products"],
                   "silver.dim_vendor": versions["silver.dim_vendor"], "silver.kev": versions["silver.kev"]}
        v2, rows2 = write_partitions(con, "vendor_risk", sql, "snapshot_date", vr_todo, sources, s)
        log.info("[gold.vendor_risk] %d jour(s) recalculé(s), %d lignes → version %d", len(vr_todo), rows2, v2)
        out.append(("vendor_risk", len(vr_todo), rows2, v2))
    return out
