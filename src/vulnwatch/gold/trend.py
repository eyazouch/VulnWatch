"""gold.cve_trend_monthly : combien de failles publiées chaque mois, et lesquelles.

Une ligne par mois de publication (partition published_month). Quand des fiches CVE
sont corrigées, seuls les MOIS de ces fiches sont recalculés ; si le catalogue KEV change,
tous les mois le sont (une faille ancienne peut entrer dans KEV aujourd'hui).
"""

from __future__ import annotations

import logging

from vulnwatch import lake
from vulnwatch.gold.common import changed_sources, current_versions, last_build, write_partitions
from vulnwatch.settings import Settings, get_settings

log = logging.getLogger(__name__)

SOURCES = ["silver.cve", "silver.kev"]

SQL = """
SELECT c.published_month,
       count(*)::INTEGER AS cve_published,
       count(*) FILTER (WHERE c.cvss_severity = 'CRITICAL')::INTEGER AS critical_count,
       count(*) FILTER (WHERE c.cvss_severity = 'HIGH')::INTEGER AS high_count,
       count(*) FILTER (WHERE c.cvss_severity = 'MEDIUM')::INTEGER AS medium_count,
       count(*) FILTER (WHERE c.cvss_severity IN ('LOW', 'NONE'))::INTEGER AS low_count,
       count(*) FILTER (WHERE c.cvss_score IS NULL)::INTEGER AS no_score_count,
       round(100.0 * avg(c.has_cvss_v4::INTEGER), 2) AS cvss_v4_pct,
       round(avg(c.cvss_score), 2) AS avg_cvss,
       count(k.cve_id)::INTEGER AS kev_count,
       count(*) FILTER (WHERE k.ransomware_known)::INTEGER AS ransomware_count,
       round(100.0 * count(k.cve_id) / count(*), 3) AS kev_pct,
       CAST(median(c.days_reserved_to_published) AS INTEGER) AS median_days_reserved_to_published,
       round(100.0 * avg((c.credits_count > 0)::INTEGER), 2) AS with_credits_pct
FROM delta_scan('{cve}') c LEFT JOIN delta_scan('{kev}') k USING (cve_id)
WHERE c.state = 'PUBLISHED' AND c.published_month IN ({months})
GROUP BY c.published_month
"""


def run(con, settings: Settings | None = None) -> list[tuple[str, int, int, int]]:
    s = settings or get_settings()
    cve, kev = lake.table_uri("silver", "cve", s), lake.table_uri("silver", "kev", s)
    if lake.open_table(cve, s) is None or lake.open_table(kev, s) is None:
        return []
    target = lake.table_uri("gold", "cve_trend_monthly", s)
    all_months = [str(r[0]) for r in con.execute(f"""
        SELECT DISTINCT published_month FROM delta_scan('{cve}')
        WHERE state = 'PUBLISHED' AND published_month IS NOT NULL ORDER BY 1""").fetchall()]
    last = last_build(con, "gold.cve_trend_monthly", s)
    versions = current_versions(SOURCES, s)
    changed = changed_sources(last, versions)
    if last.at is None or lake.open_table(target, s) is None or "silver.kev" in changed:
        todo = all_months
    elif "silver.cve" in changed:
        todo = sorted({str(r[0]) for r in con.execute(f"""
            SELECT DISTINCT published_month FROM delta_scan('{cve}')
            WHERE published_month IS NOT NULL
              AND _silver_updated_at > TIMESTAMPTZ '{last.at.isoformat()}'""").fetchall()})
    else:
        todo = []
    if not todo:
        log.info("[gold.cve_trend_monthly] à jour, rien à recalculer")
        return []
    sql = SQL.format(cve=cve, kev=kev, months=", ".join(f"DATE '{m}'" for m in todo))
    v, rows = write_partitions(con, "cve_trend_monthly", sql, "published_month", todo, versions, s)
    log.info("[gold.cve_trend_monthly] %d mois recalculé(s) → version %d", len(todo), v)
    return [("cve_trend_monthly", len(todo), rows, v)]
