"""gold.epss_drift : les failles dont la probabilité d'exploitation bouge fort.

Pour chaque jour J qui a une veille J-1 dans les données (partition snapshot_date) :
drift_1d = EPSS(J) − EPSS(J-1), drift_7d = EPSS(J) − EPSS(J-7) si J-7 existe.
Seules les variations significatives sont gardées (seuils : config/gold.toml).
model_changed signale un changement de modèle EPSS entre J-1 et J : c'est le cas
du 17/03/2025 (passage à EPSS v4), où une variation ne vient pas de la menace réelle.
"""

from __future__ import annotations

import logging
from datetime import date, timedelta

from vulnwatch import lake
from vulnwatch.gold.common import changed_sources, current_versions, last_build, write_partitions
from vulnwatch.gold.priority import epss_days_reprocessed_since
from vulnwatch.settings import Settings, get_settings

log = logging.getLogger(__name__)

SOURCES = ["silver.epss_daily", "silver.cve", "silver.kev"]

SQL = """
WITH e AS (SELECT cve_id, score_date, epss, percentile, model_version FROM delta_scan('{epss}')
           WHERE score_date IN ({needed})),
cur AS (SELECT * FROM e WHERE score_date IN ({dates})),
j AS (
    SELECT cur.score_date AS snapshot_date, sk(cur.cve_id) AS cve_sk, cur.cve_id,
           cur.epss, p.epss AS epss_prev_day, cur.epss - p.epss AS drift_1d,
           w.epss AS epss_7d_ago, cur.epss - w.epss AS drift_7d,
           cur.percentile, cur.model_version, p.model_version AS model_version_prev_day,
           cur.model_version IS DISTINCT FROM p.model_version AS model_changed
    FROM cur
    JOIN e p ON p.cve_id = cur.cve_id AND p.score_date = cur.score_date - INTERVAL 1 DAY
    LEFT JOIN e w ON w.cve_id = cur.cve_id AND w.score_date = cur.score_date - INTERVAL 7 DAY
)
SELECT j.*,
       CASE WHEN coalesce(j.drift_7d, j.drift_1d) > 0 THEN 'hausse' ELSE 'baisse' END AS direction,
       c.cve_id IS NOT NULL AS published_since_2023, c.title, c.cvss_score,
       k.cve_id IS NOT NULL AND k.date_added <= j.snapshot_date AS in_kev
FROM j
LEFT JOIN delta_scan('{cve}') c ON c.cve_id = j.cve_id
LEFT JOIN delta_scan('{kev}') k ON k.cve_id = j.cve_id
WHERE abs(j.drift_1d) >= {min_1d} OR abs(coalesce(j.drift_7d, 0)) >= {min_7d}
"""


def run(con, settings: Settings | None = None) -> list[tuple[str, int, int, int]]:
    s = settings or get_settings()
    u = {n: lake.table_uri("silver", n, s) for n in ("epss_daily", "cve", "kev")}
    if any(lake.open_table(x, s) is None for x in u.values()):
        return []
    days = {r[0] for r in con.execute(
        f"SELECT DISTINCT score_date FROM delta_scan('{u['epss_daily']}')").fetchall()}
    candidates = sorted(str(d) for d in days if d - timedelta(days=1) in days)

    target = lake.table_uri("gold", "epss_drift", s)
    existing = lake.partition_values(target, "snapshot_date", s)
    last = last_build(con, "gold.epss_drift", s)
    versions = current_versions(SOURCES, s)
    changed = changed_sources(last, versions)
    if last.at is None or not existing or {"silver.cve", "silver.kev"} & set(changed):
        todo = candidates
    else:
        todo = {d for d in candidates if d not in existing}
        if "silver.epss_daily" in changed:
            # un jour retraité change sa propre dérive et celles de J+1 et J+7
            for d in epss_days_reprocessed_since(con, last.at, s):
                base = date.fromisoformat(d)
                todo |= {str(base + timedelta(days=k)) for k in (0, 1, 7)} & set(candidates)
        todo = sorted(todo)
    if not todo:
        log.info("[gold.epss_drift] à jour, rien à recalculer")
        return []

    needed = sorted({date.fromisoformat(d) - timedelta(days=k) for d in todo for k in (0, 1, 7)})
    cfg = s.gold["drift"]
    sql = SQL.format(epss=u["epss_daily"], cve=u["cve"], kev=u["kev"],
                     dates=", ".join(f"DATE '{d}'" for d in todo),
                     needed=", ".join(f"DATE '{d}'" for d in needed),
                     min_1d=cfg["min_abs_drift_1d"], min_7d=cfg["min_abs_drift_7d"])
    v, rows = write_partitions(con, "epss_drift", sql, "snapshot_date", todo, versions, s)
    log.info("[gold.epss_drift] %d jour(s) recalculé(s), %d lignes → version %d", len(todo), rows, v)
    return [("epss_drift", len(todo), rows, v)]
