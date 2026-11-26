"""Couche gold : tables d'analyse métier, recalculées partition par partition."""

from __future__ import annotations

from vulnwatch.settings import Settings, get_settings

TABLES = ["patch_priority", "vendor_risk", "cve_trend_monthly", "epss_drift"]


def run(which: str = "all", settings: Settings | None = None, rebuild_first: bool = False
        ) -> list[tuple[str, int, int, int]]:
    """Renvoie [(table, partitions recalculées, lignes écrites, version)].
    rebuild_first : supprime d'abord les tables gold (tout est recalculé depuis silver)."""
    from vulnwatch import lake
    from vulnwatch.gold import drift, priority, trend
    from vulnwatch.silver.common import session

    s = settings or get_settings()
    if rebuild_first:
        for t in TABLES:
            lake.drop_table(lake.table_uri("gold", t, s), s)
    con = session(s)
    out = []
    if which in ("all", "priority"):
        out += priority.run(con, s)
    if which in ("all", "trend"):
        out += trend.run(con, s)
    if which in ("all", "drift"):
        out += drift.run(con, s)
    con.close()
    return out
