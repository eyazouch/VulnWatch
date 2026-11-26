"""Couche silver : données nettoyées, dédoublonnées, contrôlées, historisées."""

from __future__ import annotations

import logging

from vulnwatch.settings import Settings, get_settings

log = logging.getLogger(__name__)

# Tables silver produites par chaque source bronze (et tables de qualité concernées).
FAMILIES = {
    "cve": ("raw_cve", ["cve", "cve_cvss", "cve_products", "cve_cwe"], ["cve", "cve_cvss"]),
    "kev": ("raw_kev", ["kev"], ["kev"]),
    "epss": ("raw_epss", ["epss_daily"], ["epss_daily"]),
}


def rebuild(which: str, settings: Settings | None = None) -> None:
    """Prépare un retraitement complet (après un changement de règles qualité, par exemple) :
    supprime les tables silver de la source, ses lignes de quarantaine et ses lots du
    registre. meta.quality_log et meta.lineage_log sont conservés : ils gardent la trace
    de l'ancien traitement."""
    from vulnwatch import lake
    from vulnwatch.silver.common import STEP

    s = settings or get_settings()
    names = list(FAMILIES) if which == "all" else [which]
    for name in names:
        source, tables, quality_tables = FAMILIES[name]
        for t in tables:
            if lake.drop_table(lake.table_uri("silver", t, s), s):
                log.info("[silver --rebuild] table silver.%s supprimée", t)
        quarantine = lake.open_table(lake.table_uri("silver", "quarantine", s), s)
        if quarantine is not None:
            in_list = ", ".join(f"'{t}'" for t in quality_tables)
            quarantine.delete(f"source_table IN ({in_list})")
        registry = lake.open_table(lake.table_uri("meta", "batch_registry", s), s)
        if registry is not None:
            registry.delete(f"step = '{STEP}' AND source_table = '{source}'")
        log.info("[silver --rebuild] lots de bronze.%s remis à traiter", source)
    for dim in ("dim_vendor", "dim_cwe"):
        lake.drop_table(lake.table_uri("silver", dim, s), s)


def run(which: str = "all", settings: Settings | None = None, rebuild_first: bool = False) -> dict:
    from vulnwatch import lake
    from vulnwatch.silver import cve, dims, epss, kev
    from vulnwatch.silver.common import session

    s = settings or get_settings()
    if rebuild_first:
        rebuild(which if which != "dims" else "all", s)
    con = session(s)
    results: dict = {}
    for name, module in (("cve", cve), ("kev", kev), ("epss", epss)):
        if which in ("all", name):
            results[name] = module.run(con, s)
    # Dimensions : recalculées si des fiches CVE ou KEV ont changé (ou si elles manquent).
    dims_missing = lake.open_table(lake.table_uri("silver", "dim_vendor", s), s) is None
    changed = any(r.get("status") == "done" for n in ("cve", "kev") for r in results.get(n, []))
    if changed or dims_missing or which == "dims":
        results["dims"] = dims.run(con, s)
    con.close()
    return results
