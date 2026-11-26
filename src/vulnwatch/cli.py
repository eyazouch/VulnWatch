"""Ligne de commande VulnWatch (lancée par `python pipeline.py ...`)."""

from __future__ import annotations

import argparse
import logging
import sys
import time

from vulnwatch import __version__, versions
from vulnwatch.settings import get_settings

log = logging.getLogger("vulnwatch")


def _setup_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level, logging.INFO),
        format="%(asctime)s %(levelname)-7s %(message)s",
        datefmt="%H:%M:%S",
    )


def cmd_check(args: argparse.Namespace) -> int:
    from vulnwatch.storage import s3_ping

    ok = True
    print(f"VulnWatch {__version__} — vérification de l'environnement\n")
    for name, expected, found, good in versions.collect():
        print(f"  {'OK ' if good else 'KO '} {name:<10} attendu {expected:<10} trouvé {found}")
        ok &= good
    s3_ok, msg = s3_ping()
    print(f"  {'OK ' if s3_ok else 'KO '} {'seaweedfs':<10} {msg}")
    ok &= s3_ok
    print("\nTout est prêt." if ok else "\nCorrigez les points KO avant de lancer le pipeline.")
    return 0 if ok else 1


def cmd_ingest(args: argparse.Namespace) -> int:
    from vulnwatch.landing import cve, epss, kev

    sources = ["kev", "epss", "cve"] if args.source == "all" else [args.source]
    for src in sources:
        t0 = time.perf_counter()
        if src == "kev":
            kev.run(force=args.force)
        elif src == "epss":
            epss.run(recent_days=args.epss_days, dates=args.epss_date or None, force=args.force)
        elif src == "cve":
            cve.run(day=args.cve_day, delta_count=args.cve_deltas,
                    baseline=not args.cve_no_baseline, force=args.force)
        log.info("[%s] durée %.1f s", src, time.perf_counter() - t0)
    return 0


def cmd_landing_status(args: argparse.Namespace) -> int:
    from vulnwatch.landing.common import LandingZone

    manifests = LandingZone().list_manifests(args.source)
    if not manifests:
        print("Zone d'atterrissage vide.")
        return 0
    print(f"{'unité logique':<34} {'fichiers':>8} {'lignes':>10} {'Mo':>8}  atterri le")
    for m in manifests:
        rows = sum(o.records or 0 for o in m.objects)
        size = sum(o.bytes for o in m.objects) / 1e6
        print(f"{m.logical_key:<34} {len(m.objects):>8} {rows or '-':>10} {size:>8.1f}  {m.landed_at}")
    print(f"\n{len(manifests)} unité(s) atterrie(s).")
    return 0


def cmd_bronze(args: argparse.Namespace) -> int:
    from vulnwatch import bronze

    t0 = time.perf_counter()
    results = bronze.run(args.source, force=args.force)
    for name, res in results.items():
        written = [r for r in res if r.version is not None]
        print(f"  bronze.raw_{name:<5} {len(written):>3} lot(s) écrit(s), "
              f"{len(res) - len(written):>3} déjà présent(s), "
              f"{sum(r.rows for r in written):>9} lignes ajoutées")
    log.info("[bronze] durée %.1f s", time.perf_counter() - t0)
    return 0


def cmd_tables(args: argparse.Namespace) -> int:
    """Inventaire des tables Delta : version, nombre de lots, lignes, fichiers."""
    from vulnwatch import lake
    from vulnwatch.storage import duckdb_connect

    con = duckdb_connect()
    print(f"{'table':<26} {'version':>7} {'lignes':>11} {'fichiers':>8} {'colonnes':>8}")
    for layer, name in ALL_TABLES:
        uri = lake.table_uri(layer, name)
        dt = lake.open_table(uri)
        if dt is None:
            print(f"{layer + '.' + name:<26} {'—':>7}")
            continue
        rows = con.execute(f"SELECT count(*) FROM delta_scan('{uri}')").fetchall()[0][0]
        print(f"{layer + '.' + name:<26} {dt.version():>7} {rows:>11} "
              f"{len(dt.file_uris()):>8} {len(dt.schema().fields):>8}")
    return 0


ALL_TABLES = [
    ("bronze", "raw_cve"), ("bronze", "raw_epss"), ("bronze", "raw_kev"),
    ("silver", "cve"), ("silver", "cve_cvss"), ("silver", "cve_products"), ("silver", "cve_cwe"),
    ("silver", "epss_daily"), ("silver", "kev"), ("silver", "dim_vendor"), ("silver", "dim_cwe"),
    ("silver", "quarantine"),
    ("gold", "patch_priority"), ("gold", "vendor_risk"), ("gold", "cve_trend_monthly"),
    ("gold", "epss_drift"),
    ("meta", "batch_registry"), ("meta", "quality_log"), ("meta", "lineage_log"),
    ("meta", "erasure_register"),
]


def cmd_silver(args: argparse.Namespace) -> int:
    from vulnwatch import silver

    t0 = time.perf_counter()
    results = silver.run(args.source, rebuild_first=getattr(args, "rebuild", False))
    for name, res in results.items():
        if name == "dims":
            for dim, rows, v in res:
                print(f"  silver.{dim:<12} {rows:>8} lignes (recalculée, version {v})")
            continue
        done = [r for r in res if r["status"] == "done"]
        blocked = [r for r in res if r["status"] == "blocked"]
        print(f"  silver ← raw_{name:<5} {len(done):>3} lot(s) traité(s), {len(blocked)} bloqué(s), "
              f"{sum(r.get('quarantined', 0) for r in res):>6} ligne(s) en quarantaine")
        for r in blocked:
            print(f"    LOT BLOQUÉ : {r['batch']} (voir meta.quality_log)")
    if not any(results.values()):
        print("  rien à faire : tous les lots bronze sont déjà traités")
    log.info("[silver] durée %.1f s", time.perf_counter() - t0)
    return 0


def cmd_gold(args: argparse.Namespace) -> int:
    from vulnwatch import gold

    t0 = time.perf_counter()
    results = gold.run(getattr(args, "which", "all"), rebuild_first=getattr(args, "rebuild", False))
    for table, parts, rows, v in results:
        print(f"  gold.{table:<18} {parts:>3} partition(s) recalculée(s), {rows:>9} lignes → version {v}")
    if not results:
        print("  gold à jour : aucune partition à recalculer")
    log.info("[gold] durée %.1f s", time.perf_counter() - t0)
    return 0


def cmd_catalog(args: argparse.Namespace) -> int:
    from vulnwatch.meta import catalog

    n_tables, n_cols, undocumented = catalog.run()
    print(f"  catalogue : {n_tables} tables, {n_cols} colonnes, {undocumented} colonne(s) non "
          f"documentée(s) → meta.catalog_tables, meta.catalog_columns, docs/catalogue.md")
    return 0


def cmd_analyses(args: argparse.Namespace) -> int:
    from vulnwatch import analysis

    t0 = time.perf_counter()
    done = analysis.run(only=args.only or None)
    for d in done:
        sc = d["scenario"]
        tag = "  [lakehouse]" if sc.lakehouse else ""
        print(f"  {sc.number}. {sc.question}{tag}")
    print(f"  → analyses/results/*.csv, *.svg et docs/analyses.md ({time.perf_counter() - t0:.0f} s)")
    return 0


DEMOS = {1: "01_schema_evolution", 2: "02_merge_time_travel", 3: "03_gdpr_erasure",
         4: "04_check_atomicity", 5: "05_history", 6: "06_optimize_zorder"}


def cmd_demo(args: argparse.Namespace) -> int:
    """Lance une démo (ou toutes, dans l'ordre sûr : la 3 en dernier, à cause du VACUUM)."""
    import runpy
    from pathlib import Path

    order = [1, 2, 4, 5, 6, 3] if args.number == 0 else [args.number]
    folder = Path(__file__).resolve().parents[2] / "demos"
    sys.path.insert(0, str(folder))
    for n in order:
        sys.argv = [f"{DEMOS[n]}.py"] + (args.extra or [])
        runpy.run_path(str(folder / f"{DEMOS[n]}.py"), run_name="__main__")
    return 0


def cmd_erase(args: argparse.Namespace) -> int:
    from vulnwatch.meta import erasure

    res = erasure.erase(args.name, reason=args.reason)
    print(f"  demande {res.request_id} : {sum(res.rows.values())} ligne(s) réécrite(s) dans "
          f"{len(res.rows)} table(s), {res.landing_files} fichier(s) d'atterrissage, "
          f"{res.cache_files} fichier(s) de cache supprimé(s)")
    if args.vacuum:
        print(f"  VACUUM : {erasure.vacuum(res)} fichier(s) supprimé(s) physiquement")
    else:
        print("  le nom reste lisible dans les anciennes versions : relancez avec --vacuum")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    """Pipeline complet en une commande :
    vérifications → atterrissage → bronze → silver → gold → catalogue."""
    if cmd_check(args) != 0:
        return 1
    args.source = "all"
    for step in (cmd_ingest, cmd_bronze, cmd_silver, cmd_gold, cmd_catalog):
        if step(args) != 0:
            return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pipeline.py", description="VulnWatch — CTI Lakehouse")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--skip-version-check", action="store_true",
                   help="ne pas bloquer si les versions diffèrent (déconseillé)")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("check", help="vérifie versions + SeaweedFS").set_defaults(func=cmd_check)

    def add_ingest_options(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--force", action="store_true", help="ré-atterrir même si déjà présent")
        sp.add_argument("--epss-days", type=int, default=None,
                        help="nombre de jours EPSS récents (défaut : config)")
        sp.add_argument("--epss-date", action="append", metavar="AAAA-MM-JJ",
                        help="jour EPSS précis (répétable ; remplace la liste par défaut)")
        sp.add_argument("--cve-day", default=None, metavar="AAAA-MM-JJ",
                        help="jour de la base CVE (défaut : le plus récent publié)")
        sp.add_argument("--cve-deltas", type=int, default=None,
                        help="nombre de deltas horaires à atterrir (défaut : config)")
        sp.add_argument("--cve-no-baseline", action="store_true",
                        help="n'atterrir que les deltas (pas la base complète de ~674 Mo)")

    ing = sub.add_parser("ingest", help="télécharge les sources vers la zone d'atterrissage")
    ing.add_argument("source", choices=["all", "cve", "epss", "kev"])
    add_ingest_options(ing)
    ing.set_defaults(func=cmd_ingest)

    st = sub.add_parser("landing-status", help="inventaire de la zone d'atterrissage")
    st.add_argument("source", nargs="?", choices=["cve", "epss", "kev"])
    st.set_defaults(func=cmd_landing_status)

    br = sub.add_parser("bronze", help="zone d'atterrissage → tables Delta bronze")
    br.add_argument("source", nargs="?", default="all", choices=["all", "cve", "epss", "kev"])
    br.add_argument("--force", action="store_true", help="réécrire les lots déjà présents")
    br.set_defaults(func=cmd_bronze)

    sv = sub.add_parser("silver", help="bronze → silver (lots nouveaux seulement)")
    sv.add_argument("source", nargs="?", default="all", choices=["all", "cve", "epss", "kev", "dims"])
    sv.add_argument("--rebuild", action="store_true",
                    help="tout retraiter (après un changement de règles qualité)")
    sv.set_defaults(func=cmd_silver)

    gd = sub.add_parser("gold", help="silver → gold (partitions nouvelles ou modifiées)")
    gd.add_argument("which", nargs="?", default="all", choices=["all", "priority", "trend", "drift"])
    gd.add_argument("--rebuild", action="store_true", help="tout recalculer depuis silver")
    gd.set_defaults(func=cmd_gold)

    dm = sub.add_parser("demo", help="démonstrations lakehouse (0 = toutes, la 3 en dernier)")
    dm.add_argument("number", type=int, choices=[0, 1, 2, 3, 4, 5, 6])
    dm.add_argument("extra", nargs="*", help="options passées à la démo (ex. --show-name)")
    dm.set_defaults(func=cmd_demo)

    er = sub.add_parser("erase", help="effacement RGPD d'un nom dans toutes les couches")
    er.add_argument("--name", required=True)
    er.add_argument("--reason", default="demande d'effacement (RGPD art. 17)")
    er.add_argument("--vacuum", action="store_true", help="supprimer aussi les anciennes versions")
    er.set_defaults(func=cmd_erase)

    sub.add_parser("catalog", help="génère le catalogue des tables").set_defaults(func=cmd_catalog)
    an = sub.add_parser("analyses", help="scénarios d'analyse sur la couche gold")
    an.add_argument("only", nargs="*", type=int, help="numéros de scénarios (défaut : tous)")
    an.set_defaults(func=cmd_analyses)
    sub.add_parser("tables", help="inventaire des tables Delta").set_defaults(func=cmd_tables)

    run = sub.add_parser("run", help="pipeline complet (une seule commande)")
    add_ingest_options(run)
    run.set_defaults(func=cmd_run)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    settings = get_settings()
    _setup_logging(settings.log_level)
    if args.command != "check" and not args.skip_version_check:
        try:
            versions.check(strict=True)
        except versions.VersionError as exc:
            log.error("%s", exc)
            return 2
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
