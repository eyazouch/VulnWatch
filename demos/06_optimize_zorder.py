"""Démo 6 — Optimisation : compaction et Z-order, mesurées avant et après.

A. Compaction : les tables meta reçoivent une petite écriture par lot, donc beaucoup de
   petits fichiers. OPTIMIZE les regroupe.
B. Z-order de silver.epss_daily sur cve_id : la question « historique EPSS d'une faille sur
   tous les jours » lit des fichiers où les cve_id sont mélangés. Triés par cve_id, chaque
   fichier n'a plus qu'à lire les groupes de lignes qui peuvent contenir la faille.
"""

import statistics
import time

import pyarrow as pa
from _common import Report, con, lake
from deltalake import WriterProperties

r = Report("06_optimize_zorder", "Démo 6 — Compaction et Z-order")
db = con()
# Mêmes réglages qu'une écriture normale, plus des groupes de lignes plus petits
# (sinon des réglages personnalisés désactiveraient la compression).
WRITER = WriterProperties(compression="ZSTD", max_row_group_size=50_000)


def bench(sql: str, runs: int = 7) -> float:
    db.execute(sql).fetchall()                        # premier passage : chauffe des caches
    times = []
    for _ in range(runs):
        t0 = time.perf_counter()
        db.execute(sql).fetchall()
        times.append(time.perf_counter() - t0)
    return statistics.median(times)


def files(uri: str) -> tuple[int, float]:
    dt = lake.open_table(uri)
    sizes = pa.table(dt.get_add_actions(flatten=True)).column("size_bytes").to_pylist()
    return len(sizes), sum(sizes) / 1e6


# --------------------------------------------------------------------------- A
candidates = {n: files(lake.table_uri("meta", n))[0] for n in ("lineage_log", "quality_log", "batch_registry")
              if lake.open_table(lake.table_uri("meta", n)) is not None}
meta_name = max(candidates, key=candidates.get)
r.step(f"A. Compaction de meta.{meta_name} (la table meta qui a le plus de fichiers)")
uri = lake.table_uri("meta", meta_name)
q = f"SELECT count(*), count(DISTINCT run_id) FROM delta_scan('{uri}')"
a_files0, a_mb0 = files(uri)
a_t0 = bench(q)
m = lake.open_table(uri).optimize.compact()
lake.forget(uri)
a_files1, a_mb1 = files(uri)
a_t1 = bench(q)
r.table(["", "fichiers", "taille (Mo)", "requête (médiane de 7)"], [
    ("avant", a_files0, round(a_mb0, 3), f"{a_t0 * 1000:.0f} ms"),
    ("après", a_files1, round(a_mb1, 3), f"{a_t1 * 1000:.0f} ms")])
r.say(f"OPTIMIZE : {m.get('numFilesRemoved')} fichiers retirés, {m.get('numFilesAdded')} ajouté(s) ; "
      f"requête ×{a_t0 / a_t1:.1f}. Chaque fichier coûte au moins une requête HTTP vers SeaweedFS : "
      f"moins de fichiers, moins d'allers-retours.")

# --------------------------------------------------------------------------- B
r.step("B. Z-order de silver.epss_daily sur cve_id")
uri = lake.table_uri("silver", "epss_daily")
CVE = "CVE-2024-3400"
q = f"""SELECT score_date, epss, percentile FROM delta_scan('{uri}')
        WHERE cve_id = '{CVE}' ORDER BY score_date"""
b_files0, b_mb0 = files(uri)
b_t0 = bench(q)
hist = db.execute(q).fetchall()
r.say(f"Question : historique EPSS de {CVE} (Palo Alto Networks, exploitée) : {len(hist)} jours "
      f"parmi les {db.execute(f'SELECT count(*) FROM delta_scan({chr(39)}{uri}{chr(39)})').fetchall()[0][0]:,} "
      f"lignes de la table.".replace(",", " "))
t_opt = time.perf_counter()
m = lake.open_table(uri).optimize.z_order(["cve_id"], writer_properties=WRITER)
t_opt = time.perf_counter() - t_opt
lake.forget(uri)
b_files1, b_mb1 = files(uri)
b_t1 = bench(q)
assert db.execute(q).fetchall() == hist, "le résultat doit être identique après Z-order"
r.table(["", "fichiers", "taille (Mo)", "requête (médiane de 7)"], [
    ("avant", b_files0, round(b_mb0, 1), f"{b_t0 * 1000:.0f} ms"),
    ("après Z-order", b_files1, round(b_mb1, 1), f"{b_t1 * 1000:.0f} ms")])
r.say(f"Gain : **×{b_t0 / b_t1:.1f}** sur le temps de requête, résultat identique ({len(hist)} lignes). "
      f"Z-order : {t_opt:.0f} s, {m.get('numFilesRemoved')} fichiers réécrits.")
r.say("Pourquoi : chaque fichier Parquet garde le minimum et le maximum de cve_id par groupe de "
      "lignes. Avant, les cve_id étaient mélangés : chaque groupe couvrait toute la plage et "
      "devait être lu. Après le tri, DuckDB saute les groupes qui ne peuvent pas contenir la faille.")
r.say("Limite : la table est partitionnée par jour, donc la requête ouvre quand même un fichier "
      "par jour (39). Une partie du temps est cet aller-retour réseau, que le Z-order ne réduit pas.")
r.say("Coût : le Z-order réécrit toutes les données (une nouvelle version). Les anciens fichiers "
      "restent pour le voyage dans le temps jusqu'au prochain VACUUM.")

r.conclude(f"Compaction : {a_files0} → {a_files1} fichier(s) pour meta.{meta_name}, requête "
           f"×{a_t0 / a_t1:.1f}. Z-order : requête ciblée ×{b_t0 / b_t1:.1f} plus rapide sur "
           f"14 millions de lignes. Les deux opérations sont des transactions Delta, visibles dans "
           f"l'historique.")
