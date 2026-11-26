"""Démo 5 — Historique : le journal de transactions d'une table Delta.

Chaque écriture crée une version (un fichier JSON dans _delta_log/) qui décrit :
l'opération, ses paramètres, ses métriques et nos métadonnées (lot, source, run).
"""

import json
from datetime import datetime

from _common import Report, con, lake

r = Report("05_history", "Démo 5 — Historique des transactions (silver.cve et bronze.raw_epss)")
db = con()

r.step("silver.cve : toutes les versions")
uri = lake.table_uri("silver", "cve")
hist = sorted(lake.open_table(uri).history(), key=lambda e: e["version"])
def when(e) -> str:
    """Le journal stocke l'horodatage en millisecondes depuis 1970."""
    return datetime.fromtimestamp(e["timestamp"] / 1000).strftime("%d/%m %H:%M:%S")


rows = []
for e in hist:
    m = e.get("operationMetrics", {})
    rows.append((e["version"], when(e),
                 e["operation"], e.get("vulnwatch.batch_id") or e.get("vulnwatch.erasure_request") or "",
                 m.get("num_target_rows_inserted", m.get("num_added_rows")),
                 m.get("num_target_rows_updated"), m.get("execution_time_ms")))
r.table(["version", "date", "opération", "lot / demande", "insérées", "mises à jour", "durée (ms)"], rows)
r.say("Version 0 : la base du jour, insérée en une transaction. Versions suivantes : un MERGE "
      "par delta horaire (nouvelles fiches insérées, fiches corrigées mises à jour). "
      "Un MERGE dont la colonne « lot / demande » porte un numéro de demande est un effacement "
      "RGPD (démo 3), suivi de VACUUM START / VACUUM END. « SET TBLPROPERTIES » correspond au "
      "réglage des points de reprise (checkpoint), « ADD CONSTRAINT » à une contrainte CHECK.")

r.step("Le détail d'une version, tel qu'il est écrit dans _delta_log/")
# le dernier MERGE issu d'un lot (pas celui d'un effacement RGPD, qui n'a pas de lot source)
merge = next(e for e in reversed(hist) if e["operation"] == "MERGE" and e.get("vulnwatch.batch_id"))
detail = {k: merge[k] for k in ("version", "operation", "operationParameters", "operationMetrics")
          if k in merge}
detail.update({k: v for k, v in merge.items() if k.startswith("vulnwatch.")})
r.code(json.dumps(detail, indent=2, ensure_ascii=False, default=str)[:2500])

r.step("Qui a produit cette version ? (journal de lignage)")
lin = lake.table_uri("meta", "lineage_log")
table_id = lake.open_table(uri).metadata().id
rows = db.execute(f"""
    SELECT source, source_version, target_version, batch_id, rows, run_id
    FROM delta_scan('{lin}')
    WHERE target_table = 'silver.cve' AND target_version = {merge['version']}
      AND target_table_id = '{table_id}'""").fetchall()
r.table(["source", "version source", "version cible", "lot", "lignes", "lancement"], rows)
r.say(f"Le lignage est filtré sur l'identifiant unique de la table (`{table_id[:8]}…`) : après "
      f"un retraitement complet (silver --rebuild), la table recréée repart de la version 0 et "
      f"un simple numéro de version deviendrait ambigu.")

r.step("bronze.raw_epss : un lot = une version")
uri2 = lake.table_uri("bronze", "raw_epss")
hist2 = sorted(lake.open_table(uri2).history(), key=lambda e: e["version"])
r.table(["version", "opération", "mode", "lot", "lignes ajoutées"], [
    (e["version"], e["operation"], e.get("operationParameters", {}).get("mode"),
     e.get("vulnwatch.batch_id"), e.get("operationMetrics", {}).get("num_added_rows"))
    for e in hist2[:6]] + [("…", "", "", "", "")] + [
    (e["version"], e["operation"], e.get("operationParameters", {}).get("mode"),
     e.get("vulnwatch.batch_id"), e.get("operationMetrics", {}).get("num_added_rows"))
    for e in hist2[-2:]])

r.conclude("Le journal Delta répond à « qui a écrit quoi, quand, comment et combien ». Chaque "
           "version porte nos métadonnées (lot, source, identifiant de lancement), et le journal "
           "de lignage relie chaque version à la version source qui l'a produite.")
