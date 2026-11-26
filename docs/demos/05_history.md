# Démo 5 — Historique des transactions (silver.cve et bronze.raw_epss)

_Exécutée le 26/11/2026 à 20:32 (`python demos/05_history.py`)._

## silver.cve : toutes les versions

| version | date | opération | lot / demande | insérées | mises à jour | durée (ms) |
|---|---|---|---|---|---|---|
| 0 | 26/11 18:45:05 | WRITE | cve_baseline_2026-11-26 | 226 480 | NULL | 1 701 |
| 1 | 26/11 18:45:07 | MERGE | cve_delta_2026-11-26_0800Z | 112 | 125 | 1 180 |
| 2 | 26/11 18:45:10 | MERGE | cve_delta_2026-11-26_0900Z | 8 | 38 | 1 579 |
| 3 | 26/11 18:45:14 | MERGE | cve_delta_2026-11-26_1000Z | 15 | 4 | 2 492 |
| 4 | 26/11 18:45:18 | MERGE | cve_delta_2026-11-26_1100Z | 24 | 4 | 2 199 |
| 5 | 26/11 18:45:22 | MERGE | cve_delta_2026-11-26_1200Z | 37 | 45 | 2 117 |
| 6 | 26/11 18:45:34 | MERGE | cve_delta_2026-11-26_1400Z | 98 | 83 | 9 140 |
| 7 | 26/11 18:45:38 | MERGE | cve_delta_2026-11-26_1500Z | 37 | 43 | 2 421 |
| 8 | 26/11 18:45:45 | MERGE | cve_delta_2026-11-26_1600Z | 136 | 25 | 4 519 |
| 9 | 26/11 20:25:15 | MERGE | cve_delta_2026-11-26_1800Z | 16 | 53 | 1 713 |
| 10 | 26/11 20:30:02 | MERGE | 5349f7481d33 | 0 | 3 | 2 566 |
| 11 | 26/11 20:30:42 | VACUUM START |  | NULL | NULL | NULL |
| 12 | 26/11 20:30:42 | VACUUM END |  | NULL | NULL | NULL |

Version 0 : la base du jour, insérée en une transaction. Versions suivantes : un MERGE par delta horaire (nouvelles fiches insérées, fiches corrigées mises à jour). Un MERGE dont la colonne « lot / demande » porte un numéro de demande est un effacement RGPD (démo 3), suivi de VACUUM START / VACUUM END. « SET TBLPROPERTIES » correspond au réglage des points de reprise (checkpoint), « ADD CONSTRAINT » à une contrainte CHECK.

## Le détail d'une version, tel qu'il est écrit dans _delta_log/

```
{
  "version": 9,
  "operation": "MERGE",
  "operationParameters": {
    "mergePredicate": "t.cve_id = s.cve_id",
    "notMatchedPredicates": "[{\"actionType\":\"insert\"}]",
    "matchedPredicates": "[{\"actionType\":\"update\",\"predicate\":\"t.date_updated <= s.date_updated OR t.date_updated IS NULL\"}]",
    "notMatchedBySourcePredicates": "[]"
  },
  "operationMetrics": {
    "num_source_rows": 69,
    "num_target_rows_inserted": 16,
    "num_target_rows_updated": 53,
    "num_target_rows_deleted": 0,
    "num_target_rows_copied": 226894,
    "num_output_rows": 226963,
    "num_target_files_scanned": 0,
    "num_target_files_skipped_during_scan": 1,
    "num_target_files_added": 1,
    "num_target_files_removed": 1,
    "execution_time_ms": 1713,
    "scan_time_ms": 1141,
    "rewrite_time_ms": 545
  },
  "vulnwatch.run_id": "2b8040dab948",
  "vulnwatch.source": "bronze.raw_cve@v10",
  "vulnwatch.batch_id": "cve_delta_2026-11-26_1800Z"
}
```

## Qui a produit cette version ? (journal de lignage)

| source | version source | version cible | lot | lignes | lancement |
|---|---|---|---|---|---|
| bronze.raw_cve | 10 | 9 | cve_delta_2026-11-26_1800Z | 69 | 2b8040dab948 |

Le lignage est filtré sur l'identifiant unique de la table (`2400d6ad…`) : après un retraitement complet (silver --rebuild), la table recréée repart de la version 0 et un simple numéro de version deviendrait ambigu.

## bronze.raw_epss : un lot = une version

| version | opération | mode | lot | lignes ajoutées |
|---|---|---|---|---|
| 0 | WRITE | Append | epss_2021-06-01 | 67 159 |
| 1 | WRITE | Append | epss_2022-06-01 | 177 195 |
| 2 | WRITE | Append | epss_2025-03-14 | 281 955 |
| 3 | WRITE | Append | epss_2025-03-15 | 282 043 |
| 4 | WRITE | Append | epss_2025-03-16 | 282 081 |
| 5 | WRITE | Append | epss_2025-03-17 | 270 564 |
| … |  |  |  |  |
| 38 | WRITE | Append | epss_2026-11-26 | 413 377 |
| 39 | SET TBLPROPERTIES | NULL | NULL | NULL |

## Conclusion

Le journal Delta répond à « qui a écrit quoi, quand, comment et combien ». Chaque version porte nos métadonnées (lot, source, identifiant de lancement), et le journal de lignage relie chaque version à la version source qui l'a produite.
