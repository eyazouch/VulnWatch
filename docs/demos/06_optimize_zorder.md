# Démo 6 — Compaction et Z-order

_Exécutée le 26/11/2026 à 20:29 (`python demos/06_optimize_zorder.py`)._

## A. Compaction de meta.quality_log (la table meta qui a le plus de fichiers)

|  | fichiers | taille (Mo) | requête (médiane de 7) |
|---|---|---|---|
| avant | 98 | 0.366 | 79 ms |
| après | 1 | 0.006 | 38 ms |

OPTIMIZE : 98 fichiers retirés, 1 ajouté(s) ; requête ×2.1. Chaque fichier coûte au moins une requête HTTP vers SeaweedFS : moins de fichiers, moins d'allers-retours.

## B. Z-order de silver.epss_daily sur cve_id

Question : historique EPSS de CVE-2024-3400 (Palo Alto Networks  exploitée) : 37 jours parmi les 14 315 541 lignes de la table.

|  | fichiers | taille (Mo) | requête (médiane de 7) |
|---|---|---|---|
| avant | 39 | 307 | 166 ms |
| après Z-order | 39 | 289.6 | 88 ms |

Gain : **×1.9** sur le temps de requête, résultat identique (37 lignes). Z-order : 5 s, 39 fichiers réécrits.

Pourquoi : chaque fichier Parquet garde le minimum et le maximum de cve_id par groupe de lignes. Avant, les cve_id étaient mélangés : chaque groupe couvrait toute la plage et devait être lu. Après le tri, DuckDB saute les groupes qui ne peuvent pas contenir la faille.

Limite : la table est partitionnée par jour, donc la requête ouvre quand même un fichier par jour (39). Une partie du temps est cet aller-retour réseau, que le Z-order ne réduit pas.

Coût : le Z-order réécrit toutes les données (une nouvelle version). Les anciens fichiers restent pour le voyage dans le temps jusqu'au prochain VACUUM.

## Conclusion

Compaction : 98 → 1 fichier(s) pour meta.quality_log, requête ×2.1. Z-order : requête ciblée ×1.9 plus rapide sur 14 millions de lignes. Les deux opérations sont des transactions Delta, visibles dans l'historique.
