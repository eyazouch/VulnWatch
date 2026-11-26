# Démo 1 — Évolution de schéma (bronze.raw_epss)

_Exécutée le 26/11/2026 à 20:23 (`python demos/01_schema_evolution.py`)._

## Colonnes de la table, version par version (voyage dans le temps)

| version | lot ajouté | colonnes |
|---|---|---|
| 0 | epss_2021-06-01 | cve_id, epss, file_date, _source_file, _ingested_at, _batch_id |
| 1 | epss_2022-06-01 | cve_id, epss, file_date, _source_file, _ingested_at, _batch_id, percentile, model_version, score_date |

Colonnes apparues en version 1 : **percentile, model_version, score_date**.

## Ce que le journal Delta a enregistré pour la version 1

| opération | mode | lot | lignes ajoutées | fichiers ajoutés |
|---|---|---|---|---|
| WRITE | Append | epss_2022-06-01 | 177 195 | 1 |

Aucun fichier du lot 2021 n'a été réécrit : seule la définition du schéma a changé dans le journal. C'est ce qui rend l'évolution de schéma quasi gratuite.

## Lecture de la table actuelle : les lots anciens lisent la colonne à NULL

| lot | lignes | avec percentile | percentile NULL | modèle |
|---|---|---|---|---|
| epss_2021-06-01 | 67 159 | 0 | 67 159 | NULL |
| epss_2022-06-01 | 177 195 | 177 195 | 0 | v2022.01.01 |
| epss_2026-11-26 | 413 377 | 413 377 | 0 | v2026.06.15 |

## Pourquoi NULL et pas 0 ?

| calcul sur les lots 2021 + 2022 | valeur |
|---|---|
| percentile moyen avec NULL (valeur inconnue exclue) | 0.5399 |
| percentile moyen si l'on avait mis 0 | 0.3915 |
| lignes qui seraient « au percentile 0 » | 67 159 |

Le percentile n'existait pas en 2021 : la valeur est INCONNUE, pas nulle. Avec 0, les 67 159 failles de 2021 seraient déclarées « les moins risquées de toutes » et la moyenne serait faussée. NULL est exclu des moyennes et se repère (IS NULL) : c'est le choix juste.

## Deuxième évolution réelle : CVSS v4 dans les fiches CVE

| année | CVE publiées | % avec CVSS v4 |
|---|---|---|
| 2023 | 28 847 | 0.2 |
| 2024 | 39 924 | 9 |
| 2025 | 48 150 | 25.8 |
| 2026 | 104 824 | 32.1 |

Le bloc cvssV4_0 apparaît dans les fiches à partir de 2023 et progresse chaque année. Les fiches sans CVSS v4 lisent has_cvss_v4 = false et gardent leur score v3.1.

## Conclusion

La table a accepté de nouvelles colonnes sans casser les lots existants ni les réécrire (version 0 → 1). Les lots antérieurs lisent ces colonnes à NULL, qui signifie « inconnu » ; 0 aurait été une fausse information.
