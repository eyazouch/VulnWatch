# Démo 2 — Correction par MERGE et audit (silver.cve)

_Exécutée le 26/11/2026 à 20:25 (`python demos/02_merge_time_travel.py`)._

## Version de silver.cve avant le lot de corrections

silver.cve est en version **9**.

## Arrivée du dernier lot de corrections : atterrissage → bronze → silver

Atterrissage : 0 nouveau delta (aucun : déjà présent).

Bronze : 0 lot(s) écrit(s) dans bronze.raw_cve .

Aucun delta nouveau depuis le dernier passage : on audite tous les deltas déjà appliqués, en comparant la version 0 (base du jour) à la version 9.

## Indicateurs avant (version 0) / après (version 9), par voyage dans le temps

| version | CVE | rejetées | critiques | avec CVSS v4 | CVSS moyen |
|---|---|---|---|---|---|
| avant | 226 480 | 5 201 | 21 477 | 49 516 | 6.8415 |
| après | 226 963 | 5 202 | 21 507 | 49 727 | 6.8415 |

## Ce que les corrections ont changé (même CVE, deux versions)

| champ modifié | fiches |
|---|---|
| credits_count | 4 |
| title | 3 |
| description | 3 |
| cvss_score | 1 |
| cvss_severity | 1 |

389 fiche(s) corrigée(s) sans changement sur ces champs : la correction porte sur des parties de la fiche que silver.cve ne résume pas (références, versions de produits, enrichissements CISA-ADP…). Elles restent visibles dans bronze.raw_cve (JSON complet).

| CVE | champs modifiés | score avant | score après | état avant | état après |
|---|---|---|---|---|---|
| CVE-2026-136641 | cvss_score, cvss_severity | 6.8 | 3.7 | PUBLISHED | PUBLISHED |
| CVE-2026-129402 | title, description, credits_count | 9.2 | 9.2 | PUBLISHED | PUBLISHED |
| CVE-2026-115296 | title, description | 6.5 | 6.5 | PUBLISHED | PUBLISHED |
| CVE-2026-118076 | title, description | 8.8 | 8.8 | PUBLISHED | PUBLISHED |
| CVE-2026-124284 | credits_count | 9.8 | 9.8 | PUBLISHED | PUBLISHED |
| CVE-2026-129411 | credits_count | 9.2 | 9.2 | PUBLISHED | PUBLISHED |
| CVE-2026-136831 | credits_count | 5.3 | 5.3 | PUBLISHED | PUBLISHED |

Entre les deux versions : **483** CVE nouvelles, **396** fiches corrigées.

## Les opérations MERGE correspondantes dans le journal de la table

| version | opération | lot | insérées | mises à jour | lignes copiées |
|---|---|---|---|---|---|
| 1 | MERGE | cve_delta_2026-11-26_0800Z | 112 | 125 | 226 355 |
| 2 | MERGE | cve_delta_2026-11-26_0900Z | 8 | 38 | 226 554 |
| 3 | MERGE | cve_delta_2026-11-26_1000Z | 15 | 4 | 226 596 |
| 4 | MERGE | cve_delta_2026-11-26_1100Z | 24 | 4 | 226 611 |
| 5 | MERGE | cve_delta_2026-11-26_1200Z | 37 | 45 | 226 594 |
| 6 | MERGE | cve_delta_2026-11-26_1400Z | 98 | 83 | 226 593 |
| 7 | MERGE | cve_delta_2026-11-26_1500Z | 37 | 43 | 226 731 |
| 8 | MERGE | cve_delta_2026-11-26_1600Z | 136 | 25 | 226 786 |
| 9 | MERGE | cve_delta_2026-11-26_1800Z | 16 | 53 | 226 894 |

« lignes copiées » : delta-rs réécrit le fichier qui contient les lignes modifiées ; les autres lignes de ce fichier sont recopiées telles quelles (copy-on-write).

## Conclusion

Le lot de corrections est passé par bronze puis silver (MERGE). Les deux états restent lisibles : version 0 (avant) et version 9 (après). On peut donc prouver, fiche par fiche, ce qui a changé et quand.
