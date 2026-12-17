# Démo 2 — Correction par MERGE et audit (silver.cve)

_Exécutée le 14/12/2026 à 16:32 (`python demos/02_merge_time_travel.py`)._

## Version de silver.cve avant le lot de corrections

silver.cve est en version **44**.

## Arrivée du dernier lot de corrections : atterrissage → bronze → silver

Atterrissage : 0 nouveau delta (aucun : déjà présent).

Bronze : 0 lot(s) écrit(s) dans bronze.raw_cve .

Aucun delta nouveau depuis le dernier passage. Les versions 0 à 9 ne sont plus lisibles : leurs fichiers ont été supprimés physiquement par un VACUUM (voir la démo 3). On compare donc la plus ancienne version encore lisible, la version 10, à la version 44.

## Indicateurs avant (version 10) / après (version 44), par voyage dans le temps

| version | CVE | rejetées | critiques | avec CVSS v4 | CVSS moyen |
|---|---|---|---|---|---|
| avant | 226 963 | 5 202 | 21 507 | 49 727 | 6.8415 |
| après | 240 111 | 5 497 | 22 430 | 54 161 | 6.8431 |

## Ce que les corrections ont changé (même CVE, deux versions)

| champ modifié | fiches |
|---|---|
| description | 253 |
| cvss_score | 252 |
| cvss_severity | 235 |
| cvss_version | 206 |
| title | 115 |
| credits_count | 73 |
| cwe_ids | 46 |
| vendor_count | 40 |
| state | 23 |

7449 fiche(s) corrigée(s) sans changement sur ces champs : la correction porte sur des parties de la fiche que silver.cve ne résume pas (références, versions de produits, enrichissements CISA-ADP…). Elles restent visibles dans bronze.raw_cve (JSON complet).

| CVE | champs modifiés | score avant | score après | état avant | état après |
|---|---|---|---|---|---|
| CVE-2016-20037 | state, cvss_score, cvss_version, cvss_severity, title, description, cwe_ids, vendor_count, credits_count | 8.6 | NULL | PUBLISHED | REJECTED |
| CVE-2026-109955 | state, cvss_score, cvss_version, cvss_severity, title, description, cwe_ids, vendor_count, credits_count | 6.9 | NULL | PUBLISHED | REJECTED |
| CVE-2026-123146 | state, cvss_score, cvss_version, cvss_severity, title, description, cwe_ids, vendor_count, credits_count | NULL | 9.9 | REJECTED | PUBLISHED |
| CVE-2026-127925 | state, cvss_score, cvss_version, cvss_severity, title, description, cwe_ids, vendor_count, credits_count | NULL | 9.9 | REJECTED | PUBLISHED |
| CVE-2026-132151 | state, cvss_score, cvss_version, cvss_severity, title, description, cwe_ids, vendor_count, credits_count | NULL | 9.9 | REJECTED | PUBLISHED |
| CVE-2026-135952 | state, cvss_score, cvss_version, cvss_severity, title, description, cwe_ids, vendor_count, credits_count | 6.5 | NULL | PUBLISHED | REJECTED |
| CVE-2026-6991 | state, cvss_score, cvss_version, cvss_severity, title, description, cwe_ids, vendor_count, credits_count | 5.3 | NULL | PUBLISHED | REJECTED |
| CVE-2026-128884 | state, cvss_score, cvss_version, cvss_severity, title, description, cwe_ids, vendor_count | NULL | 9.9 | REJECTED | PUBLISHED |

Entre les deux versions : **13148** CVE nouvelles, **7968** fiches corrigées.

## Les opérations MERGE correspondantes dans le journal de la table

| version | opération | lot | insérées | mises à jour | lignes copiées |
|---|---|---|---|---|---|
| 13 | MERGE | cve_delta_2026-11-26_1900Z | 14 | 3 | 226 960 |
| 14 | MERGE | cve_baseline_2026-12-02 | 3 037 | 3 271 | 223 706 |
| 15 | MERGE | cve_delta_2026-12-02_1700Z | 587 | 318 | 229 696 |
| 16 | MERGE | cve_delta_2026-12-02_1800Z | 58 | 99 | 230 502 |
| 17 | MERGE | cve_delta_2026-12-02_1900Z | 32 | 65 | 230 594 |
| 18 | MERGE | cve_baseline_2026-12-05 | 2 042 | 2 124 | 228 567 |
| 19 | MERGE | cve_delta_2026-12-05_1700Z | 530 | 175 | 232 558 |
| 20 | MERGE | cve_delta_2026-12-05_1800Z | 1 | 39 | 233 224 |
| 21 | MERGE | cve_delta_2026-12-05_1900Z | 1 | 60 | 233 204 |
| 22 | MERGE | cve_baseline_2026-12-06 | 10 | 13 | 233 252 |
| 23 | MERGE | cve_delta_2026-12-06_1600Z | 63 | 302 | 232 973 |
| 24 | MERGE | cve_delta_2026-12-06_1700Z | 0 | 73 | 233 265 |
| 25 | MERGE | cve_delta_2026-12-06_1800Z | 0 | 2 | 233 336 |
| 26 | MERGE | cve_baseline_2026-12-07 | 126 | 227 | 233 111 |
| 27 | MERGE | cve_delta_2026-12-07_1600Z | 639 | 170 | 233 294 |
| 28 | MERGE | cve_delta_2026-12-07_1700Z | 17 | 195 | 233 908 |
| 29 | MERGE | cve_delta_2026-12-07_1800Z | 31 | 65 | 234 055 |
| 30 | MERGE | cve_baseline_2026-12-08 | 147 | 275 | 233 876 |
| 31 | MERGE | cve_delta_2026-12-08_1600Z | 652 | 1 204 | 233 094 |
| 32 | MERGE | cve_delta_2026-12-08_1700Z | 29 | 41 | 234 909 |
| 33 | MERGE | cve_delta_2026-12-08_1800Z | 1 416 | 159 | 234 820 |
| 34 | MERGE | cve_baseline_2026-12-13 | 3 269 | 6 937 | 229 458 |
| 35 | MERGE | cve_delta_2026-12-13_1100Z | 84 | 7 | 239 657 |
| 36 | MERGE | cve_delta_2026-12-13_1200Z | 5 | 2 | 239 746 |
| 37 | MERGE | cve_delta_2026-12-13_1300Z | 3 | 0 | 0 |
| 38 | MERGE | cve_baseline_2026-12-14 | 83 | 39 | 239 714 |
| 39 | MERGE | cve_delta_2026-12-14_0700Z | 55 | 11 | 239 825 |
| 40 | MERGE | cve_delta_2026-12-14_0800Z | 7 | 0 | 0 |
| 41 | MERGE | cve_delta_2026-12-14_0900Z | 7 | 1 | 239 890 |
| 42 | MERGE | cve_delta_2026-12-14_1300Z | 116 | 239 | 239 659 |
| 43 | MERGE | cve_delta_2026-12-14_1400Z | 16 | 59 | 239 955 |
| 44 | MERGE | cve_delta_2026-12-14_1500Z | 71 | 51 | 239 979 |

« lignes copiées » : delta-rs réécrit le fichier qui contient les lignes modifiées ; les autres lignes de ce fichier sont recopiées telles quelles (copy-on-write).

## Conclusion

Le lot de corrections est passé par bronze puis silver (MERGE). Les deux états restent lisibles : version 10 (avant) et version 44 (après). On peut donc prouver, fiche par fiche, ce qui a changé et quand.
