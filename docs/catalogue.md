# Catalogue des tables VulnWatch

_Généré automatiquement le 26/11/2026 à 19:46 UTC par `python pipeline.py catalog`, à partir des tables Delta (schéma, journal, statistiques) et du dictionnaire `config/catalog.toml`. Ne pas modifier à la main._

| table | description | grain | partition | version | lignes | fichiers | Mo | amont |
|---|---|---|---|---|---|---|---|---|
| `bronze.raw_cve` | Fiches CVE brutes (CVE List V5) : métadonnées extraites + fiche JSON complète. Un lot = la base du jour ou un delta horaire. | une fiche CVE par lot (une même CVE peut figurer dans plusieurs lots) | _batch_id | 15 | 232 669 | 15 | 254.06 | landing/cve |
| `bronze.raw_epss` | Scores EPSS bruts, un fichier par jour. Montre l'évolution de schéma (percentile ajouté en 2022). | une CVE par jour | _batch_id | 39 | 14 315 541 | 39 | 161.25 | landing/epss |
| `bronze.raw_kev` | Catalogue CISA KEV brut, un instantané par jour. | une vulnérabilité exploitée par instantané | _batch_id | 1 | 1 805 | 1 | 0.29 | landing/kev |
| `silver.cve` | Une ligne par CVE (publiée depuis 2023), version la plus récente (MERGE). Score CVSS retenu, CWE, crédits, colonnes dérivées. | une CVE | — | 13 | 226 977 | 1 | 73.05 | bronze.raw_cve |
| `silver.cve_cvss` | Toutes les mesures CVSS d'une CVE (v2 à v4), de l'émetteur (cna) ou de tiers (CISA-ADP, Red Hat…). | une CVE × un fournisseur × une version CVSS | — | 10 | 275 035 | 1 | 5.36 | bronze.raw_cve |
| `silver.cve_products` | Produits touchés déclarés dans la fiche CVE. | une CVE × un éditeur × un produit | — | 10 | 397 718 | 1 | 11.59 | bronze.raw_cve |
| `silver.cve_cwe` | Types de faiblesse (CWE) d'une CVE. | une CVE × une CWE | — | 10 | 178 164 | 1 | 3.53 | bronze.raw_cve |
| `silver.epss_daily` | Score EPSS quotidien nettoyé, partitionné par jour. | une CVE par jour | score_date | 39 | 14 315 541 | 39 | 289.55 | bronze.raw_epss |
| `silver.kev` | Catalogue CISA KEV nettoyé (MERGE sur cve_id). | une CVE exploitée | — | 1 | 1 805 | 1 | 0.35 | bronze.raw_kev |
| `silver.dim_vendor` | Dimension de référence des éditeurs : orthographes regroupées par clé normalisée. | un éditeur | — | 1 | 23 171 | 1 | 1.23 | silver.cve_products, silver.kev |
| `silver.dim_cwe` | Dimension de référence des types de faiblesse (CWE) avec leur libellé. | une CWE | — | 1 | 767 | 1 | 0.03 | silver.cve_cwe, silver.kev |
| `silver.quarantine` | Lignes rejetées par les règles qualité, avec la règle violée et la ligne complète. | une ligne rejetée × une règle | source_table | 0 | 20 | 1 | 0.0 | — |
| `gold.patch_priority` | Classement quotidien des correctifs : score CVSS × EPSS × KEV, niveaux P1 à P4. Seule source des analyses « quoi corriger ». | une CVE publiée × un jour | snapshot_date | 4 | 6 946 827 | 37 | 422.24 | silver.cve, silver.cve_products, silver.dim_vendor, silver.epss_daily, silver.kev |
| `gold.vendor_risk` | Risque cumulé par éditeur et par jour. | un éditeur × un jour | snapshot_date | 3 | 753 355 | 37 | 34.18 | gold.patch_priority, silver.cve_products, silver.dim_vendor, silver.kev |
| `gold.cve_trend_monthly` | Tendance mensuelle des publications de CVE. | un mois de publication | published_month | 2 | 47 | 47 | 0.19 | silver.cve, silver.kev |
| `gold.epss_drift` | CVE dont l'EPSS a fortement varié (1 jour ou 7 jours) ; signale les changements de modèle. | une CVE × un jour (seulement les variations significatives) | snapshot_date | 3 | 95 779 | 35 | 5.13 | silver.cve, silver.epss_daily, silver.kev |
| `meta.batch_registry` | Registre des lots traités (bronze → silver) : base du traitement incrémental et de l'idempotence. | un lot × une étape | — | 102 | 52 | 52 | 0.17 | — |
| `meta.quality_log` | Journal qualité : chaque règle évaluée sur chaque lot, taux de rejet, décision. | un lot × une règle | — | 100 | 367 | 2 | 0.01 | — |
| `meta.lineage_log` | Journal de lignage : quelle version de quelle source a produit quelle version de quelle table. | une écriture × une source | — | 190 | 328 | 54 | 0.25 | — |
| `meta.erasure_register` | Registre des effacements RGPD (empreinte du nom, jamais le nom), un événement par ligne. | une demande × une étape (erased, vacuumed) | — | 1 | 2 | 2 | 0.01 | — |

**Colonnes non documentées : 0**

## `bronze.raw_cve`

Fiches CVE brutes (CVE List V5) : métadonnées extraites + fiche JSON complète. Un lot = la base du jour ou un delta horaire.

_créée le 26/11/2026 17:24 · version 15 (WRITE, 26/11 19:35)_

| # | colonne | type | NULL % | description |
|---|---|---|---|---|
| 1 | `cve_id` | string | 0 | Identifiant CVE (CVE-AAAA-NNNN), clé métier |
| 2 | `state` | string | 0 | État de la fiche : PUBLISHED ou REJECTED |
| 3 | `data_type` | string | 0 | Type de document (CVE_RECORD) |
| 4 | `data_version` | string | 0 | Version du format de fiche (5.0, 5.1, 5.2) |
| 5 | `assigner_org_id` | string | 0 | Identifiant de l'organisme qui a attribué le numéro (CNA) |
| 6 | `assigner_short_name` | string | 0 | Nom court du CNA (mitre, redhat, wordfence…) |
| 7 | `date_reserved` | timestamp | 0 | Date de réservation du numéro (UTC) |
| 8 | `date_published` | timestamp | 1.74 | Date de publication (UTC) |
| 9 | `date_updated` | timestamp | 0 | Date de dernière mise à jour de la fiche (UTC) ; pilote le MERGE |
| 10 | `date_rejected` | timestamp | 97.76 | Date de rejet (fiches REJECTED) |
| 11 | `record_json` | string | 0 | Fiche CVE complète, telle que publiée (JSON) ; réécrite en cas d'effacement RGPD |
| 12 | `_source_file` | string | 0 | Fichier de la zone d'atterrissage dont provient la ligne |
| 13 | `_ingested_at` | timestamp | 0 | Date d'ingestion en bronze (UTC) |
| 14 | `_batch_id` 🔑 partition | string | — | Lot d'origine (= unité atterrie) ; colonne de partition |

## `bronze.raw_epss`

Scores EPSS bruts, un fichier par jour. Montre l'évolution de schéma (percentile ajouté en 2022).

_créée le 26/11/2026 17:23 · version 39 (SET TBLPROPERTIES, 26/11 17:41)_

| # | colonne | type | NULL % | description |
|---|---|---|---|---|
| 1 | `cve_id` | string | 0 | Identifiant CVE (CVE-AAAA-NNNN), clé métier |
| 2 | `epss` | double | 0 | Probabilité d'exploitation dans les 30 jours (0-1), modèle EPSS |
| 3 | `file_date` | date | 0 | Jour du fichier EPSS (d'après son nom) |
| 4 | `_source_file` | string | 0 | Fichier de la zone d'atterrissage dont provient la ligne |
| 5 | `_ingested_at` | timestamp | 0 | Date d'ingestion en bronze (UTC) |
| 6 | `_batch_id` 🔑 partition | string | — | Lot d'origine (= unité atterrie) ; colonne de partition |
| 7 | `percentile` | double | 0 | Rang de l'EPSS parmi toutes les CVE (0-1) ; absent avant 2022 (NULL) |
| 8 | `model_version` | string | 0 | Version du modèle EPSS (v2022.01.01, v2023.03.01, v2025.03.14, v2026.06.15) |
| 9 | `score_date` | timestamp | 0 | Jour du score EPSS |

## `bronze.raw_kev`

Catalogue CISA KEV brut, un instantané par jour.

_créée le 26/11/2026 17:23 · version 1 (SET TBLPROPERTIES, 26/11 17:41)_

| # | colonne | type | NULL % | description |
|---|---|---|---|---|
| 1 | `cve_id` | string | 0 | Identifiant CVE (CVE-AAAA-NNNN), clé métier |
| 2 | `cwes` | array | 0 | Liste des CWE selon la CISA |
| 3 | `date_added` | date | 0 | Date d'ajout au catalogue des failles exploitées |
| 4 | `due_date` | date | 0 | Échéance de correction imposée par la CISA aux agences fédérales |
| 5 | `forensic_triage` | string | 0 | Champ ajouté par la CISA en 2026 (indications d'investigation) ; accepté en bronze par évolution de schéma, pas encore exploité en silver |
| 6 | `known_ransomware_campaign_use` | string | 0 | Usage connu par des rançongiciels : Known / Unknown |
| 7 | `notes` | string | 0 | Références et notes (CISA) |
| 8 | `product` | string | 0 | Produit touché |
| 9 | `required_action` | string | 0 | Action demandée (CISA) |
| 10 | `short_description` | string | 0 | Description courte (CISA) |
| 11 | `vendor_project` | string | 0 | Éditeur selon la CISA |
| 12 | `vulnerability_name` | string | 0 | Nom de la vulnérabilité selon la CISA |
| 13 | `catalog_version` | string | 0 | Version du catalogue KEV |
| 14 | `date_released` | string | 0 | Date de publication du catalogue |
| 15 | `_source_file` | string | 0 | Fichier de la zone d'atterrissage dont provient la ligne |
| 16 | `_ingested_at` | timestamp | 0 | Date d'ingestion en bronze (UTC) |
| 17 | `_batch_id` 🔑 partition | string | — | Lot d'origine (= unité atterrie) ; colonne de partition |

## `silver.cve`

Une ligne par CVE (publiée depuis 2023), version la plus récente (MERGE). Score CVSS retenu, CWE, crédits, colonnes dérivées.

_créée le 26/11/2026 17:45 · version 13 (MERGE, 26/11 19:35)_

| # | colonne | type | NULL % | description |
|---|---|---|---|---|
| 1 | `cve_sk` | long | 0 | Identifiant technique de la CVE (entier 64 bits, hachage stable de cve_id) |
| 2 | `cve_id` | string | 0 | Identifiant CVE (CVE-AAAA-NNNN), clé métier |
| 3 | `state` | string | 0 | État de la fiche : PUBLISHED ou REJECTED |
| 4 | `data_version` | string | 0 | Version du format de fiche (5.0, 5.1, 5.2) |
| 5 | `assigner_short_name` | string | 0 | Nom court du CNA (mitre, redhat, wordfence…) |
| 6 | `date_reserved` | timestamp | 0 | Date de réservation du numéro (UTC) |
| 7 | `date_published` | timestamp | 1.78 | Date de publication (UTC) |
| 8 | `date_updated` | timestamp | 0 | Date de dernière mise à jour de la fiche (UTC) ; pilote le MERGE |
| 9 | `date_rejected` | timestamp | 97.71 | Date de rejet (fiches REJECTED) |
| 10 | `title` | string | 27.53 | Titre de la vulnérabilité |
| 11 | `description` | string | 0 | Première description de la fiche (ou motif du rejet) |
| 12 | `cvss_score` | double | 9.53 | Score CVSS retenu (0-10) : la version la plus récente, l'émetteur avant un tiers |
| 13 | `cvss_version` | string | 9.53 | Version CVSS (2.0, 3.0, 3.1, 4.0) |
| 14 | `cvss_severity` | string | 9.53 | Gravité du score retenu (déclarée, ou déduite du score si absente) |
| 15 | `cvss_source` | string | 9.53 | Qui a fourni le score retenu (cna ou organisme tiers) |
| 16 | `has_cvss_v4` | boolean | 0 | La fiche contient un score CVSS v4 |
| 17 | `cwe_ids` | array | 0 | Liste des CWE de la fiche |
| 18 | `vendor_count` | integer | 0 | Nombre d'éditeurs distincts touchés |
| 19 | `credits` | array | 0 | Personnes et organismes crédités (donnée personnelle : soumise au droit à l'effacement) |
| 20 | `credits_count` | integer | 0 | Nombre de crédits |
| 21 | `published_month` | date | 1.78 | Mois de publication (1er jour du mois) |
| 22 | `days_reserved_to_published` | integer | 1.78 | Jours entre réservation et publication |
| 23 | `is_rejected` | boolean | 0 | Fiche rejetée |
| 24 | `_silver_batch_id` | string | 0 | Dernier lot bronze qui a écrit ou modifié la ligne |
| 25 | `_silver_updated_at` | timestamp | 0 | Date de la dernière écriture de la ligne en silver (UTC) |

## `silver.cve_cvss`

Toutes les mesures CVSS d'une CVE (v2 à v4), de l'émetteur (cna) ou de tiers (CISA-ADP, Red Hat…).

_créée le 26/11/2026 17:45 · version 10 (MERGE, 26/11 19:35)_

| # | colonne | type | NULL % | description |
|---|---|---|---|---|
| 1 | `cve_sk` | long | 0 | Identifiant technique de la CVE (entier 64 bits, hachage stable de cve_id) |
| 2 | `cve_id` | string | 0 | Identifiant CVE (CVE-AAAA-NNNN), clé métier |
| 3 | `provider` | string | 0 | Fournisseur de la mesure : cna (émetteur) ou organisme tiers (CISA-ADP…) |
| 4 | `cvss_version` | string | 0 | Version CVSS (2.0, 3.0, 3.1, 4.0) |
| 5 | `base_score` | double | 0 | Score CVSS de base (0-10) |
| 6 | `base_severity` | string | 6.36 | Gravité déclarée avec ce score |
| 7 | `vector_string` | string | 0 | Vecteur CVSS (CVSS:3.1/AV:N/…) |
| 8 | `_silver_batch_id` | string | 0 | Dernier lot bronze qui a écrit ou modifié la ligne |

## `silver.cve_products`

Produits touchés déclarés dans la fiche CVE.

_créée le 26/11/2026 17:45 · version 10 (MERGE, 26/11 19:35)_

| # | colonne | type | NULL % | description |
|---|---|---|---|---|
| 1 | `cve_sk` | long | 0 | Identifiant technique de la CVE (entier 64 bits, hachage stable de cve_id) |
| 2 | `cve_id` | string | 0 | Identifiant CVE (CVE-AAAA-NNNN), clé métier |
| 3 | `vendor` | string | 0 | Éditeur tel qu'écrit dans la fiche |
| 4 | `product` | string | 0 | Produit touché |
| 5 | `vendor_key` | string | 7.61 | Nom d'éditeur normalisé (minuscules, sans ponctuation) : clé de regroupement |
| 6 | `default_status` | string | 51.66 | Statut par défaut des versions (affected / unaffected) |
| 7 | `versions_count` | integer | 0 | Nombre de plages de versions déclarées |
| 8 | `_silver_batch_id` | string | 0 | Dernier lot bronze qui a écrit ou modifié la ligne |

## `silver.cve_cwe`

Types de faiblesse (CWE) d'une CVE.

_créée le 26/11/2026 17:45 · version 10 (MERGE, 26/11 19:35)_

| # | colonne | type | NULL % | description |
|---|---|---|---|---|
| 1 | `cve_sk` | long | 0 | Identifiant technique de la CVE (entier 64 bits, hachage stable de cve_id) |
| 2 | `cve_id` | string | 0 | Identifiant CVE (CVE-AAAA-NNNN), clé métier |
| 3 | `cwe_id` | string | 0 | Type de faiblesse (CWE-79…) |
| 4 | `cwe_text` | string | 0 | Libellé de la CWE tel qu'écrit dans la fiche |
| 5 | `_silver_batch_id` | string | 0 | Dernier lot bronze qui a écrit ou modifié la ligne |

## `silver.epss_daily`

Score EPSS quotidien nettoyé, partitionné par jour.

_créée le 26/11/2026 19:28 · version 39 (OPTIMIZE, 26/11 19:29)_

| # | colonne | type | NULL % | description |
|---|---|---|---|---|
| 1 | `cve_sk` | long | 0 | Identifiant technique de la CVE (entier 64 bits, hachage stable de cve_id) |
| 2 | `cve_id` | string | 0 | Identifiant CVE (CVE-AAAA-NNNN), clé métier |
| 3 | `score_date` 🔑 partition | date | — | Jour du score EPSS |
| 4 | `epss` | double | 0 | Probabilité d'exploitation dans les 30 jours (0-1), modèle EPSS |
| 5 | `percentile` | double | 0.47 | Rang de l'EPSS parmi toutes les CVE (0-1) ; absent avant 2022 (NULL) |
| 6 | `model_version` | string | 0 | Version du modèle EPSS (v2022.01.01, v2023.03.01, v2025.03.14, v2026.06.15) |
| 7 | `epss_band` | string | 0 | Classe de risque EPSS : faible (< 1 %), moyen (1-10 %), élevé (≥ 10 %) |
| 8 | `_silver_batch_id` | string | 0 | Dernier lot bronze qui a écrit ou modifié la ligne |

## `silver.kev`

Catalogue CISA KEV nettoyé (MERGE sur cve_id).

_créée le 26/11/2026 17:36 · version 1 (SET TBLPROPERTIES, 26/11 17:41)_

| # | colonne | type | NULL % | description |
|---|---|---|---|---|
| 1 | `cve_sk` | long | 0 | Identifiant technique de la CVE (entier 64 bits, hachage stable de cve_id) |
| 2 | `cve_id` | string | 0 | Identifiant CVE (CVE-AAAA-NNNN), clé métier |
| 3 | `vendor_project` | string | 0 | Éditeur selon la CISA |
| 4 | `vendor_key` | string | 0 | Nom d'éditeur normalisé (minuscules, sans ponctuation) : clé de regroupement |
| 5 | `product` | string | 0 | Produit touché |
| 6 | `vulnerability_name` | string | 0 | Nom de la vulnérabilité selon la CISA |
| 7 | `date_added` | date | 0 | Date d'ajout au catalogue des failles exploitées |
| 8 | `due_date` | date | 0 | Échéance de correction imposée par la CISA aux agences fédérales |
| 9 | `remediation_days` | integer | 0 | Jours entre ajout et échéance CISA |
| 10 | `known_ransomware_campaign_use` | string | 0 | Usage connu par des rançongiciels : Known / Unknown |
| 11 | `ransomware_known` | boolean | 0 | Faille utilisée par des rançongiciels |
| 12 | `cwes` | array | 0 | Liste des CWE selon la CISA |
| 13 | `short_description` | string | 0 | Description courte (CISA) |
| 14 | `required_action` | string | 0 | Action demandée (CISA) |
| 15 | `notes` | string | 0 | Références et notes (CISA) |
| 16 | `catalog_version` | string | 0 | Version du catalogue KEV |
| 17 | `_silver_batch_id` | string | 0 | Dernier lot bronze qui a écrit ou modifié la ligne |
| 18 | `_silver_updated_at` | timestamp | 0 | Date de la dernière écriture de la ligne en silver (UTC) |

## `silver.dim_vendor`

Dimension de référence des éditeurs : orthographes regroupées par clé normalisée.

_créée le 26/11/2026 19:28 · version 1 (WRITE, 26/11 19:35)_

| # | colonne | type | NULL % | description |
|---|---|---|---|---|
| 1 | `vendor_sk` | long | 0 | Identifiant technique de l'éditeur (hachage de vendor_key) |
| 2 | `vendor_key` | string | 0 | Nom d'éditeur normalisé (minuscules, sans ponctuation) : clé de regroupement |
| 3 | `vendor_name` | string | 0 | Nom d'éditeur affiché (orthographe la plus fréquente) |
| 4 | `spellings_count` | integer | 0 | Nombre d'orthographes différentes regroupées |
| 5 | `sample_spellings` | array | 0 | Exemples d'orthographes (5 au plus) |
| 6 | `cve_count` | integer | 0 | CVE touchant l'éditeur (d'après les fiches) |
| 7 | `kev_count` | integer | 0 | CVE de l'éditeur dans KEV |
| 8 | `_silver_updated_at` | timestamp | 0 | Date de la dernière écriture de la ligne en silver (UTC) |

## `silver.dim_cwe`

Dimension de référence des types de faiblesse (CWE) avec leur libellé.

_créée le 26/11/2026 19:28 · version 1 (WRITE, 26/11 19:35)_

| # | colonne | type | NULL % | description |
|---|---|---|---|---|
| 1 | `cwe_sk` | long | 0 | Identifiant technique de la CWE (hachage de cwe_id) |
| 2 | `cwe_id` | string | 0 | Type de faiblesse (CWE-79…) |
| 3 | `cwe_name` | string | 1.17 | Libellé de la CWE |
| 4 | `cve_count` | integer | 0 | CVE de ce type de faiblesse (d'après les fiches) |
| 5 | `kev_count` | integer | 0 | CVE de ce type dans KEV |
| 6 | `_silver_updated_at` | timestamp | 0 | Date de la dernière écriture de la ligne en silver (UTC) |

## `silver.quarantine`

Lignes rejetées par les règles qualité, avec la règle violée et la ligne complète.

_créée le 26/11/2026 17:45 · version 0 (WRITE, 26/11 17:45)_

| # | colonne | type | NULL % | description |
|---|---|---|---|---|
| 1 | `source_table` 🔑 partition | string | — | Table silver visée par la règle |
| 2 | `batch_id` | string | 0 | Lot concerné |
| 3 | `rule_name` | string | 0 | Règle qualité (config/quality_rules.toml) |
| 4 | `severity` | string | 0 | Gravité de la règle : block ou warn |
| 5 | `record_key` | string | 0 | Clé de la ligne rejetée (cve_id) |
| 6 | `payload` | string | 0 | Ligne rejetée complète (JSON) |
| 7 | `quarantined_at` | timestamp | 0 | Date de mise en quarantaine (UTC) |

## `gold.patch_priority`

Classement quotidien des correctifs : score CVSS × EPSS × KEV, niveaux P1 à P4. Seule source des analyses « quoi corriger ».

_créée le 26/11/2026 19:15 · version 4 (WRITE, 26/11 19:35) · contraintes : `priority_score_0_100: priority_score >= 0 AND priority_score <= 100`_

| # | colonne | type | NULL % | description |
|---|---|---|---|---|
| 1 | `snapshot_date` 🔑 partition | date | — | Jour du classement (= jour EPSS) ; colonne de partition |
| 2 | `cve_sk` | long | 0 | Identifiant technique de la CVE (entier 64 bits, hachage stable de cve_id) |
| 3 | `cve_id` | string | 0 | Identifiant CVE (CVE-AAAA-NNNN), clé métier |
| 4 | `title` | string | 26.93 | Titre de la vulnérabilité |
| 5 | `vendor_name` | string | 14.24 | Nom d'éditeur affiché (orthographe la plus fréquente) |
| 6 | `cvss_score` | double | 7.74 | Score CVSS retenu pour la CVE (silver.cve) |
| 7 | `cvss_severity` | string | 7.74 | Gravité CVSS : CRITICAL, HIGH, MEDIUM, LOW, NONE |
| 8 | `cvss_version` | string | 7.74 | Version CVSS (2.0, 3.0, 3.1, 4.0) |
| 9 | `cvss_missing` | boolean | 0 | Aucun score CVSS : la valeur par défaut de config/gold.toml a servi |
| 10 | `epss` | double | 0.2 | EPSS de la CVE ce jour-là (NULL si la CVE n'a pas encore de score EPSS) |
| 11 | `percentile` | double | 0.2 | Rang de l'EPSS parmi toutes les CVE (0-1) ; absent avant 2022 (NULL) |
| 12 | `epss_model_version` | string | 0.2 | Version du modèle EPSS utilisée ce jour-là |
| 13 | `in_kev` | boolean | 0 | Dans le catalogue KEV à la date du classement |
| 14 | `kev_date_added` | date | 99.65 | Date d'ajout à KEV (si antérieure au classement) |
| 15 | `kev_due_date` | date | 99.65 | Échéance CISA (si dans KEV) |
| 16 | `ransomware_known` | boolean | 0 | Faille utilisée par des rançongiciels |
| 17 | `priority_score` | double | 0 | Score de priorité 0-100 = 100 × CVSS/10 × probabilité (1 si KEV, sinon EPSS) |
| 18 | `priority_tier` | string | 0 | Niveau : P1 exploitée, P2 probable et grave, P3 à surveiller, P4 à planifier |
| 19 | `sla_days` | integer | 0 | Délai de correction recommandé (jours) pour ce niveau |
| 20 | `rank_in_day` | integer | 0 | Rang de la CVE dans le classement du jour (1 = la plus urgente) |

## `gold.vendor_risk`

Risque cumulé par éditeur et par jour.

_créée le 26/11/2026 19:15 · version 3 (WRITE, 26/11 19:35)_

| # | colonne | type | NULL % | description |
|---|---|---|---|---|
| 1 | `snapshot_date` 🔑 partition | date | — | Jour du classement (= jour EPSS) ; colonne de partition |
| 2 | `vendor_sk` | long | 0 | Identifiant technique de l'éditeur (hachage de vendor_key) |
| 3 | `vendor_key` | string | 0 | Nom d'éditeur normalisé (minuscules, sans ponctuation) : clé de regroupement |
| 4 | `vendor_name` | string | 0 | Nom d'éditeur affiché (orthographe la plus fréquente) |
| 5 | `cve_count` | integer | 0 | Nombre de CVE publiées touchant l'éditeur (à la date du classement) |
| 6 | `critical_count` | integer | 0 | Nombre de CVE de gravité CRITICAL |
| 7 | `avg_cvss` | double | 0.22 | Score CVSS moyen |
| 8 | `avg_epss` | double | 0.11 | EPSS moyen |
| 9 | `max_epss` | double | 0.11 | EPSS maximal |
| 10 | `kev_count` | integer | 0 | Nombre de CVE dans KEV (exploitées) |
| 11 | `ransomware_count` | integer | 0 | Nombre de CVE utilisées par des rançongiciels |
| 12 | `p1_count` | integer | 0 | Nombre de CVE en P1 |
| 13 | `p2_count` | integer | 0 | Nombre de CVE en P2 |
| 14 | `risk_score` | double | 0 | Somme des scores de priorité des CVE de l'éditeur |
| 15 | `risk_rank` | integer | 0 | Rang de l'éditeur ce jour-là (1 = le plus à risque) |

## `gold.cve_trend_monthly`

Tendance mensuelle des publications de CVE.

_créée le 26/11/2026 19:15 · version 2 (WRITE, 26/11 19:35)_

| # | colonne | type | NULL % | description |
|---|---|---|---|---|
| 1 | `published_month` 🔑 partition | date | — | Mois de publication (1er jour du mois) |
| 2 | `cve_published` | integer | 0 | Nombre de CVE publiées dans le mois |
| 3 | `critical_count` | integer | 0 | Nombre de CVE de gravité CRITICAL |
| 4 | `high_count` | integer | 0 | Nombre de CVE de gravité HIGH |
| 5 | `medium_count` | integer | 0 | Nombre de CVE de gravité MEDIUM |
| 6 | `low_count` | integer | 0 | Nombre de CVE de gravité LOW ou NONE |
| 7 | `no_score_count` | integer | 0 | Nombre de CVE sans score CVSS |
| 8 | `cvss_v4_pct` | double | 0 | Part des CVE avec un score CVSS v4 (%) |
| 9 | `avg_cvss` | double | 0 | Score CVSS moyen |
| 10 | `kev_count` | integer | 0 | CVE du mois qui sont aujourd'hui dans KEV |
| 11 | `ransomware_count` | integer | 0 | CVE du mois utilisées par des rançongiciels |
| 12 | `kev_pct` | double | 0 | Part des CVE du mois aujourd'hui dans KEV (%) |
| 13 | `median_days_reserved_to_published` | integer | 0 | Délai médian réservation → publication (jours) |
| 14 | `with_credits_pct` | double | 0 | Part des CVE qui créditent quelqu'un (%) |

## `gold.epss_drift`

CVE dont l'EPSS a fortement varié (1 jour ou 7 jours) ; signale les changements de modèle.

_créée le 26/11/2026 19:16 · version 3 (WRITE, 26/11 19:36)_

| # | colonne | type | NULL % | description |
|---|---|---|---|---|
| 1 | `snapshot_date` 🔑 partition | date | — | Jour du classement (= jour EPSS) ; colonne de partition |
| 2 | `cve_sk` | long | 0 | Identifiant technique de la CVE (entier 64 bits, hachage stable de cve_id) |
| 3 | `cve_id` | string | 0 | Identifiant CVE (CVE-AAAA-NNNN), clé métier |
| 4 | `epss` | double | 0 | Probabilité d'exploitation dans les 30 jours (0-1), modèle EPSS |
| 5 | `epss_prev_day` | double | 0 | EPSS de la veille |
| 6 | `drift_1d` | double | 0 | Variation de l'EPSS en 1 jour |
| 7 | `epss_7d_ago` | double | 82.13 | EPSS 7 jours plus tôt |
| 8 | `drift_7d` | double | 82.13 | Variation de l'EPSS en 7 jours |
| 9 | `percentile` | double | 0 | Rang de l'EPSS parmi toutes les CVE (0-1) ; absent avant 2022 (NULL) |
| 10 | `model_version` | string | 0 | Version du modèle EPSS (v2022.01.01, v2023.03.01, v2025.03.14, v2026.06.15) |
| 11 | `model_version_prev_day` | string | 0 | Modèle EPSS de la veille |
| 12 | `model_changed` | boolean | 0 | Le modèle EPSS a changé entre la veille et ce jour (variation non due à la menace) |
| 13 | `direction` | string | 0 | Sens de la variation : hausse ou baisse |
| 14 | `published_since_2023` | boolean | 0 | La CVE fait partie du périmètre (publiée depuis 2023) |
| 15 | `title` | string | 82.71 | Titre de la vulnérabilité |
| 16 | `cvss_score` | double | 74.61 | Score CVSS retenu (0-10) : la version la plus récente, l'émetteur avant un tiers |
| 17 | `in_kev` | boolean | 0 | Dans le catalogue KEV à la date du classement |

## `meta.batch_registry`

Registre des lots traités (bronze → silver) : base du traitement incrémental et de l'idempotence.

_créée le 26/11/2026 17:35 · version 102 (WRITE, 26/11 19:35)_

| # | colonne | type | NULL % | description |
|---|---|---|---|---|
| 1 | `run_id` | string | 0 | Identifiant du lancement du pipeline |
| 2 | `step` | string | 0 | Étape (landing→bronze, bronze→silver, silver→gold…) |
| 3 | `source_table` | string | 0 | Table silver visée par la règle |
| 4 | `batch_id` | string | 0 | Lot concerné |
| 5 | `source_version` | long | 0 | Version de la table source utilisée |
| 6 | `status` | string | 0 | Statut (done, blocked / erased, vacuumed) |
| 7 | `rows_in` | long | 0 | Lignes lues dans le lot |
| 8 | `rows_written` | long | 0 | Lignes écrites |
| 9 | `rows_quarantined` | long | 0 | Lignes mises en quarantaine |
| 10 | `processed_at` | timestamp | 0 | Date de traitement (UTC) |

## `meta.quality_log`

Journal qualité : chaque règle évaluée sur chaque lot, taux de rejet, décision.

_créée le 26/11/2026 17:35 · version 100 (WRITE, 26/11 19:35)_

| # | colonne | type | NULL % | description |
|---|---|---|---|---|
| 1 | `run_id` | string | 0 | Identifiant du lancement du pipeline |
| 2 | `batch_id` | string | 0 | Lot concerné |
| 3 | `table_name` | string | 0 | Table contrôlée |
| 4 | `rule_name` | string | 0 | Règle qualité (config/quality_rules.toml) |
| 5 | `severity` | string | 0 | Gravité de la règle : block ou warn |
| 6 | `rows_checked` | long | 0 | Lignes contrôlées |
| 7 | `rows_failed` | long | 0 | Lignes en violation |
| 8 | `fail_rate_pct` | double | 0 | Taux de rejet (%) |
| 9 | `threshold_pct` | double | 40.87 | Seuil de blocage (%) pour une règle block |
| 10 | `outcome` | string | 0 | Décision : pass, quarantined, blocked |
| 11 | `checked_at` | timestamp | 0 | Date du contrôle (UTC) |

## `meta.lineage_log`

Journal de lignage : quelle version de quelle source a produit quelle version de quelle table.

_créée le 26/11/2026 17:23 · version 190 (WRITE, 26/11 19:36)_

| # | colonne | type | NULL % | description |
|---|---|---|---|---|
| 1 | `run_id` | string | 0 | Identifiant du lancement du pipeline |
| 2 | `step` | string | 0 | Étape (landing→bronze, bronze→silver, silver→gold…) |
| 3 | `source_kind` | string | 0 | Nature de la source : landing_file ou delta_table |
| 4 | `source` | string | 0 | Source (clé de fichier ou table) |
| 5 | `source_version` | long | 17.07 | Version de la table source utilisée |
| 6 | `source_sha256` | string | 82.93 | Empreinte du fichier source |
| 7 | `target_table` | string | 0 | Table écrite |
| 8 | `target_version` | long | 0 | Version produite |
| 9 | `batch_id` | string | 34.45 | Lot concerné (si l'écriture provient d'un lot) |
| 10 | `rows` | long | 11.89 | Lignes écrites |
| 11 | `recorded_at` | timestamp | 0 | Date d'enregistrement (UTC) |
| 12 | `source_table_id` | string | 18.6 | Identifiant unique Delta de la table source |
| 13 | `target_table_id` | string | 24.09 | Identifiant unique Delta de la table écrite (distingue une table recréée) |

## `meta.erasure_register`

Registre des effacements RGPD (empreinte du nom, jamais le nom), un événement par ligne.

_créée le 26/11/2026 19:30 · version 1 (WRITE, 26/11 19:30)_

| # | colonne | type | NULL % | description |
|---|---|---|---|---|
| 1 | `request_id` | string | 0 | Numéro de la demande d'effacement |
| 2 | `subject_sha256` | string | 0 | Empreinte sha256 du nom effacé (jamais le nom) |
| 3 | `reason` | string | 0 | Motif |
| 4 | `requested_at` | timestamp | 0 | Date de l'événement (UTC) |
| 5 | `rows_rewritten` | long | 0 | Lignes réécrites |
| 6 | `tables` | array | 0 | Tables modifiées |
| 7 | `versions` | string | 0 | Versions avant → après, par table (JSON) |
| 8 | `landing_files_rewritten` | long | 0 | Fichiers d'atterrissage réécrits |
| 9 | `cache_files_deleted` | long | 0 | Fichiers de cache supprimés |
| 10 | `vacuumed_at` | timestamp | 50 | Date du VACUUM (UTC) |
| 11 | `vacuum_files_removed` | long | 50 | Fichiers supprimés physiquement par VACUUM |
| 12 | `status` | string | 0 | Statut (done, blocked / erased, vacuumed) |
