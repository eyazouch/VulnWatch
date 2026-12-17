# VulnWatch — Cyber Threat Intelligence Lakehouse

> **Problématique.** Comment l'équipe sécurité (SOC) d'une organisation peut-elle
> prioriser les correctifs à appliquer à partir des vulnérabilités publiées, de façon
> fiable, historisée et auditable ?

Projet Data Lakehouse — I3 Data Engineering (binôme, rendu le 15/12/2026).

VulnWatch croise trois sources publiques :

| Source | Contenu | Volume | Rythme |
|---|---|---|---|
| [CVE List V5](https://github.com/CVEProject/cvelistV5) | fiches de vulnérabilités (JSON imbriqué, CVSS v3.1/v4.0, produits, crédits) | base complète 674 Mo compressés ; deltas ~2 Mo | base chaque jour + delta chaque heure |
| [EPSS](https://www.first.org/epss/) | probabilité d'exploitation sous 30 jours, par CVE | ~412 000 lignes/jour | 1 fichier/jour |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | vulnérabilités exploitées pour de vrai (+ usage par rançongiciel) | ~1 800 entrées | mis à jour en continu |

Le résultat final est un score de priorité de correctif **CVSS × EPSS × KEV**,
historisé et auditable.

## Pile technique (imposée, versions exactes)

| Composant | Version | Rôle |
|---|---|---|
| SeaweedFS | 4.48 (`chrislusf/seaweedfs:4.48`, mode `mini`) | stockage objet S3 sur `127.0.0.1:8333`, bucket `lakehouse` |
| deltalake (delta-rs) | 1.6.6 | tables Delta (ACID, MERGE, time travel, VACUUM, OPTIMIZE) |
| DuckDB | 2.0.0 | moteur SQL (lecture Delta via `delta_scan`) |
| PyArrow | 26.0.1 | format mémoire (échange entre Delta et DuckDB) |
| Python | 3.11 à 3.13 | — |

Pas de Java ni de Spark. Le tout tient sur un portable de 8 Go : SeaweedFS est limité à 2 Go, et le pipeline monte au plus à 3 Go (DuckDB est bridé à 2 Go).
Les versions sont **vérifiées au démarrage** : le pipeline refuse de tourner si l'une diffère.

## Architecture

```
                     ┌ disque ────────────┐   ┌ SeaweedFS : s3://lakehouse/ (tables Delta) ───────────────────────┐
 Sources             │ Atterrissage       │   │ Bronze           Silver                    Gold                    │
 ───────             │ data/landing/      │   │ ──────           ──────                    ────                    │
 CVE (zip GitHub) ─┐ │ cve/…              │   │ raw_cve     ┌──> cve (MERGE)          gold_patch_priority          │
 EPSS (csv.gz)   ──┼>│ epss/…             │──>│ raw_epss ──>├──> cve_cvss        ──>  gold_vendor_risk             │
 KEV (json)      ──┘ │ kev/…              │   │ raw_kev     ├──> cve_products         gold_cve_trend_monthly       │
                     │ _manifests/…       │   │ (_batch_id, ├──> epss_daily           gold_epss_drift              │
                     └────────────────────┘   │ _source_    ├──> dim_vendor, dim_cwe                               │
                                              │  file, …)   └──> quarantaine                                       │
                                              │ Meta : journal qualité · lignage · catalogue · registre effacements │
                                              └──────────────────────────────────────────────────────────────────────┘
```

Comme sur le schéma de l'énoncé, les **fichiers bruts** restent **sur disque**
(`data/landing/`, jamais versionné), et **toutes les tables Delta** sont dans SeaweedFS.

## Installation

Prérequis : Docker Desktop et Python 3.11 à 3.13.

```powershell
# 1. Stockage objet (attendre STATUS = healthy)
Copy-Item .env.example .env
docker compose up -d
docker compose ps

# 2. Environnement Python
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 3. Vérification
python pipeline.py check
```

### Dépannage

- **`docker compose up` échoue avec `401 Unauthorized` sur `auth.docker.io`.**
  - Cause : Docker Desktop est connecté à un compte Docker Hub dont la session a expiré. Il l'envoie même pour une image publique.
  - Solution simple : se déconnecter puis se reconnecter dans Docker Desktop.
  - Sans toucher au compte, on peut passer par le miroir officiel de Docker Hub chez Google :

    ```powershell
    docker pull mirror.gcr.io/chrislusf/seaweedfs:4.48
    docker tag mirror.gcr.io/chrislusf/seaweedfs:4.48 chrislusf/seaweedfs:4.48
    docker compose up -d --pull never
    ```

    Empreinte vérifiée identique à Docker Hub le 26/11/2026 :
    `sha256:4e61d15fd35994cb1e43e1e553dff106794841fd9a99ade2fc8c8bfce4d7872d`.
- **Le moteur Docker reste bloqué sur « starting ».** Redémarrer le PC a suffi.
- **Tables Delta dans le navigateur :** http://127.0.0.1:8888/buckets/lakehouse/ (utiliser 127.0.0.1 et non localhost : voir *Incidents rencontrés*)

## Utilisation

```powershell
python pipeline.py run                      # pipeline complet, en une commande
python pipeline.py ingest all               # les 3 sources vers l'atterrissage
python pipeline.py ingest kev               # une seule source
python pipeline.py ingest epss --epss-days 7
python pipeline.py ingest cve --cve-deltas 3
python pipeline.py ingest cve --cve-no-baseline   # deltas seulement (sans la base de 674 Mo)
python pipeline.py landing-status           # inventaire de la zone d'atterrissage
python pipeline.py bronze                   # atterrissage → tables Delta bronze (les 3 sources)
python pipeline.py bronze epss --force      # réécrire les lots EPSS déjà présents
python pipeline.py tables                   # inventaire des tables Delta
python -m pytest                            # tests (sans Docker)
```

Toutes les commandes peuvent être relancées sans risque : ce qui est déjà atterri est
ignoré (voir *Idempotence*). `--force` ré-atterrit malgré tout.

## Zone d'atterrissage

Sur disque, dans `data/landing/` (réglable par `VW_LANDING_DIR` dans `.env`) :

```
data/landing/
├── cve/baseline/date=2026-11-25/part-00000.ndjson.gz …   base complète filtrée
├── cve/delta/date=2026-11-25/hour=2200Z/part-00000.ndjson.gz
├── epss/date=2025-03-17/epss_scores-2025-03-17.csv.gz     fichier d'origine, intact
├── kev/date=2026-11-25/known_exploited_vulnerabilities.json
└── _manifests/{cve,epss,kev}/….json                       un manifeste par unité atterrie
```

**Choix et constats sur les sources :**

- **CVE — filtre dès l'atterrissage (demandé par le sujet).**
  - Seules les fiches publiées depuis le 01/01/2023 sont gardées.
  - Le filtre porte sur `cveMetadata.datePublished`, et non sur l'année de l'identifiant : une `CVE-2022-xxxx` peut être publiée en 2023. Pour une fiche `REJECTED` jamais publiée, on prend `dateReserved`.
  - Le contenu des fiches n'est pas modifié. On regroupe une fiche JSON par ligne dans des NDJSON.gz de 50 000 fiches, pour éviter des centaines de milliers de petits objets S3.
- **CVE — les deltas sont cumulatifs.**
  - Le delta de 22h contient toutes les fiches déjà présentes dans celui de 19h (vérifié le 25/11/2026).
  - Chaque delta atterri devient un lot de corrections. Le MERGE silver ne garde que la version la plus récente de chaque fiche (`dateUpdated`).
- **EPSS — le fichier est déposé tel quel.** Le manifeste décrit le format de chaque jour, traité ensuite en bronze. Formats constatés :
  - 2021 : `cve,epss`, sans ligne de commentaire ;
  - 2022 : ajout de `percentile` et du commentaire `#model_version` ;
  - 17/03/2025 : modèle v2025.03.14 (EPSS v4) ;
  - en 2026 : nouveau modèle v2026.06.15.
- **CVE — trois versions de format coexistent** dans la base filtrée : `dataVersion` 5.0, 5.1 et 5.2.
- **KEV — un instantané par jour (UTC).** Si le contenu est identique à la veille, le manifeste le signale (`unchanged_since_previous`).

**Volumes mesurés le 25/11/2026 :**
- base CVE : 431 850 fiches lues, 225 871 gardées (≥ 2023), dont 5 193 REJECTED, en 5 fichiers ; environ 8 min de téléchargement et 3 min de filtrage ;
- delta CVE de 22h : 1 176 fiches ;
- KEV : 1 805 entrées ;
- EPSS : 0,7 à 2,9 Mo par jour.

**Idempotence.**
- Chaque unité (un jour EPSS, un instantané KEV, une base CVE, un delta CVE) a un manifeste, qui contient l'URL, le sha256 de la source, la taille, les objets déposés et leur nombre de lignes.
- Le manifeste est écrit **en dernier**. Un atterrissage interrompu n'a donc pas de manifeste et sera refait au lancement suivant.

## Couche bronze

Trois tables Delta dans `s3://lakehouse/bronze/`. Elles sont partitionnées par `_batch_id`, et **un lot = une unité atterrie = une transaction Delta**.

| Table | Un lot = | Contenu |
|---|---|---|
| `raw_cve` | la base du jour ou un delta horaire | métadonnées normalisées (`cve_id`, `state`, `data_version`, dates en UTC…) **et la fiche JSON complète** dans `record_json` |
| `raw_epss` | un jour EPSS | `cve_id`, `epss`, `percentile`, `model_version`, `score_date`, `file_date` |
| `raw_kev` | un instantané quotidien | les 13 champs CISA en snake_case (`cve_id`, `vendor_project`, `date_added`, `cwes`…) |

Ce que fait cette couche :
- **Colonnes techniques sur chaque ligne :** `_source_file` (le fichier atterri), `_ingested_at` (en UTC) et `_batch_id`.
- **Noms et types normalisés :**
  - `cveID` devient `cve_id` ;
  - les dates ISO deviennent des `timestamp[UTC]` ou des `date` ;
  - les scores deviennent des `float64` ;
  - une valeur illisible devient NULL (elle est contrôlée en silver).
- **Nouvelles colonnes acceptées** grâce à `schema_mode="merge"` :
  - le lot EPSS 2021 crée la table (version 0) ;
  - le lot 2022 y ajoute `percentile`, `model_version` et `score_date` (version 1) ;
  - les anciennes lignes lisent ces colonnes à **NULL et non à 0** : en 2021 le percentile n'existait pas, alors que 0 voudrait dire « la faille la moins risquée ».
- **Idempotence :** un lot déjà présent dans la table est ignoré. La liste des lots présents est lue dans le journal Delta, sans ouvrir aucune donnée. `--force` remplace un lot (DELETE puis WRITE), sans créer de doublon.
- **Mémoire bornée :** la base CVE (226 000 fiches) est écrite en flux, par paquets de 10 000 fiches, dans une seule transaction.
- **Lignage :** chaque écriture ajoute une ligne à `meta.lineage_log`, avec le fichier source, son sha256, la table cible, la version produite et le nombre de lignes.

Pourquoi garder le JSON entier dans `raw_cve` : les fiches sont très imbriquées et hétérogènes (`dataVersion` 5.0, 5.1 et 5.2, blocs facultatifs). Le dépliage se fait en silver, en SQL (fonctions JSON de DuckDB). La colonne `record_json` est aussi celle que l'effacement RGPD réécrira.

**Volumes mesurés le 26/11/2026** (premier passage en 70 s, relance en 1 s sans rien écrire) :

| Table | Version | Lots | Lignes | Constats |
|---|---|---|---|---|
| `raw_cve` | 8 | 9 (1 base + 8 deltas) | 230 064 | 226 947 CVE distinctes, dont 815 corrigées par les deltas ; 4 040 jamais publiées (REJECTED) ; 96 713 avec des crédits nominatifs |
| `raw_epss` | 38 | 39 | 14 315 541 | de 67 159 lignes/jour (2021) à 413 377 (2026) ; 4 modèles : aucun (2021), v2022.01.01, v2023.03.01, v2025.03.14, v2026.06.15 |
| `raw_kev` | 0 | 1 | 1 805 | 362 failles liées à des rançongiciels ; ajouts du 03/11/2021 au 25/11/2026 |

## Couche silver

Les tables sont dans `s3://lakehouse/silver/`, et le traitement est **incrémental**. Seuls les lots bronze absents de `meta.batch_registry` sont traités, dans l'ordre chronologique. Le registre est écrit en dernier pour chaque lot : un lot interrompu est donc repris au lancement suivant (cela a été vérifié après une vraie coupure).

| Table | Clé | Écriture | Contenu |
|---|---|---|---|
| `cve` | `cve_id` | **MERGE** (mise à jour si `date_updated` plus récente) | une ligne par CVE ; score CVSS retenu, gravité, présence de CVSS v4, CWE, crédits, mois de publication, délai réservation → publication |
| `cve_cvss` | `cve_id`, `provider`, `cvss_version` | MERGE (remplace les mesures d'une fiche corrigée) | toutes les mesures CVSS (v2 à v4), de l'émetteur (`cna`) ou de tiers (CISA-ADP, Red Hat…) |
| `cve_products` | `cve_id`, `vendor`, `product` | MERGE | produits touchés, avec un `vendor_key` normalisé |
| `cve_cwe` | `cve_id`, `cwe_id` | MERGE | types de faiblesse |
| `epss_daily` | `cve_id`, `score_date` | **overwrite + prédicat** sur la partition du jour | score EPSS quotidien, classe de risque `epss_band` |
| `kev` | `cve_id` | MERGE | catalogue CISA, `remediation_days`, `ransomware_known` |
| `dim_vendor` | `vendor_sk` | recalcul complet | **dimension de référence** des éditeurs (« Microsoft », « microsoft » et « Microsoft  » regroupés) |
| `dim_cwe` | `cwe_sk` | recalcul complet | dimension de référence des CWE, avec leur libellé |
| `quarantine` | — | ajout | lignes rejetées : règle violée et ligne complète en JSON |

**Les points exigés par l'énoncé :**
- **Identifiant technique :**
  - `cve_sk`, `vendor_sk` et `cwe_sk` sont des entiers 64 bits dérivés de la clé métier (md5 tronqué) ;
  - ils sont stables d'un lancement à l'autre ;
  - la même CVE a le même `cve_sk` dans toutes les tables, sans table de correspondance.
- **Dédoublonnage :**
  - une fiche par `cve_id` dans un lot (la plus récente) ;
  - un score EPSS par CVE et par jour ;
  - les deltas CVE étant cumulatifs, une fiche inchangée n'est **pas** réécrite : seules les nouvelles fiches et les fiches corrigées passent au MERGE.
- **Règles qualité :** 12 règles dans `config/quality_rules.toml` (voir ci-dessous).
- **Colonnes dérivées :** `cvss_severity`, `has_cvss_v4`, `published_month`, `days_reserved_to_published`, `epss_band`, `remediation_days`, `ransomware_known`, `vendor_key`.
- **Atomicité :** un MERGE remplace les lignes filles d'une fiche corrigée en une seule transaction (insertion, mise à jour et suppression). Une ligne disparue de la fiche corrigée est supprimée.

**Fonctionnement des règles qualité.** Chaque règle est une condition SQL. Une condition fausse **ou NULL** est une violation, et la ligne part en quarantaine. Une règle `block` qui dépasse son seuil (5 % par défaut) **refuse le lot entier** : rien n'est écrit en silver, et le lot sera retenté au lancement suivant. Chaque règle évaluée laisse une ligne dans `meta.quality_log`.

**Taux de rejet constatés le 26/11/2026 :**
- 11 règles sur 12 ne trouvent aucune anomalie.
- La règle `cvss_severity_matches_score` met **20 mesures CVSS sur 275 430** en quarantaine (0,007 %) : leur gravité déclarée contredit le barème CVSS. Par exemple, CVE-2025-22372 a un score v4 de 9,3 mais est déclarée « HIGH » au lieu de « CRITICAL ».
- Ces mesures sont contrôlées **avant** le choix du score principal d'une fiche : une mesure en quarantaine ne peut pas le devenir.

**Volumes (26/11/2026) :**

| Table | Lignes | Constats |
|---|---|---|
| `cve` | 226 947 | autant que de CVE distinctes en bronze ; 815 ajoutées ou corrigées par les 8 deltas (cumul des MERGE : 467 insertions de CVE nouvelles, 367 mises à jour de fiches corrigées) |
| `cve_cvss` | 274 970 | score retenu : v3.1 pour 66 %, **v4.0 pour 22 %**, aucun score pour 10 % |
| `cve_products` | 397 690 | — |
| `cve_cwe` | 178 118 | 69 % des fiches ont au moins une CWE |
| `epss_daily` | 14 315 541 | 39 jours, 0 doublon |
| `kev` | 1 805 | **767** concernent des CVE publiées depuis 2023 |
| `dim_vendor` | 23 167 | Linux 18 811 CVE, Microsoft 8 977 (dont 391 dans KEV) |
| `dim_cwe` | 767 | — |

Côté ressources, sur ce portable :
- le retraitement complet des CVE (base + 8 deltas) prend 60 s ;
- **le pic de mémoire est de 2,0 Go**, avec DuckDB limité à 2 Go (réglable par `VW_DUCKDB_MEMORY`).

Commandes :

```powershell
python pipeline.py silver                 # lots nouveaux seulement
python pipeline.py silver cve --rebuild   # tout retraiter (après un changement de règles)
```

### Performance : ce qu'on a appris

Au premier passage silver, Windows a refusé de nouvelles connexions (erreur 10048). 15 348 connexions vers SeaweedFS étaient en attente de fermeture. La cause : chaque ouverture d'une table Delta relisait tout son journal (un fichier JSON par version) avec un nouveau client HTTP. Or les tables meta reçoivent une écriture par lot.

Deux corrections dans `lake.py` :
- **chaque table est ouverte une seule fois** par processus, puis rafraîchie de façon incrémentale ;
- **un point de reprise (checkpoint) est écrit toutes les 10 versions** (`delta.checkpointInterval = 10`).

Résultat : au plus 601 connexions en même temps, au lieu de plus de 15 000.

## Couche gold

Quatre tables d'analyse dans `s3://lakehouse/gold/`. Elles sont **recalculées partition par partition** : une seule transaction `overwrite` + prédicat `IN (…)` réécrit les partitions concernées et ne touche pas aux autres.

| Table | Partition | Une ligne = | Répond à |
|---|---|---|---|
| `patch_priority` | `snapshot_date` (jour EPSS) | une CVE publiée, un jour | « quoi corriger d'abord ? » : score 0-100, niveau P1 à P4, délai recommandé, rang du jour |
| `vendor_risk` | `snapshot_date` | un éditeur, un jour | « chez quel éditeur concentrer l'effort ? » : failles, exploitées, rançongiciels, risque cumulé, rang |
| `cve_trend_monthly` | `published_month` | un mois de publication | volume, gravité, adoption de CVSS v4, part exploitée, délai réservation → publication |
| `epss_drift` | `snapshot_date` | une CVE dont l'EPSS a fortement bougé | alertes précoces ; signale un changement de modèle EPSS |

**Score de priorité.** La formule et les seuils sont dans `config/gold.toml`, modifiables sans toucher au code :

```
score = 100 × (CVSS / 10) × probabilité        probabilité = 1 si la faille est dans KEV, sinon l'EPSS du jour
P1 : déjà exploitée (KEV)    P2 : EPSS ≥ 10 % et CVSS ≥ 7    P3 : EPSS ≥ 1 % ou CVSS ≥ 9    P4 : le reste
```

Un classement daté ne voit que ce qu'on savait ce jour-là : les failles publiées avant cette date, et les entrées KEV ajoutées avant elle. On peut donc rejouer « pourquoi n'a-t-on pas corrigé X le 16/03 ? ».

**Recalcul incrémental.** Le journal de lignage indique quelle version de chaque table silver a servi au dernier calcul.
- Si une source **structurelle** a changé (`silver.cve`, `kev`, `cve_products`, `dim_vendor`), tous les jours sont recalculés.
- Si seul un jour EPSS est nouveau ou retraité, seule sa partition est recalculée, avec J+1 et J+7 pour la dérive.
- Pour la tendance, seuls les mois des fiches corrigées sont recalculés.
- `pipeline.py gold --rebuild` recalcule tout.

**Premiers résultats (26/11/2026) :**
- **P1 :** 767 failles (dans KEV) ; **P2 :** 583 ; P3 : 41 525 ; P4 : 178 870.
- **En tête du classement :** CVE-2024-3400 (Palo Alto Networks), CVE-2023-35082 (Ivanti), CVE-2023-46604 (Apache). Toutes ont un CVSS de 10, sont exploitées et sont liées à des rançongiciels.
- **Le CVSS seul ne suffit pas :** parmi les 21 506 failles « CRITICAL », seules **1,5 %** sont exploitées (KEV) et 2,6 % ont un EPSS ≥ 10 %.
- **Changement de modèle EPSS du 17/03/2025 :** ce jour-là, **58 289** failles ont bougé d'au moins 1 point, contre 82 la veille. Une partie des variations ne reflète donc pas la menace réelle.
- **Éditeurs les plus à risque :** Microsoft (118 failles dans KEV, dont 22 liées à des rançongiciels), Google, Linux, Apple, Ivanti.

**Volumes et durées.** `patch_priority` compte 6 946 797 lignes (37 jours) et `vendor_risk` 753 351. Le recalcul complet prend **29 à 47 s** et la relance 2 s, avec un pic de mémoire de 2,9 Go pour le pipeline et de 1,4 Go pour SeaweedFS.

### Incidents rencontrés (utiles pour la partie « limites »)

| Symptôme | Cause | Correction |
|---|---|---|
| Premier calcul gold en 13 min, puis délais d'attente dépassés | sous Windows, `localhost` se résout d'abord en IPv6 (`::1`), que Docker Desktop relaie mal | `S3_ENDPOINT=127.0.0.1`, ports publiés sur `127.0.0.1` seulement (c'est aussi plus sûr) |
| SeaweedFS redémarre pendant l'écriture de `patch_priority` | tué par manque de mémoire (OOM, code 137) avec une limite de 1 Go | `mem_limit: 2g` et `GOMEMLIMIT=1536MiB` |
| Une reprise aurait tout recalculé, ou rien pour `vendor_risk` | les valeurs de partition DATE revenaient en `datetime.date`, comparées à du texte | partitions toujours lues en texte ; `vendor_risk` traite aussi les jours qui lui manquent |

## Démonstrations lakehouse

Les six démos obligatoires sont dans `demos/` (détail dans [demos/README.md](demos/README.md)). Chacune écrit sa sortie dans `docs/demos/`.

```powershell
python pipeline.py demo 0     # les six, la démo RGPD en dernier (son VACUUM supprime l'historique)
```

| # | Résultat mesuré le 26/11/2026 |
|---|---|
| 1 Évolution de schéma | `percentile` apparaît en version 1 de `bronze.raw_epss` ; NULL pour 2021 (avec 0, la moyenne passerait de 0,54 à 0,39) |
| 2 MERGE + audit | delta de 18 h appliqué en direct : 16 CVE nouvelles, 53 corrigées ; comparaison des versions 8 et 9 |
| 3 RGPD | nom effacé de 6 lignes d'atterrissage et de 6 lignes Delta ; ancienne version lisible, puis illisible après VACUUM (12 fichiers) |
| 4 CHECK + atomicité | recalcul de 221 761 lignes refusé pour une seule ligne à 150 ; rien n'est écrit ni effacé |
| 5 Historique | journal complet de `silver.cve` (WRITE, MERGE, effacement, VACUUM) relié au lignage |
| 6 Optimisation | `meta.quality_log` passe de 98 fichiers à 1 (requête ×2,1) ; Z-order : requête ciblée ×1,9 |

## Gouvernance : catalogue et dictionnaire de données

`python pipeline.py catalog` génère le catalogue (il est aussi lancé à la fin de `run`). Il est enregistré dans `meta.catalog_tables` et `meta.catalog_columns`, et lisible dans **[docs/catalogue.md](docs/catalogue.md)**.

Tout est lu dans les tables Delta, sans parcourir les données :
- schéma, partitions, contraintes ;
- version, date de création, dernière opération ;
- lignes, fichiers, taille ;
- **taux de NULL par colonne**, tiré des statistiques du journal ;
- **tables amont**, d'après le lignage.

Les descriptions viennent du dictionnaire `config/catalog.toml`. Toute colonne sans description est signalée « non documentée » ; c'est un contrôle de gouvernance. État actuel : 20 tables, 245 colonnes, **0 non documentée**.

Ce contrôle a déjà servi : le catalogue CISA KEV a reçu en 2026 une colonne `forensic_triage`. Elle a été acceptée en bronze par évolution de schéma, puis repérée et documentée grâce au catalogue.

Les trois journaux de gouvernance :

| Journal | Contenu |
|---|---|
| `meta.quality_log` | chaque règle, sur chaque lot : lignes contrôlées, rejetées, taux, décision |
| `meta.lineage_log` | fichier ou table source (version, sha256) → table cible (version, identifiant unique) |
| `meta.erasure_register` | effacements RGPD (empreinte du nom), un événement par étape |

## Scénarios d'analyse

`python pipeline.py analyses` exécute les 8 scénarios, **sur la couche gold uniquement**. Il produit :
- `analyses/results/*.csv` (séparateur « ; », lisible dans Excel) ;
- 5 graphiques SVG ;
- le rapport **[docs/analyses.md](docs/analyses.md)** : pour chaque scénario, la question, le SQL, le résultat, l'interprétation et la limite.

Les questions sont définies dans `src/vulnwatch/analysis/scenarios.py`.

| # | Question métier | Constat principal (26/11/2026) |
|---|---|---|
| 1 | Quelles failles corriger en priorité aujourd'hui ? | 767 P1 et 583 P2 sur ~222 000 CVE : l'effort porte sur 0,6 % des failles |
| 2 | Le CVSS suffit-il ? | 1,5 % seulement des CVE « critiques » sont exploitées, et **58 % des failles exploitées ne sont pas critiques** |
| 3 | Chez quels éditeurs concentrer l'effort ? | Microsoft (8,5 % du risque) ; Ivanti et Citrix pèsent lourd malgré peu de CVE |
| 4 | La charge urgente augmente-t-elle ? | P1 monte lentement (724 → 767). **P2 s'effondre de 1 960 à 580 le 25/11** : anomalie de la source EPSS, non signalée par `model_version` (corrigée le 01/12, voir ci-dessous) |
| 5 | Le volume de failles évolue-t-il ? | De ~2 400 CVE par mois en 2023 à plus de 15 000 fin 2026 ; CVSS v4 sur 25 à 43 % des fiches |
| 6 | Quelles failles deviennent dangereuses avant d'être exploitées ? | Des hausses d'EPSS de 30 à 84 points en 7 jours ; 102 des 118 alertes sont déjà en P2 |
| 7 | 🔷 Qu'est-ce qui a changé depuis le calcul précédent ? (**voyage dans le temps**) | 221 761 lignes identiques, 14 CVE nouvelles ; aucun changement de niveau, prouvé |
| 8 | 🔷 L'EPSS v4 a-t-il bouleversé les priorités ? (**historisation**) | Le 17/03/2025, 58 289 CVE bougent (×700) et 6 379 changent de niveau |

**Constat inattendu (scénario 4) : une anomalie temporaire de la source EPSS.** Le rapport des scénarios est figé au 26/11/2026 ; le suivi quotidien a permis de compléter l'histoire :

| Période | EPSS moyen | CVE à EPSS ≥ 10 % | 99e centile | CVE en P2 |
|---|---|---|---|---|
| jusqu'au 24/11 | 0,0259 | ~17 600 | 0,53 | ~1 900 |
| du 25 au 30/11 | 0,0236 | ~15 100 | 0,41 | ~585 |
| à partir du 01/12 | 0,0257 | ~17 800 | 0,53 | ~1 995 |

Pendant toute la période, la version de modèle annoncée est restée `v2026.06.15`. Notre indicateur `model_changed` ne pouvait donc pas voir cette anomalie. Il faudrait une règle qualité **au niveau du lot**, qui comparerait la distribution du jour à celle de la veille et alerterait sur un écart anormal. Une file P2 divisée par trois pendant six jours, sans que la menace change, montre ce qu'une donnée source silencieusement fausse coûte à une équipe.

## Lancement automatique chaque jour

Le pipeline traite des **lots** : il ne télécharge et ne recalcule que les nouveautés (le jour EPSS, les deltas CVE horaires, le catalogue KEV). Ce n'est pas du temps réel, mais un classement quotidien suffit pour planifier des correctifs.

`scripts/run_daily.ps1` enchaîne trois étapes :
1. il démarre Docker Desktop et SeaweedFS s'ils ne tournent pas ;
2. il lance `python pipeline.py run` ;
3. il régénère les fichiers du tableau de bord.

Chaque lancement écrit son journal dans `logs\pipeline_AAAA-MM-JJ.log`. Ce dossier n'est jamais versionné.

Pour le lancer à la main :

```powershell
powershell -ExecutionPolicy Bypass -File scripts\run_daily.ps1
```

**Planification sous Windows.** Une tâche « VulnWatch - pipeline quotidien » lance ce script tous les jours à 20 h, y compris sur batterie. Si le PC était éteint à cette heure-là, elle se lance au démarrage suivant. Pour la créer sur un autre poste (sans droits administrateur) :

```powershell
$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$PWD\scripts\run_daily.ps1`"" -WorkingDirectory $PWD
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 2)
Register-ScheduledTask -TaskName "VulnWatch - pipeline quotidien" -Action $action -Trigger (New-ScheduledTaskTrigger -Daily -At 20:00) -Settings $settings
```

Pour la gérer :
- la voir ou la modifier : Planificateur de tâches → Bibliothèque ;
- la supprimer : `Unregister-ScheduledTask -TaskName "VulnWatch - pipeline quotidien"`.

**Sous Linux ou macOS**, une ligne `cron` fait la même chose (`crontab -e`) :

```
0 20 * * * cd /chemin/VulnWatch && .venv/bin/python pipeline.py run >> logs/pipeline.log 2>&1
```

**Limite.** La tâche ne tourne que si l'ordinateur est allumé et la session ouverte. Docker Desktop a besoin de la session utilisateur. En production, ce rôle reviendrait à un orchestrateur (Airflow, par exemple) sur un serveur.

## Avancement

| Étape | État |
|---|---|
| Structure, docker-compose (healthcheck), requirements figés, vérification des versions | fait |
| Ingestion vers l'atterrissage (CVE, EPSS, KEV) + manifestes + idempotence + tests | fait |
| Bronze (`raw_*`, `_batch_id`, `schema_mode="merge"`) + journal de lignage | fait |
| Silver (MERGE, 12 règles qualité en config, quarantaine, suivi des lots, dimensions) | fait |
| Gold : 4 tables, recalcul par partition (overwrite + prédicat), score configurable | fait |
| Meta : lignage, journal qualité, registre des lots | fait |
| Meta : registre des effacements | fait |
| Meta : catalogue généré automatiquement + dictionnaire de données (0 colonne non documentée) | fait |
| Scénarios d'analyse : 8 questions sur gold, dont 2 lakehouse ; CSV, graphiques SVG, rapport | fait |
| Livrables : document d'installation (PDF, Windows + Linux/macOS), présentation, vidéo | à faire |
| Les 6 démos (sorties dans `docs/demos/`) + effacement RGPD (`pipeline.py erase`) + registre des effacements | fait |

## Structure du dépôt

```
VulnWatch/
├── pipeline.py              point d'entrée unique
├── docker-compose.yml       SeaweedFS 4.48 mini + healthcheck
├── requirements.txt         versions figées
├── .env.example             paramètres (copier en .env)
├── config/
│   ├── sources.toml         URL, dates EPSS, filtre CVE
│   ├── quality_rules.toml   règles qualité + seuil de blocage
│   └── gold.toml            score de priorité, niveaux P1-P4, seuils de dérive EPSS
├── src/vulnwatch/
│   ├── cli.py  settings.py  versions.py  storage.py
│   ├── lake.py              adresses des tables Delta, écriture d'un lot (une transaction)
│   ├── landing/             common.py (HTTP, manifestes), cve.py, epss.py, kev.py
│   ├── bronze/              common.py (colonnes techniques, idempotence), cve.py, epss.py, kev.py
│   ├── silver/              common.py (registre, identifiants), cve.py, epss.py, kev.py, dims.py
│   ├── gold/                common.py (partitions à recalculer), priority.py, trend.py, drift.py
│   ├── quality.py           moteur de règles, quarantaine, journal qualité
│   └── meta/                lineage.py (journal de lignage)
├── tests/                   pytest (sans Docker : tables Delta écrites dans un dossier temporaire)
├── demos/                   les 6 démonstrations (voir demos/README.md)
├── analyses/results/        résultats des scénarios (CSV, SVG)
└── docs/
```
