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
| SeaweedFS | 4.48 (`chrislusf/seaweedfs:4.48`, mode `mini`) | stockage objet S3 sur `localhost:8333`, bucket `lakehouse` |
| deltalake (delta-rs) | 1.6.6 | tables Delta (ACID, MERGE, time travel, VACUUM, OPTIMIZE) |
| DuckDB | 2.0.0 | moteur SQL (lecture Delta via `delta_scan`) |
| PyArrow | 26.0.1 | format mémoire (échange entre Delta et DuckDB) |
| Python | 3.11 à 3.13 | — |

Pas de Java ni de Spark. Le tout tient sur un portable de 8 Go (SeaweedFS est limité à 1 Go).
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
- **Tables Delta dans le navigateur :** http://localhost:8888/buckets/lakehouse/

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

## Avancement

| Étape | État |
|---|---|
| Structure, docker-compose (healthcheck), requirements figés, vérification des versions | fait |
| Ingestion vers l'atterrissage (CVE, EPSS, KEV) + manifestes + idempotence + tests | fait |
| Bronze (`raw_*`, `_batch_id`, `schema_mode="merge"`) + journal de lignage | fait |
| Silver (MERGE, 12 règles qualité en config, quarantaine, suivi des lots, dimensions) | fait |
| Gold (recalcul par partition) | à faire |
| Meta : lignage, journal qualité, registre des lots | fait |
| Meta : catalogue, registre RGPD | à faire |
| Les 6 démos | à faire |

## Structure du dépôt

```
VulnWatch/
├── pipeline.py              point d'entrée unique
├── docker-compose.yml       SeaweedFS 4.48 mini + healthcheck
├── requirements.txt         versions figées
├── .env.example             paramètres (copier en .env)
├── config/
│   ├── sources.toml         URL, dates EPSS, filtre CVE
│   └── quality_rules.toml   règles qualité + seuil de blocage
├── src/vulnwatch/
│   ├── cli.py  settings.py  versions.py  storage.py
│   ├── lake.py              adresses des tables Delta, écriture d'un lot (une transaction)
│   ├── landing/             common.py (HTTP, manifestes), cve.py, epss.py, kev.py
│   ├── bronze/              common.py (colonnes techniques, idempotence), cve.py, epss.py, kev.py
│   ├── silver/              common.py (registre, identifiants), cve.py, epss.py, kev.py, dims.py
│   ├── quality.py           moteur de règles, quarantaine, journal qualité
│   └── meta/                lineage.py (journal de lignage)
├── tests/                   pytest (sans Docker : tables Delta écrites dans un dossier temporaire)
├── demos/                   les 6 démonstrations (à venir)
└── docs/
```
