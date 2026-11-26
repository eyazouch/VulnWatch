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

**Volumes mesurés le 25/11/2026 :**
- base CVE : 431 850 fiches lues, 225 871 gardées (≥ 2023), dont 5 193 REJECTED, en 5 fichiers ; environ 8 min de téléchargement et 3 min de filtrage ;
- delta CVE de 22h : 1 176 fiches ;
- KEV : 1 805 entrées ;
- EPSS : 0,7 à 2,9 Mo par jour.
- **KEV — un instantané par jour (UTC).** Si le contenu est identique à la veille, le manifeste le signale (`unchanged_since_previous`).

**Idempotence.**
- Chaque unité (un jour EPSS, un instantané KEV, une base CVE, un delta CVE) a un manifeste, qui contient l'URL, le sha256 de la source, la taille, les objets déposés et leur nombre de lignes.
- Le manifeste est écrit **en dernier**. Un atterrissage interrompu n'a donc pas de manifeste et sera refait au lancement suivant.

## Avancement

| Étape | État |
|---|---|
| Structure, docker-compose (healthcheck), requirements figés, vérification des versions | fait |
| Ingestion vers l'atterrissage (CVE, EPSS, KEV) + manifestes + idempotence + tests | fait |
| Bronze (`raw_*`, `_batch_id`, `schema_mode="merge"`) | à faire |
| Silver (MERGE, règles qualité en config, quarantaine, suivi des lots) | à faire |
| Gold (recalcul par partition) | à faire |
| Meta (qualité, lignage, catalogue, registre RGPD) | à faire |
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
│   └── landing/             common.py (HTTP, manifestes), cve.py, epss.py, kev.py
├── tests/                   pytest (sans Docker : la zone S3 est simulée sur disque)
├── demos/                   les 6 démonstrations (à venir)
└── docs/
```
