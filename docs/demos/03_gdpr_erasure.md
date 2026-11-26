# Démo 3 — Droit à l'effacement (RGPD, article 17)

_Exécutée le 26/11/2026 à 20:29 (`python demos/03_gdpr_erasure.py`)._

## La demande

Personne concernée : **A*** I***** (nom masqué dans ce rapport ; empreinte sha256 `2ae01f149cf44254…`).

## 1. Où apparaît le nom ? (avant)

| couche | lignes contenant le nom | version |
|---|---|---|
| atterrissage (data/landing) | 6 | fichiers NDJSON.gz |
| bronze.raw_cve | 3 | version 10 |
| silver.cve | 3 | version 9 |
| silver.quarantine | 0 |  |
| gold.patch_priority | 0 |  |
| gold.epss_drift | 0 |  |

## 2. Effacement dans toutes les couches

| table | lignes réécrites | version avant → après |
|---|---|---|
| bronze.raw_cve | 3 | 10 → 11 |
| silver.cve | 3 | 9 → 10 |

Atterrissage : 3 fichier(s) NDJSON.gz réécrit(s), manifestes mis à jour (nouvelle empreinte + numéro de demande). Cache local : 24 fichier(s) d'origine supprimé(s).

| couche | lignes contenant le nom (après) |
|---|---|
| atterrissage | 0 |
| bronze.raw_cve | 0 |
| silver.cve | 0 |
| silver.quarantine | 0 |
| gold.patch_priority | 0 |
| gold.epss_drift | 0 |

## 3. Le nom est-il encore lisible dans l'ancienne version ? (voyage dans le temps)

| table | ancienne version | lignes contenant le nom |
|---|---|---|
| bronze.raw_cve | 10 | 3 |
| silver.cve | 9 | 3 |

**Oui** : effacer dans la version courante ne suffit pas. Les fichiers de l'ancienne version sont toujours sur le disque de SeaweedFS.

## 4. VACUUM : suppression physique des anciens fichiers

12 fichier(s) supprimé(s) physiquement (rétention 0 h, au lieu des 7 jours par défaut).

| table | ancienne version | résultat de la lecture |
|---|---|---|
| bronze.raw_cve | 10 | illisible : FileNotFoundError |
| silver.cve | 9 | illisible : FileNotFoundError |

## 5. Registre des effacements (meta.erasure_register)

| demande | étape | empreinte du nom | lignes | fichiers atterrissage | cache | fichiers VACUUM | date |
|---|---|---|---|---|---|---|---|
| 5349f7481d33 | erased | 2ae01f149cf44254… | 6 | 3 | 24 | NULL | 26/11/2026 19:30 |
| 5349f7481d33 | vacuumed | 2ae01f149cf44254… | 6 | 3 | 24 | 12 | 26/11/2026 19:30 |

Le registre contient l'empreinte du nom, jamais le nom lui-même : il ne doit pas conserver la donnée qu'il prouve avoir effacée.

## Conclusion

Le nom a disparu de toutes les couches. Il restait lisible dans les anciennes versions jusqu'au VACUUM, qui l'a supprimé physiquement. Limite : la source publique (CVE List) publie toujours le nom ; un nouvel atterrissage le ramènerait. Il faudrait une liste de suppression, à accès restreint, appliquée à chaque ingestion. Coût : le VACUUM sans délai efface aussi l'historique des tables touchées.
