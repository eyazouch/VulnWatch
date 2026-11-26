# Les six démonstrations lakehouse

Chaque démo travaille sur les **vraies tables**. Elle affiche ses étapes et enregistre la même sortie dans `docs/demos/<nom>.md`, prête à reprendre dans la présentation.

```powershell
python pipeline.py demo 0        # les six, dans l'ordre sûr : 1, 2, 4, 5, 6 puis 3
python pipeline.py demo 2        # une seule
python demos/03_gdpr_erasure.py --name "Prénom Nom"   # effacer un nom précis
```

| # | Démo | Table | Ce qu'elle prouve |
|---|---|---|---|
| 1 | `01_schema_evolution.py` | `bronze.raw_epss` | La version 0 (lot 2021) n'a pas `percentile`, la version 1 (lot 2022) l'ajoute sans réécrire 2021. NULL plutôt que 0 : avec 0, le percentile moyen tomberait de 0,54 à 0,39. Bonus : adoption de CVSS v4 de 2023 à 2026. |
| 2 | `02_merge_time_travel.py` | `silver.cve` | Le dernier delta CVE publié arrive **en direct** (atterrissage → bronze → MERGE silver). Les indicateurs avant/après sont comparés par voyage dans le temps, avec les champs modifiés fiche par fiche (exemple réel : CVE-2026-136641, score 6,8 → 3,7). |
| 3 | `03_gdpr_erasure.py` | toutes les couches | Un nom (choisi automatiquement et masqué) est effacé de l'atterrissage, du cache, de bronze, de silver, de la quarantaine et de gold. Il reste lisible dans l'ancienne version, puis devient illisible après VACUUM. Le registre garde l'empreinte du nom, jamais le nom. |
| 4 | `04_check_atomicity.py` | `gold.patch_priority` | Une contrainte `priority_score BETWEEN 0 AND 100` est posée. Un recalcul d'un jour entier (221 761 lignes, dont une à 150) est refusé : même version, mêmes lignes, l'ancienne partition n'est même pas effacée. |
| 5 | `05_history.py` | `silver.cve`, `bronze.raw_epss` | Le journal de transactions complet (WRITE, MERGE, effacement, VACUUM, contrainte), le détail JSON d'une version, et le lignage vers la version source. |
| 6 | `06_optimize_zorder.py` | `meta.quality_log`, `silver.epss_daily` | Compaction de 98 fichiers en 1 (requête ×2,1). Z-order sur `cve_id` : l'historique EPSS d'une faille est 1,9 fois plus rapide sur 14 millions de lignes, avec un résultat identique. |

**L'ordre compte.** La démo 3 fait un VACUUM sans délai : les anciennes versions des tables touchées ne sont plus lisibles ensuite. Lancez-la en dernier (c'est ce que fait `demo 0`).

**Relancer une démo.** Les démos 1, 2, 4 et 5 se relancent sans risque :
- la 2 traite le delta suivant s'il en existe un, sinon elle audite tous les deltas du jour ;
- la 4 ne repose pas la contrainte si elle existe déjà.

Les deux autres ont des particularités :
- **Démo 6 :** relancée sur une table déjà triée, elle mesure un gain plus faible. Pour repartir d'une table non triée :

  ```powershell
  python pipeline.py silver epss --rebuild
  ```
- **Démo 3 :** chaque lancement efface une nouvelle personne.
