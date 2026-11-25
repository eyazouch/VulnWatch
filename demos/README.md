# Démonstrations

Chaque démo sera un script autonome : `python demos/0N_....py`.

1. `01_schema_evolution.py` — évolution de schéma : apparition du percentile EPSS (2022) / CVSS v4.
2. `02_merge_time_travel.py` — MERGE des deltas CVE (lots de corrections) + audit par time travel.
3. `03_gdpr_erasure.py` — effacement d'un nom de chercheur (`credits`) dans toutes les couches, VACUUM, registre, purge de l'atterrissage.
4. `04_check_atomicity.py` — contrainte CHECK + atomicité d'une écriture refusée.
5. `05_history.py` — historique des versions (`history()`).
6. `06_optimize_zorder.py` — compaction + Z-order, mesurés avant/après.
