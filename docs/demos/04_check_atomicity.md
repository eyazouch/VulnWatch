# Démo 4 — Contrainte CHECK et atomicité (gold.patch_priority)

_Exécutée le 26/11/2026 à 20:27 (`python demos/04_check_atomicity.py`)._

## Ajout de la contrainte CHECK

Contrainte déjà présente : `priority_score_0_100` = `priority_score >= 0 AND priority_score <= 100`.

Protocole de la table : lecteur v1, écrivain v3 (les contraintes CHECK exigent un écrivain v3 ou plus : un outil plus ancien ne pourra pas écrire dans la table sans la respecter).

## État avant la tentative

| version | lignes du 2026-11-26 | somme des scores | score max |
|---|---|---|---|
| 2 | 221 761 | 181 864.74 | 100 |

## Recalcul défectueux du 2026-11-26 : une seule ligne à 150 sur 221 761

Écriture **refusée** par Delta :

```
Generic DeltaTable error: External error: Invalid data found: 1 rows failed validation check.
```

## État après la tentative

|  | version | lignes du 2026-11-26 | somme des scores | score max |
|---|---|---|---|---|
| avant | 2 | 221 761 | 181 864.74 | 100 |
| après | 2 | 221 761 | 181 864.74 | 100 |

Dernière opération du journal : version 2, ADD CONSTRAINT (aucune trace de la tentative refusée).

**Identique** : ni version créée, ni ligne écrite, ni ligne effacée.

## Conclusion

La tentative remplaçait 221 761 lignes ; une seule violait la contrainte. Delta a rejeté toute la transaction : l'« overwrite » n'a même pas effacé l'ancienne partition. C'est l'atomicité : tout ou rien  jamais un état intermédiaire.
