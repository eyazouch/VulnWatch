"""Démo 4 — Contrainte CHECK et atomicité.

On protège gold.patch_priority par une contrainte : priority_score entre 0 et 100.
Puis on simule un recalcul défectueux d'un jour entier (plus de 200 000 lignes, dont UNE
seule avec un score de 150). Delta refuse la transaction en entier : la partition du jour n'est
ni effacée ni modifiée, aucune ligne n'est écrite.
"""

import pyarrow as pa
import pyarrow.compute as pc
from _common import Report, con, lake
from deltalake.exceptions import DeltaError

r = Report("04_check_atomicity", "Démo 4 — Contrainte CHECK et atomicité (gold.patch_priority)")
uri = lake.table_uri("gold", "patch_priority")
db = con()
NAME, EXPR = "priority_score_0_100", "priority_score >= 0 AND priority_score <= 100"

r.step("Ajout de la contrainte CHECK")
dt = lake.open_table(uri)
existing = {k.removeprefix("delta.constraints."): v for k, v in dt.metadata().configuration.items()
            if k.startswith("delta.constraints.")}
if NAME in existing:
    r.say(f"Contrainte déjà présente : `{NAME}` = `{existing[NAME]}`.")
else:
    dt.alter.add_constraint({NAME: EXPR})
    dt.update_incremental()
    r.say(f"Contrainte ajoutée : `{NAME}` = `{EXPR}`. Delta a d'abord vérifié que les "
          f"{dt.to_pyarrow_dataset().count_rows():,} lignes existantes la respectent.".replace(",", " "))
proto = dt.protocol()
r.say(f"Protocole de la table : lecteur v{proto.min_reader_version}, écrivain v{proto.min_writer_version} "
      f"(les contraintes CHECK exigent un écrivain v3 ou plus : un outil plus ancien ne pourra pas "
      f"écrire dans la table sans la respecter).")

r.step("État avant la tentative")
day = db.execute(f"SELECT max(snapshot_date) FROM delta_scan('{uri}')").fetchall()[0][0]
before_version = dt.version()
before = db.execute(f"""SELECT count(*), round(sum(priority_score), 2), max(priority_score)
                         FROM delta_scan('{uri}') WHERE snapshot_date = DATE '{day}'""").fetchall()[0]
r.table(["version", f"lignes du {day}", "somme des scores", "score max"], [(before_version, *before)])

r.step(f"Recalcul défectueux du {day} : une seule ligne à 150 sur {before[0]:,}".replace(",", " "))
part = dt.to_pyarrow_dataset().to_table(filter=pc.field("snapshot_date") == pa.scalar(day))
idx = part.schema.get_field_index("priority_score")
scores = part.column("priority_score").to_pylist()
scores[0] = 150.0
broken = part.set_column(idx, "priority_score", pa.array(scores, pa.float64()))
try:
    lake.overwrite_partitions(uri, broken, "snapshot_date", [str(day)])
    r.say("ÉCHEC DE LA DÉMO : l'écriture a été acceptée.")
except DeltaError as exc:
    msg = str(exc).split("\n")[0]
    r.say("Écriture **refusée** par Delta :")
    r.code(msg[:300])

r.step("État après la tentative")
lake.forget(uri)
after_dt = lake.open_table(uri)
after = db.execute(f"""SELECT count(*), round(sum(priority_score), 2), max(priority_score)
                        FROM delta_scan('{uri}') WHERE snapshot_date = DATE '{day}'""").fetchall()[0]
r.table(["", "version", f"lignes du {day}", "somme des scores", "score max"], [
    ("avant", before_version, *before), ("après", after_dt.version(), *after)])
last = max(after_dt.history(), key=lambda e: e["version"])
r.say(f"Dernière opération du journal : version {last['version']}, {last['operation']} "
      f"(aucune trace de la tentative refusée).")
ok = after_dt.version() == before_version and tuple(after) == tuple(before)
r.say("**Identique** : ni version créée, ni ligne écrite, ni ligne effacée." if ok
      else "**Différence constatée** : à analyser.")

n_rows = f"{before[0]:,}".replace(",", " ")
r.conclude(f"La tentative remplaçait {n_rows} lignes ; une seule violait la contrainte. "
           f"Delta a rejeté toute la transaction : l'« overwrite » n'a même pas effacé l'ancienne "
           f"partition. C'est l'atomicité : tout ou rien, jamais un état intermédiaire.")
