"""Démo 3 — Droit à l'effacement (RGPD) : un chercheur demande l'effacement de son nom.

Le nom est remplacé par « [effacé RGPD] » dans toutes les couches (atterrissage, bronze,
silver, gold, quarantaine, cache), on prouve qu'il reste lisible dans les anciennes versions,
puis VACUUM le supprime physiquement, et le registre garde la trace (sans le nom).

⚠ Le VACUUM sans délai supprime aussi le voyage dans le temps des tables touchées.
  Lancer cette démo APRÈS les démos 2 et 5.

Usage : python demos/03_gdpr_erasure.py [--name "Prénom Nom"] [--show-name]
"""

import argparse
import sys

from _common import Report, con, lake

from vulnwatch.meta import erasure

ap = argparse.ArgumentParser()
ap.add_argument("--name", help="nom à effacer (par défaut : choisi automatiquement)")
ap.add_argument("--show-name", action="store_true", help="afficher le nom en clair (sinon masqué)")
args = ap.parse_args()

r = Report("03_gdpr_erasure", "Démo 3 — Droit à l'effacement (RGPD, article 17)")
db = con()

r.step("La demande")
name = args.name
if not name:
    # Un chercheur nommé (deux mots, ni e-mail ni lien, pas une équipe), cité dans 2 à 4 fiches.
    cve = lake.table_uri("silver", "cve")
    row = db.execute(f"""
        WITH c AS (SELECT cve_id, unnest(credits) AS c FROM delta_scan('{cve}'))
        SELECT c.value, count(DISTINCT cve_id) AS n FROM c
        WHERE c.type = 'finder' AND regexp_full_match(c.value, '[A-Z][a-z]+ [A-Z][a-z]+')
          AND NOT regexp_matches(lower(c.value), 'team|lab|security|research|group|project')
        GROUP BY 1 HAVING n BETWEEN 2 AND 4 ORDER BY md5(c.value) LIMIT 1""").fetchall()
    if not row:
        sys.exit("aucun nom candidat trouvé")
    name = row[0][0]
shown = name if args.show_name else erasure.mask(name)
r.say(f"Personne concernée : **{shown}** (nom masqué dans ce rapport ; empreinte sha256 "
      f"`{erasure.subject_hash(name)[:16]}…`).")

r.step("1. Où apparaît le nom ? (avant)")
before = {t.full: erasure.count_in_table(t, name) for t in erasure.TARGETS}
versions = {t.full: lake.open_table(lake.table_uri(t.layer, t.name)).version()
            for t in erasure.TARGETS if before[t.full]}
landing = erasure.count_in_landing(name)
rows = [("atterrissage (data/landing)", landing, "fichiers NDJSON.gz")] + [
    (k, v, f"version {versions[k]}" if k in versions else "") for k, v in before.items() if v is not None]
r.table(["couche", "lignes contenant le nom", "version"], rows)

r.step("2. Effacement dans toutes les couches")
res = erasure.erase(name, reason="demande de la personne (démo)")
r.table(["table", "lignes réécrites", "version avant → après"],
        [(k, n, f"{res.versions[k][0]} → {res.versions[k][1]}") for k, n in res.rows.items()])
r.say(f"Atterrissage : {res.landing_files} fichier(s) NDJSON.gz réécrit(s), manifestes mis à jour "
      f"(nouvelle empreinte + numéro de demande). Cache local : {res.cache_files} fichier(s) "
      f"d'origine supprimé(s).")
after = {t.full: erasure.count_in_table(t, name) for t in erasure.TARGETS}
r.table(["couche", "lignes contenant le nom (après)"],
        [("atterrissage", erasure.count_in_landing(name))] +
        [(k, v) for k, v in after.items() if v is not None])

r.step("3. Le nom est-il encore lisible dans l'ancienne version ? (voyage dans le temps)")
proof = []
for t in erasure.TARGETS:
    if t.full in versions:
        proof.append((t.full, versions[t.full], erasure.count_in_table(t, name, version=versions[t.full])))
r.table(["table", "ancienne version", "lignes contenant le nom"], proof)
r.say("**Oui** : effacer dans la version courante ne suffit pas. Les fichiers de l'ancienne "
      "version sont toujours sur le disque de SeaweedFS.")

r.step("4. VACUUM : suppression physique des anciens fichiers")
removed = erasure.vacuum(res)
r.say(f"{removed} fichier(s) supprimé(s) physiquement (rétention 0 h, au lieu des 7 jours par défaut).")
proof = []
for t in erasure.TARGETS:
    if t.full in versions:
        try:
            n = erasure.count_in_table(t, name, version=versions[t.full])
            proof.append((t.full, versions[t.full], f"encore lisible ({n})"))
        except Exception as exc:
            proof.append((t.full, versions[t.full], f"illisible : {type(exc).__name__}"))
r.table(["table", "ancienne version", "résultat de la lecture"], proof)

r.step("5. Registre des effacements (meta.erasure_register)")
reg = lake.table_uri("meta", "erasure_register")
rows = db.execute(f"""
    SELECT request_id, status, left(subject_sha256, 16) || '…', rows_rewritten,
           landing_files_rewritten, cache_files_deleted, vacuum_files_removed,
           strftime(requested_at, '%d/%m/%Y %H:%M')
    FROM delta_scan('{reg}') WHERE request_id = '{res.request_id}' ORDER BY requested_at""").fetchall()
r.table(["demande", "étape", "empreinte du nom", "lignes", "fichiers atterrissage", "cache",
         "fichiers VACUUM", "date (UTC)"], rows)
r.say("Le registre contient l'empreinte du nom, jamais le nom lui-même : il ne doit pas "
      "conserver la donnée qu'il prouve avoir effacée.")

r.conclude("Le nom a disparu de toutes les couches. Il restait lisible dans les anciennes "
           "versions jusqu'au VACUUM, qui l'a supprimé physiquement. Limite : la source publique "
           "(CVE List) publie toujours le nom ; un nouvel atterrissage le ramènerait. Il faudrait "
           "une liste de suppression, à accès restreint, appliquée à chaque ingestion. Coût : le "
           "VACUUM sans délai efface aussi l'historique des tables touchées.")
