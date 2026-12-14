"""Démo 2 — Correction par MERGE et audit par voyage dans le temps.

Les deltas horaires de la CVE List sont de VRAIS lots de corrections (fiches mises à jour,
nouveaux scores, fiches rejetées). La démo :
1. note la version actuelle de silver.cve ;
2. fait arriver le dernier delta publié : atterrissage → bronze → silver (MERGE) ;
3. compare des indicateurs AVANT / APRÈS en relisant l'ancienne version (time travel).
Sans réseau ou sans delta nouveau, elle compare la version 0 (base du jour) à la version
actuelle (après tous les deltas déjà traités).
"""

import pyarrow as pa
from _common import Report, con, lake

from vulnwatch import bronze, silver
from vulnwatch.landing import cve as landing_cve

r = Report("02_merge_time_travel", "Démo 2 — Correction par MERGE et audit (silver.cve)")
uri = lake.table_uri("silver", "cve")
db = con()

r.step("Version de silver.cve avant le lot de corrections")
v_before = lake.open_table(uri).version()
r.say(f"silver.cve est en version **{v_before}**.")

r.step("Arrivée du dernier lot de corrections : atterrissage → bronze → silver")
try:
    landed = landing_cve.run(baseline=False, delta_count=1)
    r.say(f"Atterrissage : {len(landed)} nouveau delta "
          f"({', '.join(m.logical_key for m in landed) or 'aucun : déjà présent'}).")
except Exception as exc:  # pas de réseau : on travaille sur l'existant
    r.say(f"Atterrissage impossible ({type(exc).__name__}) : on utilise les lots déjà présents.")
b = bronze.run("cve")["cve"]
written = [x for x in b if x.version is not None]
r.say(f"Bronze : {len(written)} lot(s) écrit(s) dans bronze.raw_cve "
      f"{'(' + ', '.join(f'{x.batch_id} → v{x.version}' for x in written) + ')' if written else ''}.")
res = silver.run("cve").get("cve", [])
for x in res:
    m = x.get("metrics") or {}
    r.say(f"Silver : lot {x['batch']} → {x.get('effective', 0)} fiche(s) nouvelle(s) ou corrigée(s) ; "
          f"MERGE : {m.get('num_target_rows_inserted', 0)} insérée(s), "
          f"{m.get('num_target_rows_updated', 0)} mise(s) à jour.")
v_after = lake.open_table(uri).version()


def readable(v: int) -> bool:
    """Une version n'est relisible que si ses fichiers existent encore (pas supprimés par VACUUM)."""
    try:
        lake.open_table(uri, version=v).to_pyarrow_dataset().to_table(columns=["cve_id"])
        return True
    except Exception:  # FileNotFoundError, version absente du journal…
        return False


if v_after == v_before:
    v_before = next((v for v in range(v_after) if readable(v)), v_after)
    if v_before == 0:
        r.say(f"Aucun delta nouveau depuis le dernier passage : on audite tous les deltas déjà "
              f"appliqués, en comparant la version 0 (base du jour) à la version {v_after}.")
    else:
        r.say(f"Aucun delta nouveau depuis le dernier passage. Les versions 0 à {v_before - 1} ne sont "
              f"plus lisibles : leurs fichiers ont été supprimés physiquement par un VACUUM (voir la "
              f"démo 3). On compare donc la plus ancienne version encore lisible, la version "
              f"{v_before}, à la version {v_after}.")

r.step(f"Indicateurs avant (version {v_before}) / après (version {v_after}), par voyage dans le temps")
cols = ["cve_id", "state", "cvss_score", "cvss_version", "cvss_severity", "has_cvss_v4", "date_updated",
        "title", "description", "cwe_ids", "vendor_count", "credits_count"]
FIELDS = ["state", "cvss_score", "cvss_version", "cvss_severity", "title", "description", "cwe_ids",
          "vendor_count", "credits_count"]
for label, v in (("avant", v_before), ("apres", v_after)):
    t = lake.open_table(uri, version=v).to_pyarrow_dataset().to_table(columns=cols)
    db.register(label, t)
ind = db.execute("""
    WITH a AS (SELECT 'avant' AS quand, * FROM avant UNION ALL SELECT 'après', * FROM apres)
    SELECT quand, count(*), count(*) FILTER (WHERE state = 'REJECTED'),
           count(*) FILTER (WHERE cvss_severity = 'CRITICAL'), count(*) FILTER (WHERE has_cvss_v4),
           round(avg(cvss_score), 4)
    FROM a GROUP BY 1 ORDER BY quand DESC""").fetchall()
r.table(["version", "CVE", "rejetées", "critiques", "avec CVSS v4", "CVSS moyen"], ind)

r.step("Ce que les corrections ont changé (même CVE, deux versions)")
changed = " , ".join(f"CASE WHEN p.{f} IS DISTINCT FROM a.{f} THEN '{f}' END" for f in FIELDS)
db.execute(f"""
    CREATE OR REPLACE TEMP TABLE diff AS
    SELECT p.cve_id, list_filter([{changed}], lambda x: x IS NOT NULL) AS champs,
           a.cvss_score AS score_avant, p.cvss_score AS score_apres,
           a.state AS etat_avant, p.state AS etat_apres
    FROM apres p JOIN avant a USING (cve_id) WHERE p.date_updated > a.date_updated""")
by_field = db.execute("""
    SELECT champ, count(*) FROM (SELECT unnest(champs) AS champ FROM diff) GROUP BY 1 ORDER BY 2 DESC""").fetchall()
r.table(["champ modifié", "fiches"], by_field)
none = db.execute("SELECT count(*) FROM diff WHERE len(champs) = 0").fetchall()[0][0]
r.say(f"{none} fiche(s) corrigée(s) sans changement sur ces champs : la correction porte sur des "
      f"parties de la fiche que silver.cve ne résume pas (références, versions de produits, "
      f"enrichissements CISA-ADP…). Elles restent visibles dans bronze.raw_cve (JSON complet).")
ex = db.execute("""
    SELECT cve_id, array_to_string(champs, ', '), score_avant, score_apres, etat_avant, etat_apres
    FROM diff WHERE len(champs) > 0
    ORDER BY (score_avant IS DISTINCT FROM score_apres) DESC, len(champs) DESC, cve_id LIMIT 8""").fetchall()
r.table(["CVE", "champs modifiés", "score avant", "score après", "état avant", "état après"], ex)
counts = db.execute("""
    SELECT count(*) FILTER (WHERE a.cve_id IS NULL),
           count(*) FILTER (WHERE a.cve_id IS NOT NULL AND p.date_updated > a.date_updated)
    FROM apres p LEFT JOIN avant a USING (cve_id)""").fetchall()[0]
r.say(f"Entre les deux versions : **{counts[0]}** CVE nouvelles, **{counts[1]}** fiches corrigées.")

r.step("Les opérations MERGE correspondantes dans le journal de la table")
hist = [e for e in lake.open_table(uri).history() if v_before < e["version"] <= v_after]
r.table(["version", "opération", "lot", "insérées", "mises à jour", "lignes copiées"], [
    (e["version"], e["operation"], e.get("vulnwatch.batch_id"),
     e["operationMetrics"].get("num_target_rows_inserted"),
     e["operationMetrics"].get("num_target_rows_updated"),
     e["operationMetrics"].get("num_target_rows_copied")) for e in sorted(hist, key=lambda e: e["version"])
    if e["operation"] in ("MERGE", "WRITE")])
r.say("« lignes copiées » : delta-rs réécrit le fichier qui contient les lignes modifiées ; "
      "les autres lignes de ce fichier sont recopiées telles quelles (copy-on-write).")

r.conclude(f"Le lot de corrections est passé par bronze puis silver (MERGE). Les deux états "
           f"restent lisibles : version {v_before} (avant) et version {v_after} (après). On peut "
           f"donc prouver, fiche par fiche, ce qui a changé et quand.")
