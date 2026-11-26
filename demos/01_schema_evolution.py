"""Démo 1 — Évolution de schéma.

La table bronze.raw_epss a été créée par le lot EPSS du 01/06/2021 (colonnes cve, epss).
Le lot du 01/06/2022 apporte trois colonnes nouvelles (percentile, model_version,
score_date) : schema_mode="merge" les ajoute à la table SANS réécrire les lots antérieurs.
"""

from _common import Report, con, lake

r = Report("01_schema_evolution", "Démo 1 — Évolution de schéma (bronze.raw_epss)")
uri = lake.table_uri("bronze", "raw_epss")
db = con()

r.step("Colonnes de la table, version par version (voyage dans le temps)")
v0 = lake.open_table(uri, version=0)
v1 = lake.open_table(uri, version=1)
cols0 = [f.name for f in v0.schema().fields]
cols1 = [f.name for f in v1.schema().fields]
r.table(["version", "lot ajouté", "colonnes"], [
    (0, "epss_2021-06-01", ", ".join(cols0)),
    (1, "epss_2022-06-01", ", ".join(cols1)),
])
r.say(f"Colonnes apparues en version 1 : **{', '.join(c for c in cols1 if c not in cols0)}**.")

r.step("Ce que le journal Delta a enregistré pour la version 1")
h = {e["version"]: e for e in lake.open_table(uri).history()}[1]
r.table(["opération", "mode", "lot", "lignes ajoutées", "fichiers ajoutés"], [(
    h["operation"], h["operationParameters"].get("mode"), h.get("vulnwatch.batch_id"),
    h["operationMetrics"].get("num_added_rows"), h["operationMetrics"].get("num_added_files"))])
r.say("Aucun fichier du lot 2021 n'a été réécrit : seule la définition du schéma a changé "
      "dans le journal. C'est ce qui rend l'évolution de schéma quasi gratuite.")

r.step("Lecture de la table actuelle : les lots anciens lisent la colonne à NULL")
rows = db.execute(f"""
    SELECT _batch_id, count(*) AS lignes, count(percentile) AS avec_percentile,
           count(*) - count(percentile) AS percentile_null, any_value(model_version) AS modele
    FROM delta_scan('{uri}')
    WHERE _batch_id IN ('epss_2021-06-01', 'epss_2022-06-01', 'epss_2026-11-26')
    GROUP BY 1 ORDER BY 1""").fetchall()
r.table(["lot", "lignes", "avec percentile", "percentile NULL", "modèle"], rows)

r.step("Pourquoi NULL et pas 0 ?")
q = db.execute(f"""
    SELECT round(avg(percentile), 4), round(avg(coalesce(percentile, 0)), 4),
           count(*) FILTER (WHERE coalesce(percentile, 0) = 0)
    FROM delta_scan('{uri}') WHERE _batch_id IN ('epss_2021-06-01', 'epss_2022-06-01')""").fetchall()[0]
r.table(["calcul sur les lots 2021 + 2022", "valeur"], [
    ("percentile moyen avec NULL (valeur inconnue exclue)", q[0]),
    ("percentile moyen si l'on avait mis 0", q[1]),
    ("lignes qui seraient « au percentile 0 »", q[2]),
])
r.say("Le percentile n'existait pas en 2021 : la valeur est INCONNUE, pas nulle. Avec 0, les "
      "67 159 failles de 2021 seraient déclarées « les moins risquées de toutes » et la moyenne "
      "serait faussée. NULL est exclu des moyennes et se repère (IS NULL) : c'est le choix juste.")

r.step("Deuxième évolution réelle : CVSS v4 dans les fiches CVE")
trend = lake.table_uri("gold", "cve_trend_monthly")
rows = db.execute(f"""
    SELECT CAST(year(published_month) AS VARCHAR) AS annee, sum(cve_published) AS cve,
           round(sum(cve_published * cvss_v4_pct) / sum(cve_published), 1) AS pct_cvss_v4
    FROM delta_scan('{trend}') GROUP BY 1 ORDER BY 1""").fetchall()
r.table(["année", "CVE publiées", "% avec CVSS v4"], rows)
r.say("Le bloc cvssV4_0 apparaît dans les fiches à partir de 2023 et progresse chaque année. "
      "Les fiches sans CVSS v4 lisent has_cvss_v4 = false et gardent leur score v3.1.")

r.conclude("La table a accepté de nouvelles colonnes sans casser les lots existants ni les "
           "réécrire (version 0 → 1). Les lots antérieurs lisent ces colonnes à NULL, qui "
           "signifie « inconnu » ; 0 aurait été une fausse information.")
