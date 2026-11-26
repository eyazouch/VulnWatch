"""Les 8 scénarios d'analyse (étape 5 de l'énoncé). Ils n'interrogent QUE la couche gold.

Chaque scénario : question métier, une ou plusieurs requêtes SQL (DuckDB), interprétation,
limite. Marqueurs dans le SQL :
    {pp} {vr} {trend} {drift}  → gold.patch_priority, vendor_risk, cve_trend_monthly, epss_drift
    {day}                      → dernier jour classé
    {pp_prev}                  → gold.patch_priority à la VERSION PRÉCÉDENTE (voyage dans le temps),
                                 limitée au dernier jour
L'interprétation est rédigée à partir des résultats du 26/11/2026 (voir docs/analyses.md) ;
les chiffres du rapport, eux, sont recalculés à chaque exécution.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Query:
    title: str
    sql: str
    chart: dict | None = None     # {"type": "bar"|"line", "x": col, "y": [cols], "label": …}


@dataclass(frozen=True)
class Scenario:
    number: int
    slug: str
    question: str
    queries: list[Query]
    interpretation: str
    limit: str
    lakehouse: str | None = None   # fonctionnalité lakehouse démontrée
    tags: list[str] = field(default_factory=list)


SCENARIOS = [
    Scenario(
        1, "top_correctifs",
        "Quelles failles corriger en priorité aujourd'hui ?",
        [Query("Les 20 premières du classement du jour", """
            SELECT rank_in_day AS rang, cve_id, vendor_name AS editeur, priority_tier AS niveau,
                   priority_score AS score, cvss_score AS cvss, round(epss, 3) AS epss,
                   in_kev AS exploitee, ransomware_known AS rancongiciel, sla_days AS delai_j,
                   left(title, 70) AS titre
            FROM {pp} WHERE snapshot_date = DATE '{day}' ORDER BY rank_in_day LIMIT 20"""),
         Query("Volume par niveau ce jour-là", """
            SELECT priority_tier AS niveau, count(*) AS cve, round(avg(priority_score), 1) AS score_moyen,
                   any_value(sla_days) AS delai_j
            FROM {pp} WHERE snapshot_date = DATE '{day}' GROUP BY 1 ORDER BY 1""")],
        interpretation=(
            "Les 20 premières places sont toutes des failles déjà exploitées (P1), le plus souvent "
            "liées à des rançongiciels et notées 10/10 : CVE-2024-3400 (Palo Alto Networks), puis "
            "des failles Ivanti, Apache et Atlassian. Elles concernent des équipements exposés sur "
            "Internet (passerelles VPN, pare-feu, serveurs de collaboration), ce qui explique leur "
            "exploitation massive. Sur environ 222 000 CVE publiées depuis 2023, seules ~770 sont "
            "en P1 et ~580 en P2 : une équipe peut concentrer son effort sur 0,6 % des failles au "
            "lieu de suivre le seul score CVSS."),
        limit=(
            "Le classement ne connaît pas le parc de l'organisation : une faille P1 sur un produit "
            "qu'elle n'utilise pas ne la concerne pas. Il faudrait croiser avec un inventaire."),
    ),
    Scenario(
        2, "cvss_suffit_il",
        "Le score de gravité CVSS suffit-il pour choisir quoi corriger ?",
        [Query("Exploitation réelle selon la gravité CVSS (dernier jour)", """
            SELECT coalesce(cvss_severity, 'SANS SCORE') AS gravite, count(*) AS cve,
                   count(*) FILTER (WHERE in_kev) AS exploitees,
                   round(100.0 * count(*) FILTER (WHERE in_kev) / count(*), 2) AS pct_exploitees,
                   round(100.0 * count(*) FILTER (WHERE epss >= 0.1) / count(*), 2) AS pct_epss_10,
                   round(100.0 * count(*) FILTER (WHERE in_kev)
                         / sum(count(*) FILTER (WHERE in_kev)) OVER (), 1) AS part_des_exploitees
            FROM {pp} WHERE snapshot_date = DATE '{day}'
            GROUP BY 1 ORDER BY CASE gravite WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2
                WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 4 WHEN 'NONE' THEN 5 ELSE 6 END""",
               chart={"type": "bar", "x": "gravite", "y": ["pct_exploitees", "pct_epss_10"],
                      "label": "% des CVE de chaque gravité"})],
        interpretation=(
            "Même parmi les failles CRITICAL, seule 1 sur 70 environ (1,5 %) est réellement "
            "exploitée, et 2,6 % ont une probabilité EPSS d'au moins 10 %. Corriger d'abord tout "
            "ce qui est critique mobiliserait l'équipe sur ~21 500 failles pour en traiter "
            "quelques centaines de dangereuses. Surtout, 58 % des failles exploitées ne sont PAS "
            "critiques (43 % sont HIGH, 14 % MEDIUM) : une politique « CVSS ≥ 9 d'abord » les "
            "laisserait de côté. D'où le score combiné CVSS × EPSS × KEV."),
        limit=(
            "KEV ne recense que les exploitations connues de la CISA (biais vers les produits "
            "utilisés par l'administration américaine) ; l'absence de KEV ne prouve pas l'absence "
            "d'exploitation."),
    ),
    Scenario(
        3, "editeurs_a_risque",
        "Chez quels éditeurs concentrer l'effort de correction ?",
        [Query("Les 15 éditeurs au risque cumulé le plus élevé (dernier jour)", """
            SELECT risk_rank AS rang, vendor_name AS editeur, cve_count AS cve,
                   critical_count AS critiques, kev_count AS exploitees,
                   ransomware_count AS rancongiciel, p1_count AS p1, p2_count AS p2,
                   risk_score AS risque,
                   round(100.0 * risk_score / sum(risk_score) OVER (), 1) AS part_du_risque_pct
            FROM {vr} WHERE snapshot_date = DATE '{day}' QUALIFY risk_rank <= 15
            ORDER BY risk_rank""",
               chart={"type": "bar", "x": "editeur", "y": ["risque"], "label": "risque cumulé"})],
        interpretation=(
            "Microsoft arrive largement en tête (8,5 % du risque total) : 118 failles déjà "
            "exploitées, dont 22 par des rançongiciels. Linux publie deux fois plus de CVE "
            "(18 800) mais n'arrive que 3e : ses failles sont rarement exploitées (16). À "
            "l'inverse, Ivanti (411 CVE, 28 exploitées) est 5e et Citrix (70 CVE, 16 exploitées) "
            "entre dans le top 15. Le volume de CVE n'est donc pas un bon indicateur de risque ; "
            "l'exploitation l'est."),
        limit=(
            "Le risque est attribué à tous les éditeurs cités dans une fiche (une faille de "
            "bibliothèque compte chez chacun). Les noms sont normalisés automatiquement : deux "
            "filiales ou un changement de nom restent comptés à part."),
    ),
    Scenario(
        4, "charge_de_travail",
        "Combien de correctifs urgents par jour, et la charge augmente-t-elle ?",
        [Query("Nombre de CVE en P1 et P2 par jour (30 derniers jours)", """
            SELECT snapshot_date AS jour,
                   count(*) FILTER (WHERE priority_tier = 'P1') AS p1,
                   count(*) FILTER (WHERE priority_tier = 'P2') AS p2,
                   count(*) FILTER (WHERE priority_tier IN ('P1', 'P2')) AS urgentes
            FROM {pp} WHERE snapshot_date > DATE '{day}' - INTERVAL 30 DAY
            GROUP BY 1 ORDER BY 1""",
               chart={"type": "line", "x": "jour", "y": ["p1", "p2"], "label": "CVE urgentes par jour"}),
         Query("Entrées et sorties de P1/P2 sur les 30 jours", """
            WITH d AS (SELECT cve_id, snapshot_date, priority_tier IN ('P1', 'P2') AS urgente
                       FROM {pp} WHERE snapshot_date > DATE '{day}' - INTERVAL 30 DAY),
                 f AS (SELECT cve_id, arg_min(urgente, snapshot_date) AS au_debut,
                              arg_max(urgente, snapshot_date) AS a_la_fin FROM d GROUP BY 1)
            SELECT count(*) FILTER (WHERE NOT au_debut AND a_la_fin) AS devenues_urgentes,
                   count(*) FILTER (WHERE au_debut AND NOT a_la_fin) AS plus_urgentes,
                   count(*) FILTER (WHERE au_debut AND a_la_fin) AS restees_urgentes
            FROM f""")],
        interpretation=(
            "P1 croît lentement et régulièrement (724 → 767 en 30 jours) : une faille entre dans "
            "KEV, elle n'en sort pas. P2 reste vers 1 850 jusqu'au 24/11, puis s'effondre à ~580 "
            "le 25/11. Ce n'est pas la menace qui a baissé : ce jour-là, la distribution EPSS "
            "entière a changé (EPSS moyen 0,0259 → 0,0236, 99e centile 0,53 → 0,41) alors que la "
            "version de modèle annoncée est restée v2026.06.15. Un recalibrage non signalé peut "
            "donc vider ou remplir la file urgente du jour au lendemain : il faut surveiller la "
            "distribution des scores, pas seulement l'étiquette du modèle."),
        limit=(
            "Le stock P1 contient des failles anciennes peut-être déjà corrigées dans "
            "l'organisation : sans suivi des correctifs appliqués, on mesure le risque publié, pas "
            "la dette réelle de l'équipe. Le seuil P2 (EPSS ≥ 10 %) est sensible aux recalibrages."),
    ),
    Scenario(
        5, "tendance_mensuelle",
        "Le volume et la nature des failles publiées évoluent-ils ?",
        [Query("Publications mensuelles depuis 2023", """
            SELECT strftime(published_month, '%Y-%m') AS mois, cve_published AS cve,
                   critical_count AS critiques, round(100.0 * critical_count / cve_published, 1) AS pct_critiques,
                   cvss_v4_pct AS pct_cvss_v4, kev_count AS exploitees, kev_pct AS pct_exploitees,
                   median_days_reserved_to_published AS delai_median_j
            FROM {trend} ORDER BY published_month""",
               chart={"type": "bar", "x": "mois", "y": ["cve"], "label": "CVE publiées par mois"})],
        interpretation=(
            "Le volume de CVE publiées explose : environ 2 400 par mois en 2023, 4 300 en janvier "
            "2026, puis plus de 15 000 en septembre, octobre et novembre 2026, soit 6 à 7 fois "
            "le rythme de 2023. La part des failles critiques reste entre 5 et 12 % : c'est la "
            "charge brute qui augmente, pas la gravité moyenne. Le score CVSS v4 passe de quasi "
            "0 % en 2023 à 25-43 % des fiches selon les mois de 2026, sans remplacer v3.1. La "
            "part de failles exploitées est plus forte pour 2023 (souvent 0,5 à 1 %) que pour "
            "2026 (0,15 à 0,4 %) : une faille ancienne a eu plus de temps pour être exploitée."),
        limit=(
            "Le dernier mois est incomplet (données jusqu'au 26/11/2026). La part « exploitées » "
            "des mois récents est mécaniquement plus faible : il faut attendre pour comparer."),
    ),
    Scenario(
        6, "alertes_precoces",
        "Quelles failles deviennent dangereuses avant d'être officiellement exploitées ?",
        [Query("Plus fortes hausses d'EPSS sur 7 jours, hors KEV et hors changement de modèle", """
            SELECT cve_id, cvss_score AS cvss, round(epss_7d_ago, 3) AS epss_j_7, round(epss, 3) AS epss_jour,
                   round(drift_7d, 3) AS hausse_7j, snapshot_date AS jour, left(title, 60) AS titre
            FROM {drift}
            WHERE snapshot_date = DATE '{day}' AND direction = 'hausse' AND NOT in_kev
              AND NOT model_changed AND published_since_2023 AND drift_7d IS NOT NULL
            ORDER BY drift_7d DESC LIMIT 15"""),
         Query("Ces alertes sont-elles déjà en P1/P2 ?", """
            SELECT p.priority_tier AS niveau, count(*) AS cve
            FROM {drift} d JOIN {pp} p ON p.cve_id = d.cve_id AND p.snapshot_date = d.snapshot_date
            WHERE d.snapshot_date = DATE '{day}' AND d.direction = 'hausse' AND NOT d.in_kev
              AND NOT d.model_changed AND d.drift_7d >= 0.10
            GROUP BY 1 ORDER BY 1""")],
        interpretation=(
            "Des CVE voient leur probabilité d'exploitation bondir de 30 à 84 points en une "
            "semaine sans être encore dans KEV (en tête : une faille du noyau Linux, puis des "
            "équipements D-Link, Netgear, GitLab, NGINX) : ce sont les signaux faibles qu'une "
            "équipe sécurité veut voir avant les attaquants. Ces hausses ont eu lieu malgré le "
            "recalibrage du 25/11 qui a fait BAISSER la plupart des scores : elles sont donc "
            "d'autant plus significatives. Sur 118 CVE en forte hausse (≥ 10 points), 102 sont "
            "déjà en P2 ; les 16 restées en P3 ont un CVSS modéré et méritent un examen manuel."),
        limit=(
            "L'EPSS est un modèle statistique : une hausse n'est pas une preuve d'exploitation. "
            "Les seuils de dérive (config/gold.toml) sont arbitraires et à ajuster. Certaines "
            "« nouvelles » CVE portent un ancien numéro (CVE-2013-…) : publiées récemment pour "
            "d'anciennes failles."),
    ),
    Scenario(
        7, "audit_changements",
        "Qu'est-ce qui a changé dans nos priorités depuis le calcul précédent, et pourquoi ?",
        [Query("Changements de niveau entre la version précédente et la version actuelle (même jour)", """
            WITH a AS (SELECT * FROM {pp_prev}), b AS (SELECT * FROM {pp} WHERE snapshot_date = DATE '{day}')
            SELECT CASE WHEN a.cve_id IS NULL THEN 'nouvelle CVE'
                        WHEN b.cve_id IS NULL THEN 'CVE retirée'
                        WHEN a.priority_tier <> b.priority_tier THEN a.priority_tier || ' → ' || b.priority_tier
                        WHEN a.priority_score <> b.priority_score THEN 'score modifié, même niveau'
                        ELSE 'inchangée' END AS changement,
                   count(*) AS cve
            FROM a FULL JOIN b USING (cve_id) GROUP BY 1 ORDER BY 2 DESC"""),
         Query("Exemples : la cause est lue dans les colonnes (CVSS corrigé, EPSS, KEV)", """
            WITH a AS (SELECT * FROM {pp_prev}), b AS (SELECT * FROM {pp} WHERE snapshot_date = DATE '{day}')
            SELECT b.cve_id, a.priority_tier AS niveau_avant, b.priority_tier AS niveau_apres,
                   a.cvss_score AS cvss_avant, b.cvss_score AS cvss_apres,
                   round(a.epss, 3) AS epss_avant, round(b.epss, 3) AS epss_apres,
                   CASE WHEN a.cve_id IS NULL THEN 'CVE publiée depuis'
                        WHEN a.cvss_score IS DISTINCT FROM b.cvss_score THEN 'fiche CVE corrigée'
                        WHEN a.in_kev <> b.in_kev THEN 'entrée dans KEV'
                        WHEN a.epss IS DISTINCT FROM b.epss THEN 'EPSS recalculé'
                        ELSE 'autre' END AS cause
            FROM b LEFT JOIN a USING (cve_id)
            WHERE a.cve_id IS NULL OR a.priority_tier <> b.priority_tier OR a.priority_score <> b.priority_score
            ORDER BY (a.cve_id IS NULL), b.priority_tier, b.priority_score DESC LIMIT 12""")],
        interpretation=(
            "En relisant la version précédente de gold.patch_priority (voyage dans le temps), on "
            "constate qu'entre les deux derniers calculs du 26/11 les 221 761 lignes du jour sont "
            "identiques et que 14 CVE nouvelles, publiées par les deltas de 17 h et 19 h, sont "
            "entrées en P4. Aucun niveau n'a changé : on peut l'affirmer avec preuve, pas seulement "
            "le supposer. C'est la réponse à un auditeur ou à un responsable qui demande « qu'est-ce "
            "qui a changé dans nos priorités depuis ce matin, et pourquoi ? » ; sans historisation, "
            "la table aurait simplement été écrasée et la question resterait sans réponse."),
        limit=(
            "La comparaison porte sur deux versions successives de la table gold ; une version "
            "supprimée par VACUUM (démo RGPD) n'est plus comparable."),
        lakehouse="voyage dans le temps (time travel) sur gold.patch_priority",
    ),
    Scenario(
        8, "changement_modele_epss",
        "Le passage au modèle EPSS v4 (17/03/2025) a-t-il bouleversé les priorités ?",
        [Query("Changements de niveau entre le 16/03/2025 (ancien modèle) et le 17/03/2025 (EPSS v4)", """
            WITH a AS (SELECT cve_id, priority_tier, epss_model_version FROM {pp} WHERE snapshot_date = DATE '2025-03-16'),
                 b AS (SELECT cve_id, priority_tier, epss_model_version FROM {pp} WHERE snapshot_date = DATE '2025-03-17')
            SELECT a.priority_tier AS niveau_16_03, b.priority_tier AS niveau_17_03, count(*) AS cve,
                   any_value(a.epss_model_version) || ' → ' || any_value(b.epss_model_version) AS modele
            FROM a JOIN b USING (cve_id)
            WHERE a.priority_tier <> b.priority_tier GROUP BY 1, 2 ORDER BY 3 DESC"""),
         Query("Variations significatives d'EPSS par jour autour du changement", """
            SELECT snapshot_date AS jour, count(*) AS cve_qui_bougent,
                   count(*) FILTER (WHERE model_changed) AS dues_au_modele,
                   round(avg(abs(drift_1d)), 3) AS variation_moyenne
            FROM {drift} WHERE snapshot_date BETWEEN DATE '2025-03-15' AND DATE '2025-03-20'
            GROUP BY 1 ORDER BY 1""",
               chart={"type": "bar", "x": "jour", "y": ["cve_qui_bougent"],
                      "label": "CVE dont l'EPSS bouge d'au moins 1 point"})],
        interpretation=(
            "Le 17/03/2025, 58 289 CVE voient leur EPSS bouger d'au moins un point, contre 82 la "
            "veille (×700), alors que la menace réelle n'a pas changé du jour au lendemain : c'est "
            "le nouveau modèle. 6 379 failles changent de niveau de priorité ce jour-là : surtout "
            "P4 → P3 (4 469), et 1 460 entrées en P2 pour seulement 43 sorties. EPSS v4 a donc "
            "relevé le risque d'une partie des failles. Une équipe qui aurait suivi les variations "
            "brutes aurait reçu une avalanche de fausses alertes ; la colonne model_changed de "
            "gold.epss_drift permet de les écarter. Le 19/03, 12 994 CVE bougent encore sans "
            "changement de version : le nouveau modèle s'est stabilisé sur plusieurs jours."),
        limit=(
            "Le classement de mars 2025 est recalculé avec les fiches CVE d'aujourd'hui (scores "
            "et éditeurs actuels) : seul l'EPSS et KEV sont « datés ». Pour rejouer exactement "
            "l'état de l'époque, il faudrait aussi les fiches CVE de mars 2025."),
        lakehouse="historisation par partition et évolution de schéma/version de modèle",
    ),
]
