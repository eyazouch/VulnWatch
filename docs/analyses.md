# Scénarios d'analyse

_Généré le 26/11/2026 à 20:46 par `python pipeline.py analyses`. Toutes les requêtes portent sur la couche **gold** uniquement. Dernier jour classé : **2026-11-26** ; gold.patch_priority en version 4 (version précédente comparée : 3). Les résultats complets sont dans `analyses/results/` (CSV, séparateur « ; »)._

## 1. Quelles failles corriger en priorité aujourd'hui ?

**Les 20 premières du classement du jour**

```sql
SELECT rank_in_day AS rang, cve_id, vendor_name AS editeur, priority_tier AS niveau,
       priority_score AS score, cvss_score AS cvss, round(epss, 3) AS epss,
       in_kev AS exploitee, ransomware_known AS rancongiciel, sla_days AS delai_j,
       left(title, 70) AS titre
FROM gold.patch_priority WHERE snapshot_date = DATE '<dernier jour>' ORDER BY rank_in_day LIMIT 20
```

| rang | cve_id | editeur | niveau | score | cvss | epss | exploitee | rancongiciel | delai_j | titre |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | CVE-2024-3400 | Palo Alto Networks | P1 | 100 | 10 | 0.93 | oui | oui | 7 | PAN-OS: Arbitrary File Creation Leads to OS Command Injection Vulnerab |
| 2 | CVE-2023-35082 | Ivanti | P1 | 100 | 10 | 0.903 | oui | oui | 7 | — |
| 3 | CVE-2023-46604 | Apache Software Foundation | P1 | 100 | 10 | 0.893 | oui | oui | 7 | Apache ActiveMQ, Apache ActiveMQ Legacy OpenWire Module: Unbounded des |
| 4 | CVE-2023-35078 | Ivanti | P1 | 100 | 10 | 0.853 | oui | oui | 7 | — |
| 5 | CVE-2023-22527 | Atlassian | P1 | 100 | 10 | 0.838 | oui | oui | 7 | — |
| 6 | CVE-2023-22515 | Atlassian | P1 | 100 | 10 | 0.792 | oui | oui | 7 | — |
| 7 | CVE-2024-51378 | CyberPersons | P1 | 100 | 10 | 0.777 | oui | oui | 7 | — |
| 8 | CVE-2024-1709 | ConnectWise | P1 | 100 | 10 | 0.746 | oui | oui | 7 | Authentication bypass using an alternate path or channel |
| 9 | CVE-2023-40044 | Progress Software Corporation | P1 | 100 | 10 | 0.704 | oui | oui | 7 | WS_FTP Server Ad Hoc Transfer Module .NET Deserialization Vulnerabilit |
| 10 | CVE-2023-22518 | Atlassian | P1 | 100 | 10 | 0.66 | oui | oui | 7 | — |
| 11 | CVE-2024-51567 | CyberPersons | P1 | 100 | 10 | 0.606 | oui | oui | 7 | — |
| 12 | CVE-2025-55182 | Meta | P1 | 100 | 10 | 0.538 | oui | oui | 7 | — |
| 13 | CVE-2025-10035 | Fortra | P1 | 100 | 10 | 0.337 | oui | oui | 7 | Deserialization Vulnerability in GoAnywhere MFT's License Servlet |
| 14 | CVE-2025-31324 | SAP_SE | P1 | 100 | 10 | 0.229 | oui | oui | 7 | Missing Authorization check in SAP NetWeaver (Visual Composer developm |
| 15 | CVE-2026-20131 | Cisco | P1 | 100 | 10 | 0.191 | oui | oui | 7 | Cisco Secure Firewall Management Center Software Remote Code Execution |
| 16 | CVE-2025-52691 | SmarterTools | P1 | 100 | 10 | 0.137 | oui | oui | 7 | Upload Arbitrary Files |
| 17 | CVE-2026-15409 | SonicWall | P1 | 100 | 10 | 0.068 | oui | oui | 7 | — |
| 18 | CVE-2024-57726 | SimpleHelp | P1 | 99 | 9.9 | 0.163 | oui | oui | 7 | — |
| 19 | CVE-2026-1731 | BeyondTrust | P1 | 99 | 9.9 | 0.094 | oui | oui | 7 | Remote code execution vulnerability in BeyondTrust Remote Support (RS) |
| 20 | CVE-2024-23692 | rejetto | P1 | 98 | 9.8 | 0.978 | oui | oui | 7 | Rejetto HTTP File Server 2.3m Unauthenticated RCE |

**Volume par niveau ce jour-là**

```sql
SELECT priority_tier AS niveau, count(*) AS cve, round(avg(priority_score), 1) AS score_moyen,
       any_value(sla_days) AS delai_j
FROM gold.patch_priority WHERE snapshot_date = DATE '<dernier jour>' GROUP BY 1 ORDER BY 1
```

| niveau | cve | score_moyen | delai_j |
|---|---|---|---|
| P1 | 767 | 83.9 | 7 |
| P2 | 583 | 23.1 | 14 |
| P3 | 41 526 | 1.3 | 30 |
| P4 | 178 899 | 0.3 | 90 |

**Interprétation.** Les 20 premières places sont toutes des failles déjà exploitées (P1), le plus souvent liées à des rançongiciels et notées 10/10 : CVE-2024-3400 (Palo Alto Networks), puis des failles Ivanti, Apache et Atlassian. Elles concernent des équipements exposés sur Internet (passerelles VPN, pare-feu, serveurs de collaboration), ce qui explique leur exploitation massive. Sur environ 222 000 CVE publiées depuis 2023, seules ~770 sont en P1 et ~580 en P2 : une équipe peut concentrer son effort sur 0,6 % des failles au lieu de suivre le seul score CVSS.

**Limite.** Le classement ne connaît pas le parc de l'organisation : une faille P1 sur un produit qu'elle n'utilise pas ne la concerne pas. Il faudrait croiser avec un inventaire.

## 2. Le score de gravité CVSS suffit-il pour choisir quoi corriger ?

**Exploitation réelle selon la gravité CVSS (dernier jour)**

```sql
SELECT coalesce(cvss_severity, 'SANS SCORE') AS gravite, count(*) AS cve,
       count(*) FILTER (WHERE in_kev) AS exploitees,
       round(100.0 * count(*) FILTER (WHERE in_kev) / count(*), 2) AS pct_exploitees,
       round(100.0 * count(*) FILTER (WHERE epss >= 0.1) / count(*), 2) AS pct_epss_10,
       round(100.0 * count(*) FILTER (WHERE in_kev)
             / sum(count(*) FILTER (WHERE in_kev)) OVER (), 1) AS part_des_exploitees
FROM gold.patch_priority WHERE snapshot_date = DATE '<dernier jour>'
GROUP BY 1 ORDER BY CASE gravite WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2
    WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 4 WHEN 'NONE' THEN 5 ELSE 6 END
```

| gravite | cve | exploitees | pct_exploitees | pct_epss_10 | part_des_exploitees |
|---|---|---|---|---|---|
| CRITICAL | 21 507 | 320 | 1.49 | 2.58 | 41.7 |
| HIGH | 80 046 | 334 | 0.42 | 0.39 | 43.5 |
| MEDIUM | 95 148 | 106 | 0.11 | 0.18 | 13.8 |
| LOW | 8 523 | 4 | 0.05 | 0.04 | 0.5 |
| NONE | 113 | 0 | 0 | 0 | 0 |
| SANS SCORE | 16 438 | 3 | 0.02 | 0.28 | 0.4 |

![Exploitation réelle selon la gravité CVSS (dernier jour)](../analyses/results/02_cvss_suffit_il.svg)

**Interprétation.** Même parmi les failles CRITICAL, seule 1 sur 70 environ (1,5 %) est réellement exploitée, et 2,6 % ont une probabilité EPSS d'au moins 10 %. Corriger d'abord tout ce qui est critique mobiliserait l'équipe sur ~21 500 failles pour en traiter quelques centaines de dangereuses. Surtout, 58 % des failles exploitées ne sont PAS critiques (43 % sont HIGH, 14 % MEDIUM) : une politique « CVSS ≥ 9 d'abord » les laisserait de côté. D'où le score combiné CVSS × EPSS × KEV.

**Limite.** KEV ne recense que les exploitations connues de la CISA (biais vers les produits utilisés par l'administration américaine) ; l'absence de KEV ne prouve pas l'absence d'exploitation.

## 3. Chez quels éditeurs concentrer l'effort de correction ?

**Les 15 éditeurs au risque cumulé le plus élevé (dernier jour)**

```sql
SELECT risk_rank AS rang, vendor_name AS editeur, cve_count AS cve,
       critical_count AS critiques, kev_count AS exploitees,
       ransomware_count AS rancongiciel, p1_count AS p1, p2_count AS p2,
       risk_score AS risque,
       round(100.0 * risk_score / sum(risk_score) OVER (), 1) AS part_du_risque_pct
FROM gold.vendor_risk WHERE snapshot_date = DATE '<dernier jour>' QUALIFY risk_rank <= 15
ORDER BY risk_rank
```

| rang | editeur | cve | critiques | exploitees | rancongiciel | p1 | p2 | risque | part_du_risque_pct |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Microsoft | 8 977 | 436 | 118 | 22 | 118 | 16 | 1.495e+04 | 8.5 |
| 2 | Google | 6 894 | 629 | 41 | 0 | 41 | 2 | 5 159 | 2.9 |
| 3 | Linux | 18 813 | 878 | 16 | 1 | 16 | 1 | 4 928 | 2.8 |
| 4 | Apple | 2 979 | 218 | 44 | 0 | 44 | 0 | 4 395 | 2.5 |
| 5 | Ivanti | 411 | 96 | 28 | 8 | 28 | 15 | 3 657 | 2.1 |
| 6 | Cisco | 1 271 | 125 | 36 | 3 | 36 | 2 | 3 624 | 2.1 |
| 7 | Apache Software Foundation | 2 314 | 433 | 13 | 1 | 13 | 24 | 3 359 | 1.9 |
| 8 | Adobe | 3 509 | 203 | 17 | 2 | 17 | 3 | 3 133 | 1.8 |
| 9 | D-Link | 819 | 103 | 5 | 0 | 5 | 16 | 2 748 | 1.6 |
| 10 | Fortinet | 779 | 70 | 23 | 6 | 23 | 7 | 2 506 | 1.4 |
| 11 | Oracle Corporation | 5 711 | 732 | 10 | 3 | 10 | 1 | 2 505 | 1.4 |
| 12 | IBM | 3 414 | 278 | 3 | 1 | 3 | 1 | 1 539 | 0.9 |
| 13 | Citrix | 70 | 14 | 16 | 3 | 16 | 0 | 1 383 | 0.8 |
| 14 | Tenda | 824 | 55 | 0 | 0 | 0 | 0 | 1 281 | 0.7 |
| 15 | Red Hat | 2 322 | 81 | 1 | 0 | 1 | 7 | 1 233 | 0.7 |

![Les 15 éditeurs au risque cumulé le plus élevé (dernier jour)](../analyses/results/03_editeurs_a_risque.svg)

**Interprétation.** Microsoft arrive largement en tête (8,5 % du risque total) : 118 failles déjà exploitées, dont 22 par des rançongiciels. Linux publie deux fois plus de CVE (18 800) mais n'arrive que 3e : ses failles sont rarement exploitées (16). À l'inverse, Ivanti (411 CVE, 28 exploitées) est 5e et Citrix (70 CVE, 16 exploitées) entre dans le top 15. Le volume de CVE n'est donc pas un bon indicateur de risque ; l'exploitation l'est.

**Limite.** Le risque est attribué à tous les éditeurs cités dans une fiche (une faille de bibliothèque compte chez chacun). Les noms sont normalisés automatiquement : deux filiales ou un changement de nom restent comptés à part.

## 4. Combien de correctifs urgents par jour, et la charge augmente-t-elle ?

**Nombre de CVE en P1 et P2 par jour (30 derniers jours)**

```sql
SELECT snapshot_date AS jour,
       count(*) FILTER (WHERE priority_tier = 'P1') AS p1,
       count(*) FILTER (WHERE priority_tier = 'P2') AS p2,
       count(*) FILTER (WHERE priority_tier IN ('P1', 'P2')) AS urgentes
FROM gold.patch_priority WHERE snapshot_date > DATE '<dernier jour>' - INTERVAL 30 DAY
GROUP BY 1 ORDER BY 1
```

| jour | p1 | p2 | urgentes |
|---|---|---|---|
| 2026-10-28 | 724 | 1 834 | 2 558 |
| 2026-10-29 | 726 | 1 834 | 2 560 |
| 2026-10-30 | 727 | 1 835 | 2 562 |
| 2026-10-31 | 727 | 1 835 | 2 562 |
| 2026-11-01 | 727 | 1 835 | 2 562 |
| 2026-11-02 | 727 | 1 835 | 2 562 |
| 2026-11-03 | 729 | 1 836 | 2 565 |
| 2026-11-04 | 730 | 1 837 | 2 567 |
| 2026-11-05 | 730 | 1 836 | 2 566 |
| 2026-11-06 | 731 | 1 837 | 2 568 |
| 2026-11-07 | 731 | 1 840 | 2 571 |
| 2026-11-08 | 731 | 1 841 | 2 572 |
| 2026-11-09 | 735 | 1 848 | 2 583 |
| 2026-11-10 | 741 | 1 851 | 2 592 |
| 2026-11-11 | 741 | 1 851 | 2 592 |
| 2026-11-12 | 741 | 1 852 | 2 593 |
| 2026-11-13 | 743 | 1 858 | 2 601 |
| 2026-11-14 | 743 | 1 862 | 2 605 |
| 2026-11-15 | 743 | 1 863 | 2 606 |
| 2026-11-16 | 743 | 1 864 | 2 607 |
| 2026-11-17 | 744 | 1 866 | 2 610 |
| 2026-11-18 | 748 | 1 868 | 2 616 |
| 2026-11-19 | 748 | 1 871 | 2 619 |
| 2026-11-20 | 752 | 1 875 | 2 627 |
| 2026-11-21 | 752 | 1 884 | 2 636 |
| … 5 lignes de plus dans `analyses/results/04_charge_de_travail_1.csv` |

![Nombre de CVE en P1 et P2 par jour (30 derniers jours)](../analyses/results/04_charge_de_travail_1.svg)

**Entrées et sorties de P1/P2 sur les 30 jours**

```sql
WITH d AS (SELECT cve_id, snapshot_date, priority_tier IN ('P1', 'P2') AS urgente
           FROM gold.patch_priority WHERE snapshot_date > DATE '<dernier jour>' - INTERVAL 30 DAY),
     f AS (SELECT cve_id, arg_min(urgente, snapshot_date) AS au_debut,
                  arg_max(urgente, snapshot_date) AS a_la_fin FROM d GROUP BY 1)
SELECT count(*) FILTER (WHERE NOT au_debut AND a_la_fin) AS devenues_urgentes,
       count(*) FILTER (WHERE au_debut AND NOT a_la_fin) AS plus_urgentes,
       count(*) FILTER (WHERE au_debut AND a_la_fin) AS restees_urgentes
FROM f
```

| devenues_urgentes | plus_urgentes | restees_urgentes |
|---|---|---|
| 233 | 1 447 | 1 117 |

**Interprétation.** P1 croît lentement et régulièrement (724 → 767 en 30 jours) : une faille entre dans KEV, elle n'en sort pas. P2 reste vers 1 850 jusqu'au 24/11, puis s'effondre à ~580 le 25/11. Ce n'est pas la menace qui a baissé : ce jour-là, la distribution EPSS entière a changé (EPSS moyen 0,0259 → 0,0236, 99e centile 0,53 → 0,41) alors que la version de modèle annoncée est restée v2026.06.15. Un recalibrage non signalé peut donc vider ou remplir la file urgente du jour au lendemain : il faut surveiller la distribution des scores, pas seulement l'étiquette du modèle.

**Limite.** Le stock P1 contient des failles anciennes peut-être déjà corrigées dans l'organisation : sans suivi des correctifs appliqués, on mesure le risque publié, pas la dette réelle de l'équipe. Le seuil P2 (EPSS ≥ 10 %) est sensible aux recalibrages.

## 5. Le volume et la nature des failles publiées évoluent-ils ?

**Publications mensuelles depuis 2023**

```sql
SELECT strftime(published_month, '%Y-%m') AS mois, cve_published AS cve,
       critical_count AS critiques, round(100.0 * critical_count / cve_published, 1) AS pct_critiques,
       cvss_v4_pct AS pct_cvss_v4, kev_count AS exploitees, kev_pct AS pct_exploitees,
       median_days_reserved_to_published AS delai_median_j
FROM gold.cve_trend_monthly ORDER BY published_month
```

| mois | cve | critiques | pct_critiques | pct_cvss_v4 | exploitees | pct_exploitees | delai_median_j |
|---|---|---|---|---|---|---|---|
| 2023-01 | 2 351 | 224 | 9.5 | 0 | 8 | 0.34 | 34 |
| 2023-02 | 2 164 | 232 | 10.7 | 0.23 | 10 | 0.462 | 42 |
| 2023-03 | 2 488 | 227 | 9.1 | 0 | 15 | 0.603 | 36 |
| 2023-04 | 2 302 | 270 | 11.7 | 0.3 | 18 | 0.782 | 40 |
| 2023-05 | 2 420 | 246 | 10.2 | 0.04 | 8 | 0.331 | 42 |
| 2023-06 | 2 395 | 213 | 8.9 | 0 | 17 | 0.71 | 40 |
| 2023-07 | 2 294 | 127 | 5.5 | 0.04 | 15 | 0.654 | 32 |
| 2023-08 | 2 479 | 116 | 4.7 | 0.77 | 16 | 0.645 | 36 |
| 2023-09 | 2 148 | 132 | 6.1 | 0.33 | 22 | 1.024 | 31 |
| 2023-10 | 2 690 | 174 | 6.5 | 0.07 | 19 | 0.706 | 36 |
| 2023-11 | 2 443 | 193 | 7.9 | 0.29 | 11 | 0.45 | 44 |
| 2023-12 | 2 673 | 202 | 7.6 | 0.19 | 9 | 0.337 | 29 |
| 2024-01 | 2 591 | 295 | 11.4 | 0.23 | 15 | 0.579 | 26 |
| 2024-02 | 2 784 | 334 | 12 | 0.22 | 11 | 0.395 | 22 |
| 2024-03 | 3 299 | 293 | 8.9 | 0.27 | 8 | 0.242 | 17 |
| 2024-04 | 3 604 | 285 | 7.9 | 1.47 | 10 | 0.277 | 24 |
| 2024-05 | 4 991 | 401 | 8 | 6.21 | 14 | 0.281 | 27 |
| 2024-06 | 3 080 | 300 | 9.7 | 7.73 | 13 | 0.422 | 26 |
| 2024-07 | 3 113 | 273 | 8.8 | 12.53 | 12 | 0.385 | 22 |
| 2024-08 | 2 895 | 307 | 10.6 | 18.31 | 21 | 0.725 | 16 |
| 2024-09 | 2 514 | 276 | 11 | 15.31 | 13 | 0.517 | 21 |
| 2024-10 | 3 566 | 365 | 10.2 | 14.81 | 17 | 0.477 | 16 |
| 2024-11 | 4 054 | 365 | 9 | 14.45 | 16 | 0.395 | 22 |
| 2024-12 | 3 433 | 297 | 8.7 | 15.53 | 11 | 0.32 | 18 |
| 2025-01 | 4 273 | 379 | 8.9 | 11.63 | 17 | 0.398 | 15 |
| … 22 lignes de plus dans `analyses/results/05_tendance_mensuelle.csv` |

![Publications mensuelles depuis 2023](../analyses/results/05_tendance_mensuelle.svg)

**Interprétation.** Le volume de CVE publiées explose : environ 2 400 par mois en 2023, 4 300 en janvier 2026, puis plus de 15 000 en septembre, octobre et novembre 2026, soit 6 à 7 fois le rythme de 2023. La part des failles critiques reste entre 5 et 12 % : c'est la charge brute qui augmente, pas la gravité moyenne. Le score CVSS v4 passe de quasi 0 % en 2023 à 25-43 % des fiches selon les mois de 2026, sans remplacer v3.1. La part de failles exploitées est plus forte pour 2023 (souvent 0,5 à 1 %) que pour 2026 (0,15 à 0,4 %) : une faille ancienne a eu plus de temps pour être exploitée.

**Limite.** Le dernier mois est incomplet (données jusqu'au 26/11/2026). La part « exploitées » des mois récents est mécaniquement plus faible : il faut attendre pour comparer.

## 6. Quelles failles deviennent dangereuses avant d'être officiellement exploitées ?

**Plus fortes hausses d'EPSS sur 7 jours, hors KEV et hors changement de modèle**

```sql
SELECT cve_id, cvss_score AS cvss, round(epss_7d_ago, 3) AS epss_j_7, round(epss, 3) AS epss_jour,
       round(drift_7d, 3) AS hausse_7j, snapshot_date AS jour, left(title, 60) AS titre
FROM gold.epss_drift
WHERE snapshot_date = DATE '<dernier jour>' AND direction = 'hausse' AND NOT in_kev
  AND NOT model_changed AND published_since_2023 AND drift_7d IS NOT NULL
ORDER BY drift_7d DESC LIMIT 15
```

| cve_id | cvss | epss_j_7 | epss_jour | hausse_7j | jour | titre |
|---|---|---|---|---|---|---|
| CVE-2026-98432 | 9.8 | 0.008 | 0.848 | 0.841 | 2026-11-26 | ipv4: free inet_opt and ireq_opt after an RCU grace period |
| CVE-2024-23624 | 9.6 | 0.071 | 0.695 | 0.624 | 2026-11-26 | D-Link DAP-1650 gena.cgi SUBSCRIBE Command Injection Vulnera |
| CVE-2024-23625 | 9.6 | 0.073 | 0.695 | 0.622 | 2026-11-26 | D-Link DAP-1650 SUBSCRIBE Callback Command Injection Vulnera |
| CVE-2013-10050 | 8.7 | 0.133 | 0.752 | 0.619 | 2026-11-26 | D-Link Devices tools_vct.xgi Authenticated RCE |
| CVE-2026-114938 | 8.1 | 0.008 | 0.593 | 0.585 | 2026-11-26 | — |
| CVE-2026-110264 | 10 | 0.013 | 0.54 | 0.527 | 2026-11-26 | Integer Overflow or Wraparound in GitLab |
| CVE-2023-4873 | 6.3 | 0.221 | 0.713 | 0.492 | 2026-11-26 | Byzoro Smart S45F Multi-Service Secure Gateway Intelligent M |
| CVE-2010-20121 | 9.3 | 0.051 | 0.54 | 0.489 | 2026-11-26 | EasyFTP Server <= 1.7.0.11 CWD Command Stack Buffer Overflow |
| CVE-2025-34117 | 9.3 | 0.208 | 0.694 | 0.486 | 2026-11-26 | Netcore / Netis Routers RCE via UDP Port 53413 Backdoor |
| CVE-2026-123007 | 9.2 | 0.064 | 0.456 | 0.392 | 2026-11-26 | NGINX ngx_http_v2_module vulnerability |
| CVE-2025-34102 | 9.3 | 0.095 | 0.485 | 0.39 | 2026-11-26 | CryptoLog Unauthenticated RCE via SQL Injection and Command  |
| CVE-2013-10048 | 9.3 | 0.166 | 0.513 | 0.347 | 2026-11-26 | D-Link Devices command.php Unauthenticated RCE |
| CVE-2013-10059 | 8.6 | 0.259 | 0.598 | 0.339 | 2026-11-26 | D-Link Routers tools_vct.htm OS Command Injection |
| CVE-2024-12847 | 9.8 | 0.304 | 0.638 | 0.335 | 2026-11-26 | NETGEAR DGN setup.cgi OS Command Injection |
| CVE-2025-34086 | 7.5 | 0.043 | 0.375 | 0.332 | 2026-11-26 | Bolt CMS Authenticated Remote Code Execution via Profile Inj |

**Ces alertes sont-elles déjà en P1/P2 ?**

```sql
SELECT p.priority_tier AS niveau, count(*) AS cve
FROM gold.epss_drift d JOIN gold.patch_priority p ON p.cve_id = d.cve_id AND p.snapshot_date = d.snapshot_date
WHERE d.snapshot_date = DATE '<dernier jour>' AND d.direction = 'hausse' AND NOT d.in_kev
  AND NOT d.model_changed AND d.drift_7d >= 0.10
GROUP BY 1 ORDER BY 1
```

| niveau | cve |
|---|---|
| P2 | 102 |
| P3 | 16 |

**Interprétation.** Des CVE voient leur probabilité d'exploitation bondir de 30 à 84 points en une semaine sans être encore dans KEV (en tête : une faille du noyau Linux, puis des équipements D-Link, Netgear, GitLab, NGINX) : ce sont les signaux faibles qu'une équipe sécurité veut voir avant les attaquants. Ces hausses ont eu lieu malgré le recalibrage du 25/11 qui a fait BAISSER la plupart des scores : elles sont donc d'autant plus significatives. Sur 118 CVE en forte hausse (≥ 10 points), 102 sont déjà en P2 ; les 16 restées en P3 ont un CVSS modéré et méritent un examen manuel.

**Limite.** L'EPSS est un modèle statistique : une hausse n'est pas une preuve d'exploitation. Les seuils de dérive (config/gold.toml) sont arbitraires et à ajuster. Certaines « nouvelles » CVE portent un ancien numéro (CVE-2013-…) : publiées récemment pour d'anciennes failles.

## 7. Qu'est-ce qui a changé dans nos priorités depuis le calcul précédent, et pourquoi ?

> **Fonctionnalité lakehouse démontrée :** voyage dans le temps (time travel) sur gold.patch_priority

**Changements de niveau entre la version précédente et la version actuelle (même jour)**

```sql
WITH a AS (SELECT * FROM gold.patch_priority VERSION AS OF <précédente>), b AS (SELECT * FROM gold.patch_priority WHERE snapshot_date = DATE '<dernier jour>')
SELECT CASE WHEN a.cve_id IS NULL THEN 'nouvelle CVE'
            WHEN b.cve_id IS NULL THEN 'CVE retirée'
            WHEN a.priority_tier <> b.priority_tier THEN a.priority_tier || ' → ' || b.priority_tier
            WHEN a.priority_score <> b.priority_score THEN 'score modifié, même niveau'
            ELSE 'inchangée' END AS changement,
       count(*) AS cve
FROM a FULL JOIN b USING (cve_id) GROUP BY 1 ORDER BY 2 DESC
```

| changement | cve |
|---|---|
| inchangée | 221 761 |
| nouvelle CVE | 14 |

**Exemples : la cause est lue dans les colonnes (CVSS corrigé, EPSS, KEV)**

```sql
WITH a AS (SELECT * FROM gold.patch_priority VERSION AS OF <précédente>), b AS (SELECT * FROM gold.patch_priority WHERE snapshot_date = DATE '<dernier jour>')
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
ORDER BY (a.cve_id IS NULL), b.priority_tier, b.priority_score DESC LIMIT 12
```

| cve_id | niveau_avant | niveau_apres | cvss_avant | cvss_apres | epss_avant | epss_apres | cause |
|---|---|---|---|---|---|---|---|
| CVE-2026-134488 | — | P4 | — | 7.5 | — | — | CVE publiée depuis |
| CVE-2026-135038 | — | P4 | — | 7.5 | — | — | CVE publiée depuis |
| CVE-2026-134713 | — | P4 | — | 7.1 | — | — | CVE publiée depuis |
| CVE-2026-134712 | — | P4 | — | 7.1 | — | — | CVE publiée depuis |
| CVE-2026-134955 | — | P4 | — | 7.1 | — | — | CVE publiée depuis |
| CVE-2026-137436 | — | P4 | — | 6.9 | — | — | CVE publiée depuis |
| CVE-2026-137437 | — | P4 | — | 6.9 | — | — | CVE publiée depuis |
| CVE-2026-135039 | — | P4 | — | 7.1 | — | — | CVE publiée depuis |
| CVE-2026-134714 | — | P4 | — | 7.5 | — | — | CVE publiée depuis |
| CVE-2026-120353 | — | P4 | — | — | — | — | CVE publiée depuis |
| CVE-2026-134470 | — | P4 | — | 7.1 | — | — | CVE publiée depuis |
| CVE-2026-135037 | — | P4 | — | 7.1 | — | — | CVE publiée depuis |

**Interprétation.** En relisant la version précédente de gold.patch_priority (voyage dans le temps), on constate qu'entre les deux derniers calculs du 26/11 les 221 761 lignes du jour sont identiques et que 14 CVE nouvelles, publiées par les deltas de 17 h et 19 h, sont entrées en P4. Aucun niveau n'a changé : on peut l'affirmer avec preuve, pas seulement le supposer. C'est la réponse à un auditeur ou à un responsable qui demande « qu'est-ce qui a changé dans nos priorités depuis ce matin, et pourquoi ? » ; sans historisation, la table aurait simplement été écrasée et la question resterait sans réponse.

**Limite.** La comparaison porte sur deux versions successives de la table gold ; une version supprimée par VACUUM (démo RGPD) n'est plus comparable.

## 8. Le passage au modèle EPSS v4 (17/03/2025) a-t-il bouleversé les priorités ?

> **Fonctionnalité lakehouse démontrée :** historisation par partition et évolution de schéma/version de modèle

**Changements de niveau entre le 16/03/2025 (ancien modèle) et le 17/03/2025 (EPSS v4)**

```sql
WITH a AS (SELECT cve_id, priority_tier, epss_model_version FROM gold.patch_priority WHERE snapshot_date = DATE '2025-03-16'),
     b AS (SELECT cve_id, priority_tier, epss_model_version FROM gold.patch_priority WHERE snapshot_date = DATE '2025-03-17')
SELECT a.priority_tier AS niveau_16_03, b.priority_tier AS niveau_17_03, count(*) AS cve,
       any_value(a.epss_model_version) || ' → ' || any_value(b.epss_model_version) AS modele
FROM a JOIN b USING (cve_id)
WHERE a.priority_tier <> b.priority_tier GROUP BY 1, 2 ORDER BY 3 DESC
```

| niveau_16_03 | niveau_17_03 | cve | modele |
|---|---|---|---|
| P4 | P3 | 4 469 | v2023.03.01 → v2025.03.14 |
| P3 | P2 | 767 | v2023.03.01 → v2025.03.14 |
| P4 | P2 | 693 | v2023.03.01 → v2025.03.14 |
| P3 | P4 | 407 | v2023.03.01 → v2025.03.14 |
| P2 | P3 | 25 | v2023.03.01 → v2025.03.14 |
| P2 | P4 | 18 | v2023.03.01 → v2025.03.14 |

**Variations significatives d'EPSS par jour autour du changement**

```sql
SELECT snapshot_date AS jour, count(*) AS cve_qui_bougent,
       count(*) FILTER (WHERE model_changed) AS dues_au_modele,
       round(avg(abs(drift_1d)), 3) AS variation_moyenne
FROM gold.epss_drift WHERE snapshot_date BETWEEN DATE '2025-03-15' AND DATE '2025-03-20'
GROUP BY 1 ORDER BY 1
```

| jour | cve_qui_bougent | dues_au_modele | variation_moyenne |
|---|---|---|---|
| 2025-03-15 | 120 | 0 | 0.035 |
| 2025-03-16 | 82 | 0 | 0.043 |
| 2025-03-17 | 58 289 | 58 289 | 0.125 |
| 2025-03-18 | 1 559 | 0 | 0.071 |
| 2025-03-19 | 12 994 | 0 | 0.054 |
| 2025-03-20 | 5 322 | 0 | 0.084 |

![Variations significatives d'EPSS par jour autour du changement](../analyses/results/08_changement_modele_epss_2.svg)

**Interprétation.** Le 17/03/2025, 58 289 CVE voient leur EPSS bouger d'au moins un point, contre 82 la veille (×700), alors que la menace réelle n'a pas changé du jour au lendemain : c'est le nouveau modèle. 6 379 failles changent de niveau de priorité ce jour-là : surtout P4 → P3 (4 469), et 1 460 entrées en P2 pour seulement 43 sorties. EPSS v4 a donc relevé le risque d'une partie des failles. Une équipe qui aurait suivi les variations brutes aurait reçu une avalanche de fausses alertes ; la colonne model_changed de gold.epss_drift permet de les écarter. Le 19/03, 12 994 CVE bougent encore sans changement de version : le nouveau modèle s'est stabilisé sur plusieurs jours.

**Limite.** Le classement de mars 2025 est recalculé avec les fiches CVE d'aujourd'hui (scores et éditeurs actuels) : seul l'EPSS et KEV sont « datés ». Pour rejouer exactement l'état de l'époque, il faudrait aussi les fiches CVE de mars 2025.
