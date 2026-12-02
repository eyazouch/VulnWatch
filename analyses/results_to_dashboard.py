"""Construit les fichiers du tableau de bord à partir des résultats déjà calculés
(analyses/results/*.csv, produits par `python pipeline.py analyses` sur la couche gold).

Sert quand SeaweedFS n'est pas démarré. Avec SeaweedFS, préférer
`python analyses/export_dashboard.py`, qui relit directement la couche gold.
Écrit analyses/dashboard/*.json au format {"rows": [...], "meta": [...]}.
"""

from __future__ import annotations

import csv
import json
import os
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Par défaut : le rapport livré (docs/analyses.md + analyses/results).
# Avec VW_RESULTS_DIR (posé par export_dashboard.py) : les résultats du jour.
_latest = os.environ.get("VW_RESULTS_DIR")
RES = Path(_latest) / "results" if _latest else ROOT / "analyses" / "results"
REPORT_PATH = Path(_latest) / "analyses.md" if _latest else ROOT / "docs" / "analyses.md"
OUT = ROOT / "analyses" / "dashboard"
CODE = Path(__file__).read_text(encoding="utf-8")
REPORT = REPORT_PATH.read_text(encoding="utf-8")
DAY = REPORT.split("Dernier jour classé : **")[1].split("**")[0]

# fichier de résultats → (jeu de données, colonnes à renommer, colonnes à garder)
FILES = {
    "top_priorities": ("01_top_correctifs_1.csv", {}, None),
    "tiers_today": ("01_top_correctifs_2.csv", {}, None),
    "severity": ("02_cvss_suffit_il.csv", {}, None),
    "vendors": ("03_editeurs_a_risque.csv", {}, None),
    "tiers_by_day": ("04_charge_de_travail_1.csv", {}, None),
    "monthly": ("05_tendance_mensuelle.csv", {}, None),
    "alerts": ("06_alertes_precoces_1.csv", {}, None),
}


def typed(v: str):
    """Les CSV sont du texte : on rend leurs nombres et booléens."""
    if v in ("", "None"):
        return None
    if v in ("True", "False"):
        return v == "True"
    try:
        f = float(v)
        return int(f) if f.is_integer() and "." not in v else f
    except ValueError:
        return v


OUT.mkdir(parents=True, exist_ok=True)
for name, (fname, _, _) in FILES.items():
    with open(RES / fname, encoding="utf-8-sig", newline="") as fh:
        rows = [{k: typed(v) for k, v in r.items()} for r in csv.DictReader(fh, delimiter=";")]
    meta = [
        {"label": "results_to_dashboard.py", "value": CODE, "type": "code", "lang": "python"},
        {"label": "Fichier lu", "value": f"analyses/results/{fname}"},
        {"label": "Produit par", "value": "python pipeline.py analyses (requêtes sur la couche gold, voir docs/analyses.md)"},
        {"label": "Jour classé", "value": DAY},
        {"label": "Converti le", "value": datetime.now().strftime("%d/%m/%Y %H:%M")},
    ]
    (OUT / f"{name}.json").write_text(json.dumps({"rows": rows, "meta": meta}, ensure_ascii=False),
                                      encoding="utf-8")
    print(f"{name}: {len(rows)} lignes, colonnes {list(rows[0]) if rows else []}")
print("jour classé :", DAY)
