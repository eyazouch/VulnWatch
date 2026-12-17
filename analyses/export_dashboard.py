"""Rafraîchit les fichiers du tableau de bord VulnWatch à partir de la couche gold.

Usage (environnement activé, SeaweedFS démarré) :
    python analyses/export_dashboard.py
1. relance les scénarios d'analyse sur la couche gold, mais écrit leurs résultats dans
   analyses/dashboard/latest/ (jamais versionné) : le rapport livré, docs/analyses.md,
   et ses interprétations datées ne sont pas modifiés ;
2. convertit ces résultats en analyses/dashboard/*.json (results_to_dashboard.py).
Les requêtes sont les mêmes que celles de docs/analyses.md : mêmes colonnes.
Ensuite, téléverser les nouveaux fichiers dans le tableau de bord en ligne.
"""

import os
import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from vulnwatch import analysis  # noqa: E402

LATEST = ROOT / "analyses" / "dashboard" / "latest"
analysis.run(results_dir=LATEST / "results", report_path=LATEST / "analyses.md")
os.environ["VW_RESULTS_DIR"] = str(LATEST)
runpy.run_path(str(ROOT / "analyses" / "results_to_dashboard.py"), run_name="__main__")
