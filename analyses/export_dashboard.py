"""Rafraîchit les fichiers du tableau de bord VulnWatch à partir de la couche gold.

Usage (environnement activé, SeaweedFS démarré) :
    python analyses/export_dashboard.py
1. relance les scénarios d'analyse sur la couche gold (= python pipeline.py analyses) ;
2. convertit leurs résultats en analyses/dashboard/*.json (results_to_dashboard.py).
Les deux étapes utilisent les mêmes requêtes que docs/analyses.md : mêmes colonnes, mêmes chiffres.
Ensuite, téléverser les nouveaux fichiers dans le tableau de bord en ligne.
"""

import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from vulnwatch import analysis  # noqa: E402

analysis.run()
runpy.run_path(str(ROOT / "analyses" / "results_to_dashboard.py"), run_name="__main__")
