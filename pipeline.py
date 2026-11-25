"""Point d'entrée unique de VulnWatch.

    python pipeline.py check            # versions + SeaweedFS
    python pipeline.py run              # pipeline complet
    python pipeline.py ingest epss      # une seule source vers l'atterrissage
    python pipeline.py landing-status   # inventaire de l'atterrissage
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from vulnwatch.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
