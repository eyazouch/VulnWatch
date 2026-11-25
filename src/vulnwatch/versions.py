"""Vérification des versions au démarrage.

La pile est imposée par le sujet : un écart de version (même mineur) peut
changer le comportement de delta-rs ou de DuckDB. On refuse donc de démarrer
si une version ne correspond pas exactement.
"""

from __future__ import annotations

import sys
from importlib.metadata import PackageNotFoundError, version

REQUIRED_PACKAGES: dict[str, str] = {
    "deltalake": "1.6.6",
    "duckdb": "2.0.0",
    "pyarrow": "26.0.1",
}
PYTHON_MIN = (3, 11)
PYTHON_MAX = (3, 13)


class VersionError(RuntimeError):
    pass


def collect() -> list[tuple[str, str, str, bool]]:
    """Retourne (composant, attendu, trouvé, ok) pour chaque élément vérifié."""
    rows: list[tuple[str, str, str, bool]] = []
    py = sys.version_info[:2]
    rows.append((
        "python",
        f"{PYTHON_MIN[0]}.{PYTHON_MIN[1]}–{PYTHON_MAX[0]}.{PYTHON_MAX[1]}",
        f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        PYTHON_MIN <= py <= PYTHON_MAX,
    ))
    for name, expected in REQUIRED_PACKAGES.items():
        try:
            found = version(name)
        except PackageNotFoundError:
            found = "absent"
        rows.append((name, expected, found, found == expected))
    return rows


def check(strict: bool = True) -> list[tuple[str, str, str, bool]]:
    rows = collect()
    bad = [r for r in rows if not r[3]]
    if bad and strict:
        details = ", ".join(f"{n} attendu {e} trouvé {f}" for n, e, f, _ in bad)
        raise VersionError(
            f"Versions non conformes : {details}. "
            "Installez l'environnement avec : pip install -r requirements.txt"
        )
    return rows
