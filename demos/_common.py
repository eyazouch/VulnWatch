"""Outillage commun des démonstrations.

Chaque démo affiche ses étapes dans le terminal ET écrit le même contenu dans
docs/demos/<nom>.md : les sorties sont ainsi prêtes à reprendre dans la présentation
(« les six démonstrations lakehouse avec leurs sorties »).
"""

from __future__ import annotations

import sys
import time
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from vulnwatch import lake  # noqa: E402
from vulnwatch.settings import get_settings  # noqa: E402
from vulnwatch.storage import duckdb_connect  # noqa: E402

DOCS = ROOT / "docs" / "demos"


class Report:
    def __init__(self, slug: str, title: str):
        self.slug, self.title = slug, title
        self.lines: list[str] = [f"# {title}", "",
                                 f"_Exécutée le {datetime.now():%d/%m/%Y à %H:%M} "
                                 f"(`python demos/{slug}.py`)._", ""]
        print(f"\n{'=' * 78}\n{title}\n{'=' * 78}")

    def step(self, text: str) -> None:
        print(f"\n▶ {text}")
        self.lines += [f"## {text}", ""]

    def say(self, text: str) -> None:
        print(f"  {text}")
        self.lines += [text, ""]

    def table(self, headers: list[str], rows: list[tuple]) -> None:
        cells = [[_fmt(c) for c in r] for r in rows]
        widths = [max([len(h)] + [len(r[i]) for r in cells]) for i, h in enumerate(headers)]
        print("  " + " │ ".join(h.ljust(w) for h, w in zip(headers, widths)))
        print("  " + "─┼─".join("─" * w for w in widths))
        for r in cells:
            print("  " + " │ ".join(c.ljust(w) for c, w in zip(r, widths)))
        self.lines += ["| " + " | ".join(headers) + " |",
                       "|" + "|".join("---" for _ in headers) + "|"]
        self.lines += ["| " + " | ".join(c.replace("|", "\\|") for c in r) + " |" for r in cells]
        self.lines.append("")

    def code(self, text: str) -> None:
        print("  " + text.replace("\n", "\n  "))
        self.lines += ["```", text, "```", ""]

    def conclude(self, text: str) -> None:
        print(f"\n✔ {text}")
        self.lines += ["## Conclusion", "", text, ""]
        DOCS.mkdir(parents=True, exist_ok=True)
        out = DOCS / f"{self.slug}.md"
        out.write_text("\n".join(self.lines), encoding="utf-8")
        print(f"  (sortie enregistrée dans {out.relative_to(ROOT)})")


def _fmt(v) -> str:
    if v is None:
        return "NULL"
    if isinstance(v, float):
        return f"{v:,.4f}".replace(",", " ").rstrip("0").rstrip(".") if v % 1 else f"{v:,.0f}".replace(",", " ")
    if isinstance(v, int) and not isinstance(v, bool):
        return f"{v:,}".replace(",", " ")
    return str(v)


@contextmanager
def timer(store: dict, key: str):
    t0 = time.perf_counter()
    yield
    store[key] = time.perf_counter() - t0


def con():
    return duckdb_connect()


__all__ = ["Report", "timer", "con", "lake", "get_settings", "ROOT"]
