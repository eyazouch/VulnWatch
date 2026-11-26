"""Couche bronze : tables Delta brutes raw_cve, raw_epss, raw_kev."""

from __future__ import annotations

from vulnwatch.bronze.common import BatchResult, run_source
from vulnwatch.settings import Settings


def sources():
    from vulnwatch.bronze import cve, epss, kev
    return {"kev": kev.SOURCE, "epss": epss.SOURCE, "cve": cve.SOURCE}


def run(which: str = "all", force: bool = False, settings: Settings | None = None
        ) -> dict[str, list[BatchResult]]:
    srcs = sources()
    names = list(srcs) if which == "all" else [which]
    return {n: run_source(srcs[n], force=force, settings=settings) for n in names}
