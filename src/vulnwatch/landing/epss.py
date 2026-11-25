"""Atterrissage EPSS : un fichier epss_scores-AAAA-MM-JJ.csv.gz par jour, déposé tel quel.

Formats réels rencontrés (gérés plus tard en bronze, pas ici) :
- 2021 : pas de ligne de commentaire, colonnes cve,epss seulement (constaté le 25/11/2026 :
  le fichier du 01/06/2021 a bien une ligne d'en-tête « cve,epss ») ;
- dès 2022 : ligne « #model_version:...,score_date:... » puis en-tête cve,epss,percentile ;
- 17/03/2025 : model_version passe de v2023.03.01 à v2025.03.14 (EPSS v4) ;
- constaté en 2026 : nouveau modèle v2026.06.15 (fichier du 24/11/2026).
Le cas « aucun en-tête » reste géré par parse_header par prudence.
Le manifeste note la première ligne du fichier pour tracer ces changements.
"""

from __future__ import annotations

import gzip
import logging
from datetime import date, timedelta
from pathlib import Path

from vulnwatch.landing.common import LandingZone, Manifest, NotPublishedYet, download
from vulnwatch.settings import Settings, get_settings

log = logging.getLogger(__name__)


def parse_header(first_lines: list[str]) -> dict:
    """Décrit le format d'un fichier EPSS à partir de ses deux premières lignes."""
    info: dict = {"model_version": None, "score_date": None, "has_comment": False,
                  "columns": None}
    lines = [ln.strip() for ln in first_lines if ln.strip()]
    if not lines:
        return info
    idx = 0
    if lines[0].startswith("#"):
        info["has_comment"] = True
        for part in lines[0].lstrip("#").split(","):
            k, _, v = part.partition(":")
            if k.strip() in ("model_version", "score_date"):
                info[k.strip()] = v.strip()
        idx = 1
    if idx < len(lines):
        first = lines[idx].split(",")
        if first and first[0].lower() == "cve":
            info["columns"] = [c.strip() for c in first]
        else:
            info["columns"] = None  # pas d'en-tête (format 2021)
            info["n_fields"] = len(first)
    return info


def peek_header(path: Path) -> dict:
    with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
        return parse_header([fh.readline(), fh.readline()])


def target_dates(settings: Settings, recent_days: int | None = None,
                 extra: list[str] | None = None, today: date | None = None) -> list[str]:
    cfg = settings.sources["epss"]
    days = set(cfg.get("snapshot_dates", []))
    n = cfg.get("recent_days", 30) if recent_days is None else recent_days
    t = today or date.today()
    days.update((t - timedelta(days=i)).isoformat() for i in range(n))
    days.update(extra or [])
    return sorted(days)


def land_day(zone: LandingZone, day: str, force: bool = False) -> Manifest | None:
    key = f"epss/{day}"
    if not force and zone.is_landed(key):
        log.debug("[epss] %s déjà atterri", day)
        return None
    url = zone.settings.sources["epss"]["url_template"].format(date=day)
    local = zone.settings.cache_dir / "epss" / f"epss_scores-{day}.csv.gz"
    try:
        dl = download(url, local)
    except NotPublishedYet:
        log.warning("[epss] %s pas (encore) publié, ignoré", day)
        return None
    header = peek_header(local)
    manifest = Manifest(
        source="epss", logical_key=key, source_url=url, source_sha256=dl.sha256,
        source_bytes=dl.size, fetched_at=dl.fetched_at, extra={"day": day, "format": header},
    )
    manifest.objects.append(zone.put_file(local, f"epss/date={day}/{local.name}"))
    zone.commit(manifest)
    local.unlink(missing_ok=True)
    log.info("[epss] %s atterri (%.1f Mo, modèle %s)", day, dl.size / 1e6,
             header.get("model_version") or "inconnu/2021")
    return manifest


def run(recent_days: int | None = None, dates: list[str] | None = None,
        force: bool = False, settings: Settings | None = None) -> list[Manifest]:
    s = settings or get_settings()
    zone = LandingZone(s)
    days = sorted(set(dates)) if dates else target_dates(s, recent_days)
    done = [m for d in days if (m := land_day(zone, d, force))]
    log.info("[epss] terminé : %d jour(s) atterri(s), %d déjà présent(s) ou absent(s)",
             len(done), len(days) - len(done))
    return done
