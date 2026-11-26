"""Atterrissage CVE List V5 (github.com/CVEProject/cvelistV5).

Deux types de fichiers dans les releases GitHub :
- base complète du jour : <date>_all_CVEs_at_midnight.zip.zip (~674 Mo, zip dans un zip) ;
- delta horaire : <date>_delta_CVEs_at_<HHMM>Z.zip (~2 Mo). Les deltas sont CUMULATIFS
  depuis minuit UTC (vérifié : le delta de 22h contient toutes les fiches du delta de 19h).

Seule transformation faite dès l'atterrissage (demandée par le sujet) : on ne garde que les
fiches publiées depuis `published_since`. Le contenu de chaque fiche est conservé tel quel
(une fiche JSON par ligne, NDJSON compressé gzip), sans renommer ni aplatir aucun champ.
"""

from __future__ import annotations

import gzip
import json
import logging
import re
import zipfile
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

from vulnwatch.landing.common import (
    Download,
    LandingZone,
    Manifest,
    download,
    http_get_json,
    sha256_file,
    utc_now,
)
from vulnwatch.settings import Settings, get_settings

log = logging.getLogger(__name__)

CVE_FILE_RE = re.compile(r"(?:^|/)CVE-\d{4}-\d{4,}\.json$")
BASELINE_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})_all_CVEs_at_midnight\.zip\.zip$")
DELTA_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})_delta_CVEs_at_(\d{4})Z\.zip$")


# ---------------------------------------------------------------------------
# Filtre « publiées depuis » (fonction pure, testée dans tests/test_landing_cve.py)
# ---------------------------------------------------------------------------
def reference_date(record: dict) -> str | None:
    """Date utilisée pour le filtre : datePublished ; à défaut (fiche REJECTED
    jamais publiée) dateReserved. Retourne 'AAAA-MM-JJ' ou None."""
    meta = record.get("cveMetadata") or {}
    value = meta.get("datePublished") or meta.get("dateReserved")
    if not value or len(value) < 10:
        return None
    return value[:10]


def keep_record(record: dict, since: str) -> bool:
    ref = reference_date(record)
    return ref is not None and ref >= since


# ---------------------------------------------------------------------------
# Lecture des zips
# ---------------------------------------------------------------------------
def iter_cve_records(zip_path: Path, work_dir: Path) -> Iterator[tuple[str, bytes]]:
    """Parcourt toutes les fiches CVE d'un zip, en gérant le zip imbriqué de la base
    complète (on extrait le zip intérieur sur disque, jamais en mémoire)."""
    with zipfile.ZipFile(zip_path) as outer:
        names = outer.namelist()
        inner_zips = [n for n in names if n.lower().endswith(".zip")]
        if inner_zips and not any(CVE_FILE_RE.search(n) for n in names):
            for inner_name in inner_zips:
                inner_path = work_dir / Path(inner_name).name
                if not inner_path.exists():
                    log.info("  extraction du zip intérieur %s", inner_name)
                    with outer.open(inner_name) as src, open(inner_path, "wb") as dst:
                        while chunk := src.read(1024 * 1024):
                            dst.write(chunk)
                yield from iter_cve_records(inner_path, work_dir)
            return
        for name in names:
            if CVE_FILE_RE.search(name):
                yield name, outer.read(name)


@dataclass
class FilterStats:
    seen: int = 0
    kept: int = 0
    dropped_old: int = 0
    unreadable: int = 0
    data_versions: dict | None = None
    states: dict | None = None

    def as_dict(self) -> dict:
        return {
            "seen": self.seen,
            "kept": self.kept,
            "dropped_before_cutoff": self.dropped_old,
            "unreadable": self.unreadable,
            "data_versions": self.data_versions or {},
            "states": self.states or {},
        }


def write_filtered_parts(
    records: Iterable[tuple[str, bytes]],
    since: str,
    out_dir: Path,
    records_per_file: int,
) -> tuple[list[tuple[Path, int]], FilterStats]:
    """Écrit les fiches retenues en NDJSON.gz par paquets. Retourne [(fichier, nb)], stats."""
    out_dir.mkdir(parents=True, exist_ok=True)
    stats = FilterStats(data_versions={}, states={})
    parts: list[tuple[Path, int]] = []
    fh = None
    count_in_part = 0

    def open_part():
        path = out_dir / f"part-{len(parts):05d}.ndjson.gz"
        parts.append((path, 0))
        return gzip.open(path, "wt", encoding="utf-8", compresslevel=6)

    try:
        for _name, raw in records:
            stats.seen += 1
            try:
                rec = json.loads(raw)
            except (json.JSONDecodeError, UnicodeDecodeError):
                stats.unreadable += 1
                continue
            if not keep_record(rec, since):
                stats.dropped_old += 1
                continue
            if fh is None or count_in_part >= records_per_file:
                if fh is not None:
                    fh.close()
                    parts[-1] = (parts[-1][0], count_in_part)
                fh = open_part()
                count_in_part = 0
            fh.write(json.dumps(rec, ensure_ascii=False, separators=(",", ":")))
            fh.write("\n")
            count_in_part += 1
            stats.kept += 1
            dv = str(rec.get("dataVersion"))
            stats.data_versions[dv] = stats.data_versions.get(dv, 0) + 1
            st = str((rec.get("cveMetadata") or {}).get("state"))
            stats.states[st] = stats.states.get(st, 0) + 1
            if stats.seen % 50000 == 0:
                log.info("  … %d fiches lues, %d retenues", stats.seen, stats.kept)
    finally:
        if fh is not None:
            fh.close()
            parts[-1] = (parts[-1][0], count_in_part)
    return parts, stats


# ---------------------------------------------------------------------------
# Découverte des releases GitHub
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ReleaseAsset:
    kind: str           # baseline | delta
    day: str            # AAAA-MM-JJ
    hour: str | None    # HHMM pour un delta
    name: str
    url: str
    size: int
    tag: str


def list_assets(settings: Settings | None = None, day: str | None = None,
                max_pages: int = 6) -> list[ReleaseAsset]:
    """Liste les fichiers des releases, page par page (30 releases ≈ 30 heures).
    S'arrête dès que la base du jour voulu (ou, sans jour, une base quelconque) est
    trouvée ET qu'une release plus ancienne que ce jour a été vue : tous ses deltas
    sont alors connus. Limite le quota de l'API GitHub (60 appels/h sans compte)."""
    s = settings or get_settings()
    api = s.sources["cve"]["releases_api"]
    assets: dict[str, ReleaseAsset] = {}
    for page in range(1, max_pages + 1):
        releases = http_get_json(f"{api}?per_page=30&page={page}", s.http_retries)
        if not releases:
            break
        for rel in releases:  # type: ignore[union-attr]
            for a in rel.get("assets", []):
                name = a["name"]
                if m := BASELINE_RE.match(name):
                    # la même base est republiée dans chaque release du jour : on garde la 1re vue
                    assets.setdefault(name, ReleaseAsset(
                        "baseline", m.group(1), None, name,
                        a["browser_download_url"], a["size"], rel["tag_name"]))
                elif m := DELTA_RE.match(name):
                    assets[name] = ReleaseAsset(
                        "delta", m.group(1), m.group(2), name,
                        a["browser_download_url"], a["size"], rel["tag_name"])
        days_with_base = {a.day for a in assets.values() if a.kind == "baseline"}
        target = day or (max(days_with_base) if days_with_base else None)
        oldest_seen = min((a.day for a in assets.values()), default=None)
        if target in days_with_base and oldest_seen is not None and oldest_seen < target:
            break
    return sorted(assets.values(), key=lambda x: (x.day, x.kind, x.hour or ""))


def pick_assets(
    assets: list[ReleaseAsset], day: str | None, delta_count: int
) -> tuple[ReleaseAsset | None, list[ReleaseAsset]]:
    """Choisit la base complète du jour `day` (par défaut le plus récent) et les
    `delta_count` derniers deltas du même jour, dans l'ordre chronologique."""
    baselines = [a for a in assets if a.kind == "baseline"]
    if day is None and baselines:
        day = max(b.day for b in baselines)
    baseline = next((b for b in baselines if b.day == day), None)
    deltas = sorted(
        (a for a in assets if a.kind == "delta" and a.day == day), key=lambda a: a.hour or ""
    )
    return baseline, (deltas[-delta_count:] if delta_count > 0 else [])


# ---------------------------------------------------------------------------
# Atterrissage
# ---------------------------------------------------------------------------
def logical_key(asset: ReleaseAsset) -> str:
    if asset.kind == "baseline":
        return f"cve/baseline/{asset.day}"
    return f"cve/delta/{asset.day}/{asset.hour}Z"


def land_asset(zone: LandingZone, asset: ReleaseAsset, force: bool = False) -> Manifest | None:
    s = zone.settings
    key = logical_key(asset)
    if not force and zone.is_landed(key):
        log.info("[cve] %s déjà atterri, ignoré (idempotence)", key)
        return None

    cache = s.cache_dir / "cve" / asset.day
    zip_path = cache / asset.name
    if zip_path.exists() and zip_path.stat().st_size == asset.size:
        log.info("[cve] %s déjà en cache local", asset.name)
        dl = Download(asset.url, zip_path, sha256_file(zip_path), asset.size, utc_now())
    else:
        log.info("[cve] téléchargement %s (%.1f Mo)", asset.name, asset.size / 1e6)
        dl = download(asset.url, zip_path)

    since = s.sources["cve"]["published_since"]
    part_dir = cache / (f"parts-{asset.hour}Z" if asset.hour else "parts-baseline")
    for old in part_dir.glob("part-*.ndjson.gz"):
        old.unlink()
    log.info("[cve] filtrage des fiches publiées depuis %s", since)
    parts, stats = write_filtered_parts(
        iter_cve_records(zip_path, cache), since, part_dir, s.sources["cve"]["records_per_file"]
    )

    if asset.kind == "baseline":
        rel_dir = f"cve/baseline/date={asset.day}"
    else:
        rel_dir = f"cve/delta/date={asset.day}/hour={asset.hour}Z"
    manifest = Manifest(
        source="cve",
        logical_key=key,
        source_url=asset.url,
        source_sha256=dl.sha256,
        source_bytes=dl.size,
        fetched_at=dl.fetched_at,
        extra={"release_tag": asset.tag, "kind": asset.kind, "filter": {
            "published_since": since, **stats.as_dict()}},
    )
    for path, n in parts:
        manifest.objects.append(zone.put_file(path, f"{rel_dir}/{path.name}", records=n))
    zone.commit(manifest)
    log.info("[cve] %s : %d fiches lues, %d retenues → %d fichier(s)",
             key, stats.seen, stats.kept, len(parts))

    # On libère le disque : seuls les zips delta (petits) restent en cache.
    if asset.kind == "baseline":
        for p in cache.glob("*.zip"):
            if p.name != asset.name:
                p.unlink(missing_ok=True)
    return manifest


def run(
    day: str | None = None,
    delta_count: int | None = None,
    baseline: bool = True,
    force: bool = False,
    settings: Settings | None = None,
) -> list[Manifest]:
    s = settings or get_settings()
    zone = LandingZone(s)
    if delta_count is None:
        delta_count = int(s.sources["cve"]["default_delta_count"])
    assets = list_assets(s, day)
    base, deltas = pick_assets(assets, day, delta_count)
    if base is None:
        available = sorted({a.day for a in assets if a.kind == "baseline"})
        raise SystemExit(
            f"Aucune base CVE pour le {day}. Jours disponibles dans les releases : "
            f"{', '.join(available) or 'aucun'}"
        )
    done: list[Manifest] = []
    targets = ([base] if baseline else []) + deltas
    for asset in targets:
        m = land_asset(zone, asset, force=force)
        if m:
            done.append(m)
    log.info("[cve] terminé : %d unité(s) atterrie(s), %d déjà présente(s)",
             len(done), len(targets) - len(done))
    return done
