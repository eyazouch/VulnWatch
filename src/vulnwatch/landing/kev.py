"""Atterrissage CISA KEV : un instantané JSON par jour (UTC), déposé tel quel."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

from vulnwatch.landing.common import LandingZone, Manifest, download
from vulnwatch.settings import Settings, get_settings

log = logging.getLogger(__name__)


def describe(doc: dict) -> dict:
    vulns = doc.get("vulnerabilities") or []
    return {
        "catalog_version": doc.get("catalogVersion"),
        "date_released": doc.get("dateReleased"),
        "count": doc.get("count", len(vulns)),
        "rows": len(vulns),
        "columns": sorted({k for v in vulns for k in v}),
    }


def run(force: bool = False, settings: Settings | None = None) -> list[Manifest]:
    s = settings or get_settings()
    zone = LandingZone(s)
    day = datetime.now(timezone.utc).date().isoformat()
    key = f"kev/{day}"
    if not force and zone.is_landed(key):
        log.info("[kev] instantané du %s déjà atterri, ignoré (idempotence)", day)
        return []
    url = s.sources["kev"]["url"]
    local = s.cache_dir / "kev" / f"known_exploited_vulnerabilities-{day}.json"
    dl = download(url, local)
    with open(local, encoding="utf-8") as fh:
        info = describe(json.load(fh))

    # Instantané identique à la veille ? On l'atterrit quand même (c'est un relevé
    # quotidien) mais on le signale dans le manifeste.
    previous = [m for m in zone.list_manifests("kev") if m.logical_key != key]
    info["unchanged_since_previous"] = bool(previous) and previous[-1].source_sha256 == dl.sha256

    manifest = Manifest(
        source="kev", logical_key=key, source_url=url, source_sha256=dl.sha256,
        source_bytes=dl.size, fetched_at=dl.fetched_at, extra=info,
    )
    manifest.objects.append(
        zone.put_file(local, f"kev/date={day}/known_exploited_vulnerabilities.json",
                      records=info["rows"]))
    zone.commit(manifest)
    local.unlink(missing_ok=True)
    log.info("[kev] %s atterri : %d vulnérabilités (catalogue %s)",
             day, info["rows"], info["catalog_version"])
    return [manifest]
