"""Droit à l'effacement (RGPD, article 17) : effacer le nom d'une personne PARTOUT.

Les fiches CVE citent des chercheurs dans containers.cna.credits (nom, parfois e-mail ou
profil). Une personne peut demander l'effacement de son nom. Il faut alors :

1. le remplacer par « [effacé RGPD] » dans toutes les couches :
   - zone d'atterrissage (fichiers NDJSON.gz réécrits, manifestes mis à jour) ;
   - cache local des téléchargements (supprimé : il contient les fichiers d'origine) ;
   - bronze.raw_cve (record_json), silver.cve (credits, titre, description),
     silver.quarantine (payload), gold.patch_priority et gold.epss_drift (title) ;
2. constater que l'ancienne version Delta contient ENCORE le nom (voyage dans le temps) ;
3. VACUUM : supprimer physiquement les anciens fichiers ;
4. tenir un registre (meta.erasure_register) qui ne contient PAS le nom, seulement son
   empreinte sha256 : le registre ne doit pas lui-même conserver la donnée effacée.

Limite assumée : la source (CVE List V5) publie toujours le nom. Un nouvel atterrissage le
ramènerait ; il faudrait une liste de suppression appliquée à l'ingestion, à accès restreint.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import logging
import re
import shutil
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import pyarrow as pa
import pyarrow.compute as pc

from vulnwatch import lake
from vulnwatch.landing.common import LandingZone, Manifest, sha256_file, utc_now
from vulnwatch.settings import Settings, get_settings

log = logging.getLogger(__name__)
REPLACEMENT = "[effacé RGPD]"

REGISTER_SCHEMA = pa.schema([
    ("request_id", pa.string()),
    ("subject_sha256", pa.string()),          # empreinte du nom, jamais le nom lui-même
    ("reason", pa.string()),
    ("requested_at", pa.timestamp("us", tz="UTC")),
    ("rows_rewritten", pa.int64()),
    ("tables", pa.list_(pa.string())),
    ("versions", pa.string()),                # JSON : table → [version avant, version après]
    ("landing_files_rewritten", pa.int64()),
    ("cache_files_deleted", pa.int64()),
    ("vacuumed_at", pa.timestamp("us", tz="UTC")),
    ("vacuum_files_removed", pa.int64()),
    ("status", pa.string()),                  # erased | vacuumed (une ligne par événement)
])


@dataclass(frozen=True)
class Target:
    layer: str
    name: str
    text_columns: tuple[str, ...]            # colonnes texte où chercher / remplacer
    credits: bool = False                    # colonne credits (liste de structures) ?

    @property
    def full(self) -> str:
        return f"{self.layer}.{self.name}"


TARGETS = [
    Target("bronze", "raw_cve", ("record_json",)),
    Target("silver", "cve", ("title", "description"), credits=True),
    Target("silver", "quarantine", ("payload",)),
    Target("gold", "patch_priority", ("title",)),
    Target("gold", "epss_drift", ("title",)),
]


def subject_hash(name: str) -> str:
    return hashlib.sha256(name.strip().casefold().encode("utf-8")).hexdigest()


def mask(name: str) -> str:
    """« Jane Doe » → « J*** D*** » : pour les journaux et les rapports."""
    return " ".join(w[0] + "***" for w in name.split() if w)


def _check_name(name: str) -> str:
    name = name.strip()
    if len(name) < 5:
        raise ValueError("nom trop court : risque d'effacer d'autres données (5 caractères minimum)")
    return name


# ---------------------------------------------------------------------------
# Compter les occurrences (version courante ou ancienne)
# ---------------------------------------------------------------------------
def count_in_table(t: Target, name: str, settings: Settings | None = None,
                   version: int | None = None) -> int | None:
    """Nombre de lignes qui contiennent le nom. None si la table (ou la version) n'existe pas."""
    try:
        dt = lake.open_table(lake.table_uri(t.layer, t.name, settings), settings, version=version)
    except Exception:            # version demandée introuvable
        return None
    if dt is None:
        return None
    pattern = re.escape(name)
    dataset = dt.to_pyarrow_dataset()
    if not t.credits:
        # lecture en flux, filtrée : mémoire bornée même sur 6,9 millions de lignes
        cond = None
        for c in t.text_columns:
            # un filtre exclut déjà les valeurs NULL : pas besoin de les remplacer
            e = pc.match_substring_regex(pc.field(c), pattern, ignore_case=True)
            cond = e if cond is None else (cond | e)
        return dataset.count_rows(filter=cond)
    table = dataset.to_table(columns=list(t.text_columns) + ["credits"])
    hit = pa.array([False] * table.num_rows)
    for c in t.text_columns:
        hit = pc.or_(hit, pc.fill_null(pc.match_substring_regex(table.column(c), pattern,
                                                                ignore_case=True), False))
    credits = table.column("credits").combine_chunks()
    values = pc.list_flatten(credits)
    parents = pc.list_parent_indices(credits)
    found = pc.fill_null(pc.match_substring_regex(pc.struct_field(values, "value"), pattern,
                                                  ignore_case=True), False)
    rows_with = set(pc.filter(parents, found).to_pylist())
    hit = pc.or_(hit, pa.array([i in rows_with for i in range(table.num_rows)]))
    return pc.sum(hit.cast(pa.int64())).as_py() or 0


def count_in_landing(name: str, settings: Settings | None = None) -> int:
    rx = re.compile(re.escape(name), re.IGNORECASE)
    n = 0
    for f in _landing_cve_files(settings):
        with gzip.open(f, "rt", encoding="utf-8") as fh:
            n += sum(1 for line in fh if rx.search(line))
    return n


def _landing_cve_files(settings: Settings | None) -> list[Path]:
    root = (settings or get_settings()).landing_dir / "cve"
    return sorted(root.rglob("*.ndjson.gz")) if root.exists() else []


# ---------------------------------------------------------------------------
# Effacer
# ---------------------------------------------------------------------------
@dataclass
class ErasureResult:
    request_id: str
    subject_sha256: str
    rows: dict[str, int] = field(default_factory=dict)              # table → lignes réécrites
    versions: dict[str, tuple[int, int]] = field(default_factory=dict)
    landing_files: int = 0
    cache_files: int = 0


def _sql_regex(name: str) -> str:
    return re.escape(name).replace("'", "''")


def _erase_table(t: Target, name: str, request_id: str, settings: Settings) -> tuple[int, int, int] | None:
    uri = lake.table_uri(t.layer, t.name, settings)
    dt = lake.open_table(uri, settings)
    if dt is None or not count_in_table(t, name, settings):
        return None
    before = dt.version()
    rx = _sql_regex(name)
    props = {"vulnwatch.erasure_request": request_id}
    if t.credits:
        # silver.cve : la colonne credits est une liste de structures → recalcul des lignes
        # concernées dans DuckDB, puis MERGE (une transaction).
        from vulnwatch.silver.common import session
        con = session(settings)
        cond = " OR ".join([f"regexp_matches({c}, '{rx}', 'i')" for c in t.text_columns] +
                           [f"len(list_filter(credits, lambda x: regexp_matches(x.value, '{rx}', 'i'))) > 0"])
        repl = REPLACEMENT.replace("'", "''")
        rows = con.sql(f"""
            SELECT * REPLACE (
                list_transform(credits, lambda x: struct_pack(lang := x.lang, type := x.type,
                    value := regexp_replace(x.value, '{rx}', '{repl}', 'gi'))) AS credits,
                {", ".join(f"regexp_replace({c}, '{rx}', '{repl}', 'gi') AS {c}" for c in t.text_columns)})
            FROM delta_scan('{uri}') WHERE {cond}""").to_arrow_table()
        con.close()
        _, metrics = lake.merge_upsert(uri, rows, ["cve_id"], settings=settings, commit_properties=props)
        n = metrics.get("num_target_rows_updated", rows.num_rows)
    else:
        from deltalake import CommitProperties
        pred = " OR ".join(f"regexp_like({c}, '{rx}', 'i')" for c in t.text_columns)
        updates = {c: f"regexp_replace({c}, '{rx}', '{REPLACEMENT}', 'gi')" for c in t.text_columns}
        metrics = dt.update(updates=updates, predicate=pred,
                            commit_properties=CommitProperties(custom_metadata=props))
        dt.update_incremental()
        n = metrics.get("num_updated_rows", 0)
    after = lake.open_table(uri, settings).version()
    return n, before, after


def _erase_landing(name: str, request_id: str, settings: Settings) -> int:
    """Réécrit les fichiers NDJSON.gz qui contiennent le nom et met à jour leurs manifestes."""
    rx = re.compile(re.escape(name), re.IGNORECASE)
    zone = LandingZone(settings)
    rewritten: dict[str, tuple[str, int]] = {}
    for f in _landing_cve_files(settings):
        with gzip.open(f, "rt", encoding="utf-8") as fh:
            lines = fh.readlines()
        if not any(rx.search(line) for line in lines):
            continue
        tmp = f.with_name(f.name + ".part")
        with gzip.open(tmp, "wt", encoding="utf-8", compresslevel=6) as out:
            out.writelines(rx.sub(REPLACEMENT, line) for line in lines)
        tmp.replace(f)
        key = f.relative_to(zone.root).as_posix()
        rewritten[key] = (sha256_file(f), f.stat().st_size)
    if rewritten:
        for m in zone.list_manifests("cve"):
            touched = [o for o in m.objects if o.key in rewritten]
            for o in touched:
                o.sha256, o.bytes = rewritten[o.key]
            if touched:
                m.extra.setdefault("erasures", []).append(
                    {"request_id": request_id, "at": utc_now(), "files": [o.key for o in touched]})
                path = zone.manifest_path(m.logical_key)
                path.write_text(m.to_json(), encoding="utf-8")   # landed_at d'origine conservé
    return len(rewritten)


def _purge_cache(settings: Settings) -> int:
    """Le cache garde les zips d'origine (avec le nom) : on le supprime, il se re-télécharge."""
    root = settings.cache_dir / "cve"
    if not root.exists():
        return 0
    n = sum(1 for p in root.rglob("*") if p.is_file())
    shutil.rmtree(root)
    return n


def erase(name: str, reason: str = "demande d'effacement (RGPD art. 17)",
          settings: Settings | None = None) -> ErasureResult:
    """Étapes 1 et 4 : efface le nom partout (sans VACUUM) et l'inscrit au registre."""
    s = settings or get_settings()
    name = _check_name(name)
    res = ErasureResult(request_id=uuid.uuid4().hex[:12], subject_sha256=subject_hash(name))
    for t in TARGETS:
        out = _erase_table(t, name, res.request_id, s)
        if out:
            n, before, after = out
            res.rows[t.full], res.versions[t.full] = n, (before, after)
            log.info("[effacement] %s : %d ligne(s) réécrite(s), version %d → %d", t.full, n, before, after)
    res.landing_files = _erase_landing(name, res.request_id, s)
    res.cache_files = _purge_cache(s)
    row = {"request_id": res.request_id, "subject_sha256": res.subject_sha256, "reason": reason,
           "requested_at": datetime.now(timezone.utc), "rows_rewritten": sum(res.rows.values()),
           "tables": sorted(res.rows), "versions": json.dumps(res.versions),
           "landing_files_rewritten": res.landing_files, "cache_files_deleted": res.cache_files,
           "vacuumed_at": None, "vacuum_files_removed": None, "status": "erased"}
    lake.append_rows(lake.table_uri("meta", "erasure_register", s),
                     pa.Table.from_pylist([row], schema=REGISTER_SCHEMA), s)
    return res


def vacuum(res: ErasureResult, settings: Settings | None = None) -> int:
    """Étape 3 : VACUUM sans délai de rétention sur les tables modifiées, puis registre."""
    s = settings or get_settings()
    removed = 0
    for full in res.rows:
        layer, name = full.split(".")
        dt = lake.open_table(lake.table_uri(layer, name, s), s)
        files = dt.vacuum(retention_hours=0, enforce_retention_duration=False, dry_run=False)
        removed += len(files)
        log.info("[effacement] VACUUM %s : %d fichier(s) supprimé(s) physiquement", full, len(files))
    # Le registre est un journal d'événements : on AJOUTE une ligne « vacuumed »
    # (on ne modifie pas la ligne « erased », qui reste la preuve de la première étape).
    now = datetime.now(timezone.utc)
    row = {"request_id": res.request_id, "subject_sha256": res.subject_sha256,
           "reason": "VACUUM (suppression physique des anciennes versions)", "requested_at": now,
           "rows_rewritten": sum(res.rows.values()), "tables": sorted(res.rows),
           "versions": json.dumps(res.versions), "landing_files_rewritten": res.landing_files,
           "cache_files_deleted": res.cache_files, "vacuumed_at": now,
           "vacuum_files_removed": removed, "status": "vacuumed"}
    lake.append_rows(lake.table_uri("meta", "erasure_register", s),
                     pa.Table.from_pylist([row], schema=REGISTER_SCHEMA), s)
    return removed
