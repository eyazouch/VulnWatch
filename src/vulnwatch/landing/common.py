"""Briques communes de la zone d'atterrissage.

- Téléchargement HTTP en flux (sans tout charger en mémoire), avec reprises
  et calcul du sha256 à la volée.
- Dépôt des fichiers dans s3://<bucket>/landing/...
- Manifeste JSON par « unité logique » atterrie (un jour EPSS, un instantané KEV,
  une base CVE, un delta CVE) : c'est lui qui rend l'atterrissage idempotent.
"""

from __future__ import annotations

import hashlib
import json
import logging
import shutil
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import pyarrow.fs as pafs

from vulnwatch import __version__
from vulnwatch.settings import Settings, get_settings
from vulnwatch.storage import ensure_bucket, s3_filesystem

log = logging.getLogger(__name__)

USER_AGENT = f"vulnwatch-lakehouse/{__version__} (projet etudiant)"
CHUNK = 1024 * 1024


class NotPublishedYet(Exception):
    """La source répond 404 : le fichier n'existe pas (encore)."""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------
@dataclass
class Download:
    url: str
    path: Path
    sha256: str
    size: int
    fetched_at: str


def http_get_json(url: str, retries: int = 4) -> object:
    req = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"}
    )
    return json.loads(_open_with_retries(req, retries).read())


def download(url: str, dest: Path, retries: int | None = None) -> Download:
    """Télécharge url vers dest en flux. Écrit d'abord dans dest.part (pas de
    fichier tronqué en cas de coupure), puis renomme."""
    retries = get_settings().http_retries if retries is None else retries
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    for attempt in range(1, retries + 1):
        h = hashlib.sha256()
        size = 0
        try:
            with _open_with_retries(req, 1) as resp, open(tmp, "wb") as out:
                total = int(resp.headers.get("Content-Length") or 0)
                next_log = 100 * CHUNK
                while chunk := resp.read(CHUNK):
                    out.write(chunk)
                    h.update(chunk)
                    size += len(chunk)
                    if total > 200 * CHUNK and size >= next_log:
                        log.info("  … %d / %d Mo", size // CHUNK, total // CHUNK)
                        next_log += 100 * CHUNK
            tmp.replace(dest)
            return Download(url, dest, h.hexdigest(), size, utc_now())
        except NotPublishedYet:
            tmp.unlink(missing_ok=True)
            raise
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            tmp.unlink(missing_ok=True)
            if attempt == retries:
                raise
            wait = 2 ** attempt
            log.warning("échec %s (%s), nouvel essai dans %ss", url, exc, wait)
            time.sleep(wait)
    raise RuntimeError("inaccessible")  # pour le vérificateur de types


def _open_with_retries(req: urllib.request.Request, retries: int):
    for attempt in range(1, retries + 1):
        try:
            return urllib.request.urlopen(req, timeout=60)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise NotPublishedYet(req.full_url) from exc
            if exc.code < 500 and exc.code != 429 or attempt == retries:
                raise
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            if attempt == retries:
                raise
        time.sleep(2 ** attempt)
    raise RuntimeError("inaccessible")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(CHUNK):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Manifeste + dépôt S3
# ---------------------------------------------------------------------------
@dataclass
class LandedObject:
    key: str
    sha256: str
    bytes: int
    records: int | None = None


@dataclass
class Manifest:
    source: str                 # cve | epss | kev
    logical_key: str            # ex. epss/2025-03-17, cve/delta/2026-11-25/2200Z
    source_url: str
    source_sha256: str
    source_bytes: int
    fetched_at: str
    objects: list[LandedObject] = field(default_factory=list)
    landed_at: str = ""
    pipeline_version: str = __version__
    extra: dict = field(default_factory=dict)

    def to_json(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False, indent=2)

    @classmethod
    def from_json(cls, text: str) -> "Manifest":
        data = json.loads(text)
        data["objects"] = [LandedObject(**o) for o in data.get("objects", [])]
        return cls(**data)


class LandingZone:
    """Écrit dans s3://<bucket>/landing/... et tient les manifestes."""

    def __init__(self, settings: Settings | None = None, fs: pafs.FileSystem | None = None):
        self.settings = settings or get_settings()
        cfg = self.settings.sources["landing"]
        self.prefix = cfg["prefix"].strip("/")
        self.manifest_prefix = cfg["manifest_prefix"].strip("/")
        self.bucket = self.settings.s3.bucket
        if fs is None:
            ensure_bucket(self.settings)
            fs = s3_filesystem(self.settings)
        self.fs = fs

    # -- chemins -------------------------------------------------------------
    def object_path(self, relative_key: str) -> str:
        return f"{self.bucket}/{self.prefix}/{relative_key.lstrip('/')}"

    def manifest_path(self, logical_key: str) -> str:
        safe = logical_key.strip("/").replace(":", "")
        return f"{self.bucket}/{self.manifest_prefix}/{safe}.json"

    # -- idempotence ---------------------------------------------------------
    def get_manifest(self, logical_key: str) -> Manifest | None:
        path = self.manifest_path(logical_key)
        if self.fs.get_file_info(path).type == pafs.FileType.NotFound:
            return None
        with self.fs.open_input_stream(path) as fh:
            return Manifest.from_json(fh.read().decode("utf-8"))

    def is_landed(self, logical_key: str) -> bool:
        return self.get_manifest(logical_key) is not None

    # -- écriture ------------------------------------------------------------
    def put_file(self, local: Path, relative_key: str, records: int | None = None) -> LandedObject:
        path = self.object_path(relative_key)
        parent = path.rsplit("/", 1)[0]
        self.fs.create_dir(parent, recursive=True)
        with open(local, "rb") as src, self.fs.open_output_stream(path) as dst:
            shutil.copyfileobj(src, dst, CHUNK)
        return LandedObject(
            key=path.split("/", 1)[1],
            sha256=sha256_file(local),
            bytes=local.stat().st_size,
            records=records,
        )

    def commit(self, manifest: Manifest) -> Manifest:
        """Écrit le manifeste EN DERNIER : un atterrissage interrompu n'a pas de
        manifeste et sera donc refait au prochain lancement."""
        manifest.landed_at = utc_now()
        path = self.manifest_path(manifest.logical_key)
        self.fs.create_dir(path.rsplit("/", 1)[0], recursive=True)
        with self.fs.open_output_stream(path) as dst:
            dst.write(manifest.to_json().encode("utf-8"))
        return manifest

    def list_manifests(self, source: str | None = None) -> list[Manifest]:
        base = f"{self.bucket}/{self.manifest_prefix}"
        if source:
            base = f"{base}/{source}"
        selector = pafs.FileSelector(base, recursive=True, allow_not_found=True)
        out: list[Manifest] = []
        for info in self.fs.get_file_info(selector):
            if info.type == pafs.FileType.File and info.path.endswith(".json"):
                with self.fs.open_input_stream(info.path) as fh:
                    out.append(Manifest.from_json(fh.read().decode("utf-8")))
        return sorted(out, key=lambda m: m.logical_key)
