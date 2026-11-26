"""Briques communes de la zone d'atterrissage.

- Téléchargement HTTP en flux (sans tout charger en mémoire), avec reprises
  et calcul du sha256 à la volée.
- Dépôt des fichiers dans la zone d'atterrissage, sur disque (data/landing/ par défaut),
  hors du stockage objet : les tables Delta (bronze, silver, gold, meta) vont dans
  SeaweedFS, les fichiers bruts restent sur le disque, comme sur le schéma de l'énoncé.
- Manifeste JSON par « unité logique » atterrie (un jour EPSS, un instantané KEV,
  une base CVE, un delta CVE) : c'est lui qui rend l'atterrissage idempotent.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import logging
import shutil
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from vulnwatch import __version__
from vulnwatch.settings import Settings, get_settings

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


# Erreurs réseau « passagères » : on réessaie toute la requête (ouverture ET lecture).
# Constaté le 26/11/2026 : une lecture interrompue par le serveur (WinError 10054)
# n'était pas réessayée, et une connexion très lente a bloqué le pipeline près de 2 h.
class StalledTransfer(TimeoutError):
    """Le transfert dure plus que MAX_TRANSFER_S : on le coupe et on réessaie."""


TRANSIENT_ERRORS = (urllib.error.URLError, TimeoutError, ConnectionError,
                    http.client.HTTPException)
SOCKET_TIMEOUT_S = 60          # silence maximal entre deux paquets
MAX_TRANSFER_S = 20 * 60       # durée maximale d'un transfert (~700 Mo à 0,6 Mo/s)


def _open(req: urllib.request.Request):
    try:
        return urllib.request.urlopen(req, timeout=SOCKET_TIMEOUT_S)
    except urllib.error.HTTPError as exc:
        # 404, mais aussi 403 : le serveur EPSS (stockage objet derrière un CDN)
        # répond 403 pour un fichier du jour pas encore publié (constaté le 26/11/2026).
        if exc.code in (403, 404):
            raise NotPublishedYet(req.full_url) from exc
        if exc.code >= 500 or exc.code == 429:
            raise ConnectionError(f"HTTP {exc.code}") from exc  # passager : on réessaie
        raise


def _with_retries(url: str, retries: int, action):
    """Exécute action() jusqu'à `retries` fois sur erreur passagère (pause 2, 4, 8 s…)."""
    for attempt in range(1, retries + 1):
        try:
            return action()
        except NotPublishedYet:
            raise
        except TRANSIENT_ERRORS as exc:
            if attempt == retries:
                raise
            wait = 2 ** attempt
            log.warning("échec %s (%s), essai %d/%d dans %ss",
                        url, exc, attempt + 1, retries, wait)
            time.sleep(wait)
    raise RuntimeError("inaccessible")  # pour le vérificateur de types


def http_get_json(url: str, retries: int | None = None) -> object:
    retries = get_settings().http_retries if retries is None else retries
    req = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})

    def fetch():
        with _open(req) as resp:
            return json.loads(_read_all(resp))

    return _with_retries(url, retries, fetch)


def _read_all(resp) -> bytes:
    started = time.monotonic()
    buf = bytearray()
    while chunk := resp.read(CHUNK):
        buf += chunk
        if time.monotonic() - started > MAX_TRANSFER_S:
            raise StalledTransfer(f"transfert de plus de {MAX_TRANSFER_S} s")
    return bytes(buf)


def download(url: str, dest: Path, retries: int | None = None) -> Download:
    """Télécharge url vers dest en flux. Écrit d'abord dans dest.part (pas de
    fichier tronqué en cas de coupure), puis renomme."""
    retries = get_settings().http_retries if retries is None else retries
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})

    def fetch() -> Download:
        h = hashlib.sha256()
        size = 0
        started = time.monotonic()
        try:
            with _open(req) as resp, open(tmp, "wb") as out:
                total = int(resp.headers.get("Content-Length") or 0)
                next_log = 100 * CHUNK
                while chunk := resp.read(CHUNK):
                    out.write(chunk)
                    h.update(chunk)
                    size += len(chunk)
                    if time.monotonic() - started > MAX_TRANSFER_S:
                        raise StalledTransfer(f"transfert de plus de {MAX_TRANSFER_S} s")
                    if total > 200 * CHUNK and size >= next_log:
                        log.info("  … %d / %d Mo", size // CHUNK, total // CHUNK)
                        next_log += 100 * CHUNK
            if total and size != total:
                raise http.client.IncompleteRead(b"", total - size)
            tmp.replace(dest)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        return Download(url, dest, h.hexdigest(), size, utc_now())

    return _with_retries(url, retries, fetch)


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
    """Zone d'atterrissage : fichiers bruts SUR DISQUE (hors du stockage objet),
    comme sur le schéma d'architecture de l'énoncé. Par défaut data/landing/.

    Les clés (LandedObject.key) sont relatives à la racine, au format POSIX
    (ex. « epss/date=2025-03-17/epss_scores-2025-03-17.csv.gz ») : le manifeste
    reste valable si le dossier du projet est déplacé ou cloné ailleurs.
    """

    def __init__(self, settings: Settings | None = None, root: Path | None = None):
        self.settings = settings or get_settings()
        self.root = Path(root or self.settings.landing_dir)
        self.manifest_dir = self.root / self.settings.sources["landing"]["manifest_dir"]
        self.root.mkdir(parents=True, exist_ok=True)

    # -- chemins -------------------------------------------------------------
    def path(self, key: str) -> Path:
        """Chemin local d'une clé (utilisé par la couche bronze)."""
        return self.root / PurePosixPath(key.lstrip("/"))

    def manifest_path(self, logical_key: str) -> Path:
        safe = logical_key.strip("/").replace(":", "")
        return self.manifest_dir / PurePosixPath(f"{safe}.json")

    # -- idempotence ---------------------------------------------------------
    def get_manifest(self, logical_key: str) -> Manifest | None:
        path = self.manifest_path(logical_key)
        if not path.is_file():
            return None
        return Manifest.from_json(path.read_text(encoding="utf-8"))

    def is_landed(self, logical_key: str) -> bool:
        return self.get_manifest(logical_key) is not None

    # -- écriture ------------------------------------------------------------
    def put_file(self, local: Path, relative_key: str, records: int | None = None) -> LandedObject:
        key = relative_key.strip("/")
        dest = self.path(key)
        _atomic_copy(local, dest)
        return LandedObject(
            key=key,
            sha256=sha256_file(dest),
            bytes=dest.stat().st_size,
            records=records,
        )

    def commit(self, manifest: Manifest) -> Manifest:
        """Écrit le manifeste EN DERNIER : un atterrissage interrompu n'a pas de
        manifeste et sera donc refait au prochain lancement."""
        manifest.landed_at = utc_now()
        path = self.manifest_path(manifest.logical_key)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".json.part")
        tmp.write_text(manifest.to_json(), encoding="utf-8")
        tmp.replace(path)
        return manifest

    def list_manifests(self, source: str | None = None) -> list[Manifest]:
        base = self.manifest_dir / source if source else self.manifest_dir
        if not base.is_dir():
            return []
        out = [Manifest.from_json(p.read_text(encoding="utf-8"))
               for p in base.rglob("*.json")]
        return sorted(out, key=lambda m: m.logical_key)


def _atomic_copy(src: Path, dest: Path) -> None:
    """Copie via un fichier .part puis renommage : jamais de fichier à moitié écrit."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    if src.resolve() == dest.resolve():
        return
    tmp = dest.with_name(dest.name + ".part")
    with open(src, "rb") as fi, open(tmp, "wb") as fo:
        shutil.copyfileobj(fi, fo, CHUNK)
    tmp.replace(dest)
