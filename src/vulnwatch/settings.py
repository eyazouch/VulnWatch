"""Configuration : variables d'environnement (.env) + fichiers TOML de config/.

Aucune dépendance externe : le .env est lu par un petit analyseur maison
et les fichiers TOML par tomllib (bibliothèque standard depuis Python 3.11).
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIR = PROJECT_ROOT / "config"


def load_dotenv(path: Path) -> dict[str, str]:
    """Lit un fichier KEY=VALUE. Les variables déjà présentes dans l'environnement gagnent."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip().strip('"').strip("'")
        values[key.strip()] = value
    for key, value in values.items():
        os.environ.setdefault(key, value)
    return values


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


@dataclass(frozen=True)
class S3Settings:
    endpoint: str
    port: int
    region: str
    bucket: str
    access_key: str
    secret_key: str

    @property
    def endpoint_url(self) -> str:
        return f"http://{self.endpoint}:{self.port}"

    def uri(self, key: str) -> str:
        """URI s3:// d'une clé du bucket (pour delta-rs et DuckDB)."""
        return f"s3://{self.bucket}/{key.lstrip('/')}"


@dataclass(frozen=True)
class Settings:
    s3: S3Settings
    lake_root: str          # racine des tables Delta : s3://lakehouse (ou un dossier local en test)
    landing_dir: Path
    cache_dir: Path
    log_level: str
    http_retries: int
    sources: dict = field(repr=False)
    quality: dict = field(repr=False)
    gold: dict = field(repr=False, default_factory=dict)
    catalog: dict = field(repr=False, default_factory=dict)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    load_dotenv(PROJECT_ROOT / ".env")
    s3 = S3Settings(
        endpoint=_env("S3_ENDPOINT", "127.0.0.1"),
        port=int(_env("S3_PORT", "8333")),
        region=_env("S3_REGION", "us-east-1"),
        bucket=_env("S3_BUCKET", "lakehouse"),
        access_key=_env("S3_ACCESS_KEY", "vulnwatch"),
        secret_key=_env("S3_SECRET_KEY", "vulnwatch-secret"),
    )
    def project_path(value: str) -> Path:
        p = Path(value)
        return p if p.is_absolute() else PROJECT_ROOT / p

    cache = project_path(_env("VW_CACHE_DIR", ".cache"))
    landing = project_path(_env("VW_LANDING_DIR", "data/landing"))
    with open(CONFIG_DIR / "sources.toml", "rb") as fh:
        sources = tomllib.load(fh)
    with open(CONFIG_DIR / "quality_rules.toml", "rb") as fh:
        quality = tomllib.load(fh)
    with open(CONFIG_DIR / "gold.toml", "rb") as fh:
        gold = tomllib.load(fh)
    with open(CONFIG_DIR / "catalog.toml", "rb") as fh:
        catalog = tomllib.load(fh)
    return Settings(
        s3=s3,
        lake_root=_env("VW_LAKE_ROOT", f"s3://{s3.bucket}").rstrip("/"),
        landing_dir=landing,
        cache_dir=cache,
        log_level=_env("VW_LOG_LEVEL", "INFO").upper(),
        http_retries=int(_env("VW_HTTP_RETRIES", "4")),
        sources=sources,
        quality=quality,
        gold=gold,
        catalog=catalog,
    )
