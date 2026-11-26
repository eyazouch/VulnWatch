"""Accès au stockage objet SeaweedFS (API S3).

Trois clients, un seul réglage :
- pyarrow.fs.S3FileSystem : lecture/écriture des fichiers bruts (zone d'atterrissage) ;
- storage_options : dictionnaire passé à delta-rs (DeltaTable, write_deltalake) ;
- connexion DuckDB avec un secret S3 (lecture via delta_scan / read_parquet).
"""

from __future__ import annotations

from functools import lru_cache

import pyarrow.fs as pafs

from vulnwatch.settings import Settings, get_settings


def s3_filesystem(settings: Settings | None = None) -> pafs.S3FileSystem:
    s = (settings or get_settings()).s3
    return pafs.S3FileSystem(
        access_key=s.access_key,
        secret_key=s.secret_key,
        endpoint_override=f"{s.endpoint}:{s.port}",
        scheme="http",
        region=s.region,
        allow_bucket_creation=True,
        allow_bucket_deletion=False,
        connect_timeout=5,
        request_timeout=60,
    )


def delta_storage_options(settings: Settings | None = None) -> dict[str, str]:
    """Options delta-rs pour SeaweedFS.

    AWS_S3_ALLOW_UNSAFE_RENAME : SeaweedFS n'offre pas de verrou distribué pour
    les commits Delta ; un seul écrivain à la fois (le pipeline est séquentiel).
    """
    s = (settings or get_settings()).s3
    return {
        "AWS_ENDPOINT_URL": s.endpoint_url,
        "AWS_ACCESS_KEY_ID": s.access_key,
        "AWS_SECRET_ACCESS_KEY": s.secret_key,
        "AWS_REGION": s.region,
        "AWS_ALLOW_HTTP": "true",
        "AWS_S3_ALLOW_UNSAFE_RENAME": "true",
        "AWS_VIRTUAL_HOSTED_STYLE_REQUEST": "false",
    }


def duckdb_connect(settings: Settings | None = None):
    """Connexion DuckDB prête à lire s3://lakehouse/... (extensions httpfs + delta).

    Rappel DuckDB 2.0.0 : une relation n'a plus fetchone() ;
    utiliser con.execute(sql).fetchone() ou .fetchall().
    """
    import duckdb

    s = (settings or get_settings()).s3
    con = duckdb.connect()
    con.execute("INSTALL httpfs; LOAD httpfs; INSTALL delta; LOAD delta;")
    # Toutes les dates du lakehouse sont en UTC ; sans ce réglage DuckDB les affiche
    # dans le fuseau du PC (constaté : « Africa/Lagos » sur un poste en UTC+1).
    con.execute("SET TimeZone = 'UTC'")
    con.execute(
        f"""
        CREATE OR REPLACE SECRET vulnwatch_s3 (
            TYPE s3,
            KEY_ID '{s.access_key}',
            SECRET '{s.secret_key}',
            REGION '{s.region}',
            ENDPOINT '{s.endpoint}:{s.port}',
            URL_STYLE 'path',
            USE_SSL false
        )
        """
    )
    return con


@lru_cache(maxsize=1)
def _bucket_checked(bucket: str) -> bool:
    fs = s3_filesystem()
    info = fs.get_file_info(bucket)
    if info.type == pafs.FileType.NotFound:
        fs.create_dir(bucket)
    return True


def ensure_bucket(settings: Settings | None = None) -> str:
    s = (settings or get_settings()).s3
    _bucket_checked(s.bucket)
    return s.bucket


def s3_ping(settings: Settings | None = None) -> tuple[bool, str]:
    """Vérifie que la passerelle S3 répond et que le bucket est accessible."""
    s = (settings or get_settings()).s3
    try:
        fs = s3_filesystem(settings)
        info = fs.get_file_info(s.bucket)
    except OSError as exc:  # connexion refusée, identifiants invalides…
        return False, f"S3 injoignable sur {s.endpoint_url} : {exc}"
    if info.type == pafs.FileType.NotFound:
        return False, f"bucket « {s.bucket} » absent (docker compose up -d le crée)"
    return True, f"S3 OK sur {s.endpoint_url}, bucket « {s.bucket} »"
