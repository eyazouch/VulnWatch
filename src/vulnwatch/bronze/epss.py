"""bronze.raw_epss : un lot par jour EPSS.

Le schéma du fichier change dans le temps ; la table accepte chaque nouveauté :
- 2021 : cve, epss                                  → colonnes cve_id, epss
- 2022 : + percentile, + commentaire #model_version → colonnes percentile, model_version, score_date
Les lots 2021 lisent percentile = NULL (et non 0) : la valeur n'existait pas, 0 voudrait
dire « la faille la moins risquée de toutes », ce qui serait faux.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import date, datetime

import pyarrow as pa
import pyarrow.csv as pacsv

from vulnwatch.bronze.common import (
    BronzeSource,
    batch_id_of,
    parse_timestamp,
    snake_case,
    with_tech_columns,
)
from vulnwatch.landing.common import LandingZone, Manifest
from vulnwatch.landing.epss import peek_header

NUMERIC = {"epss": pa.float64(), "percentile": pa.float64()}


def read_epss_file(path, file_day: str) -> pa.Table:
    """Lit un epss_scores-*.csv.gz quel que soit son format, avec des noms et types normalisés."""
    fmt = peek_header(path)
    skip = 1 if fmt["has_comment"] else 0
    if fmt["columns"]:
        names = [snake_case(c) for c in fmt["columns"]]
        read_opts = pacsv.ReadOptions(skip_rows=skip + 1, column_names=names)
    else:  # aucun en-tête : ordre officiel cve, epss[, percentile]
        names = ["cve", "epss", "percentile"][: fmt.get("n_fields", 2)]
        read_opts = pacsv.ReadOptions(skip_rows=skip, column_names=names)
    table = pacsv.read_csv(
        path, read_options=read_opts,
        convert_options=pacsv.ConvertOptions(
            column_types={n: NUMERIC.get(n, pa.string()) for n in names}),
    )
    table = table.rename_columns(["cve_id" if n == "cve" else n for n in table.column_names])
    n = table.num_rows
    table = table.append_column("file_date", pa.array([date.fromisoformat(file_day)] * n, pa.date32()))
    # Métadonnées du modèle (n'existent qu'à partir de 2022) : colonnes ajoutées seulement
    # si présentes, pour que la table montre leur apparition.
    if fmt.get("model_version"):
        table = table.append_column("model_version", pa.array([fmt["model_version"]] * n, pa.string()))
    if fmt.get("score_date"):
        ts = parse_timestamp(fmt["score_date"])
        table = table.append_column("score_date", pa.array([ts] * n, pa.timestamp("us", tz="UTC")))
    return table


def read(zone: LandingZone, m: Manifest, ingested_at: datetime) -> Iterator[pa.Table]:
    day = m.extra.get("day") or m.logical_key.rsplit("/", 1)[-1]
    for obj in m.objects:
        yield with_tech_columns(read_epss_file(zone.path(obj.key), day), obj.key,
                                batch_id_of(m.logical_key), ingested_at)


SOURCE = BronzeSource(name="epss", table="raw_epss", read=read)
