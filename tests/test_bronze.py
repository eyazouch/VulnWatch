"""Couche bronze : normalisation (fonctions pures) + écriture Delta réelle sur disque local."""

import dataclasses
import gzip
import json
from datetime import datetime, timezone

import pyarrow as pa
import pytest

from vulnwatch import bronze, lake
from vulnwatch.bronze import common, cve, epss, kev
from vulnwatch.landing.common import Manifest


# ---------------------------------------------------------------------------
# Normalisation
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("raw, expected", [
    ("cveID", "cve_id"),
    ("vendorProject", "vendor_project"),
    ("knownRansomwareCampaignUse", "known_ransomware_campaign_use"),
    ("dateAdded", "date_added"),
    ("cwes", "cwes"),
    ("percentile", "percentile"),
    (" Some Column ", "some_column"),
])
def test_snake_case(raw, expected):
    assert common.snake_case(raw) == expected


@pytest.mark.parametrize("raw, iso", [
    ("2014-02-02T20:00:00.000Z", "2014-02-02T20:00:00+00:00"),
    ("2022-06-01T00:00:00+0000", "2022-06-01T00:00:00+00:00"),
    ("2025-03-17T12:55:00Z", "2025-03-17T12:55:00+00:00"),
    ("2024-01-01T10:00:00", "2024-01-01T10:00:00+00:00"),       # sans fuseau = UTC
    ("2024-01-01T12:00:00+02:00", "2024-01-01T10:00:00+00:00"),
])
def test_parse_timestamp(raw, iso):
    assert common.parse_timestamp(raw).isoformat() == iso


@pytest.mark.parametrize("raw", [None, "", "pas une date"])
def test_parse_timestamp_invalid_is_null(raw):
    assert common.parse_timestamp(raw) is None


def test_batch_ids():
    assert common.batch_id_of("epss/2025-03-17") == "epss_2025-03-17"
    assert common.batch_id_of("cve/delta/2026-11-26/1000Z") == "cve_delta_2026-11-26_1000Z"


def _epss_file(path, lines):
    with gzip.open(path, "wt", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return path


def test_epss_2021_format(tmp_path):
    f = _epss_file(tmp_path / "a.csv.gz", ["cve,epss", "CVE-2021-0001,0.00042", "CVE-2021-0002,0.5"])
    t = epss.read_epss_file(f, "2021-06-01")
    assert t.column_names == ["cve_id", "epss", "file_date"]
    assert t.column("epss").type == pa.float64()
    assert t.column("epss").to_pylist() == [0.00042, 0.5]


def test_epss_2021_without_header(tmp_path):
    f = _epss_file(tmp_path / "b.csv.gz", ["CVE-2021-0001,0.1", "CVE-2021-0002,0.2"])
    t = epss.read_epss_file(f, "2021-06-01")
    assert t.num_rows == 2 and t.column("cve_id").to_pylist()[0] == "CVE-2021-0001"


def test_epss_2025_format_with_model(tmp_path):
    f = _epss_file(tmp_path / "c.csv.gz", [
        "#model_version:v2025.03.14,score_date:2025-03-17T12:55:00Z",
        "cve,epss,percentile", "CVE-2024-0001,0.97,0.999"])
    t = epss.read_epss_file(f, "2025-03-17")
    assert t.column_names == ["cve_id", "epss", "percentile", "file_date", "model_version", "score_date"]
    assert t.column("model_version")[0].as_py() == "v2025.03.14"
    assert t.column("score_date")[0].as_py() == datetime(2025, 3, 17, 12, 55, tzinfo=timezone.utc)


def test_kev_normalize():
    doc = {"catalogVersion": "2026.11.26", "dateReleased": "2026-11-26T15:00:00.000Z",
           "vulnerabilities": [
               {"cveID": "CVE-2024-1", "vendorProject": "Acme", "dateAdded": "2024-01-01",
                "dueDate": "2024-01-22", "knownRansomwareCampaignUse": "Known", "cwes": ["CWE-79"]},
               {"cveID": "CVE-2024-2", "vendorProject": "Acme", "dateAdded": "2024-02-01",
                "dueDate": None, "knownRansomwareCampaignUse": "Unknown", "cwes": [],
                "newFieldFromCisa": {"x": 1}},
           ]}
    t = kev.normalize(doc)
    assert t.column_names[0] == "cve_id"
    assert t.schema.field("date_added").type == pa.date32()
    assert t.schema.field("cwes").type == pa.list_(pa.string())
    assert t.column("new_field_from_cisa").to_pylist() == [None, '{"x": 1}']   # colonne acceptée
    assert t.column("catalog_version").to_pylist() == ["2026.11.26"] * 2


def _cve_record(cve_id, updated="2026-11-26T10:00:00.000Z", credits=None):
    rec = {"dataType": "CVE_RECORD", "dataVersion": "5.2",
           "cveMetadata": {"cveId": cve_id, "state": "PUBLISHED", "assignerShortName": "mitre",
                           "datePublished": "2024-01-01T00:00:00.000Z", "dateUpdated": updated},
           "containers": {"cna": {"credits": credits or []}}}
    return json.dumps(rec, separators=(",", ":"))


def test_cve_row_keeps_full_record():
    line = _cve_record("CVE-2024-0001", credits=[{"lang": "en", "value": "Jöhn Dœ"}])
    row = cve.to_row(line + "\n")
    assert row["cve_id"] == "CVE-2024-0001" and row["data_version"] == "5.2"
    assert row["date_updated"].isoformat() == "2026-11-26T10:00:00+00:00"
    assert json.loads(row["record_json"])["containers"]["cna"]["credits"][0]["value"] == "Jöhn Dœ"


def test_cve_batches_in_chronological_order():
    keys = ["cve/delta/2026-11-26/1000Z", "cve/baseline/2026-11-27", "cve/delta/2026-11-26/0800Z",
            "cve/baseline/2026-11-26", "cve/delta/2026-11-27/0100Z"]
    ms = [Manifest("cve", k, "u", "s", 1, "t") for k in keys]
    assert [m.logical_key for m in sorted(ms, key=cve.sort_key)] == [
        "cve/baseline/2026-11-26", "cve/delta/2026-11-26/0800Z", "cve/delta/2026-11-26/1000Z",
        "cve/baseline/2026-11-27", "cve/delta/2026-11-27/0100Z"]


# ---------------------------------------------------------------------------
# Écriture Delta réelle (dossier local à la place de SeaweedFS)
# ---------------------------------------------------------------------------
@pytest.fixture
def lake_settings(settings, tmp_path):
    return dataclasses.replace(settings, lake_root=(tmp_path / "lake").as_posix())


def _land(zone, logical_key, src_file, key, records=None):
    obj = zone.put_file(src_file, key, records=records)
    zone.commit(Manifest(logical_key.split("/")[0], logical_key, "https://x", obj.sha256,
                         obj.bytes, "t", objects=[obj], extra={"day": logical_key.split("/")[-1]}))


def _read(uri):
    return lake.open_table(uri).to_pyarrow_dataset().to_table()


def test_epss_schema_evolution_and_idempotence(lake_settings, tmp_path):
    from vulnwatch.landing.common import LandingZone

    zone = LandingZone(lake_settings)
    _land(zone, "epss/2021-06-01",
          _epss_file(tmp_path / "e21.csv.gz", ["cve,epss", "CVE-2021-0001,0.1", "CVE-2021-0002,0.2"]),
          "epss/date=2021-06-01/epss_scores-2021-06-01.csv.gz")
    _land(zone, "epss/2022-06-01",
          _epss_file(tmp_path / "e22.csv.gz", ["#model_version:v2022.01.01,score_date:2022-06-01T00:00:00+0000",
                                               "cve,epss,percentile", "CVE-2021-0001,0.3,0.9"]),
          "epss/date=2022-06-01/epss_scores-2022-06-01.csv.gz")

    res = bronze.run("epss", settings=lake_settings)["epss"]
    assert [(r.batch_id, r.rows, r.version) for r in res] == [
        ("epss_2021-06-01", 2, 0), ("epss_2022-06-01", 1, 1)]

    uri = lake.table_uri("bronze", "raw_epss", lake_settings)
    t = _read(uri).to_pylist()
    old = [r for r in t if r["_batch_id"] == "epss_2021-06-01"]
    new = [r for r in t if r["_batch_id"] == "epss_2022-06-01"]
    # évolution de schéma : la colonne existe, NULL (et pas 0) pour le lot antérieur
    assert {r["percentile"] for r in old} == {None}
    assert new[0]["percentile"] == 0.9 and new[0]["model_version"] == "v2022.01.01"
    assert {r["_source_file"] for r in old} == {"epss/date=2021-06-01/epss_scores-2021-06-01.csv.gz"}
    assert all(r["_ingested_at"] is not None for r in t)

    # idempotence : relancer n'écrit rien
    again = bronze.run("epss", settings=lake_settings)["epss"]
    assert all(r.version is None for r in again)
    assert lake.open_table(uri).version() == 1

    # --force : le lot est remplacé, sans doublon
    bronze.run("epss", force=True, settings=lake_settings)
    assert _read(uri).num_rows == 3

    # lignage : chaque écriture est tracée (fichier source → version de table)
    log = _read(lake.table_uri("meta", "lineage_log", lake_settings)).to_pylist()
    entries = sorted((r for r in log if r["batch_id"] == "epss_2021-06-01"),
                     key=lambda r: r["target_version"])
    # 1re écriture (version 0), puis la réécriture forcée (DELETE v2 + WRITE v3)
    assert [r["target_version"] for r in entries] == [0, 3]
    assert entries[0]["target_table"] == "bronze.raw_epss"
    assert entries[0]["source_sha256"] and entries[0]["step"] == "landing→bronze"


def test_cve_streaming_write(lake_settings, tmp_path, monkeypatch):
    from vulnwatch.landing.common import LandingZone

    monkeypatch.setattr(cve, "ROWS_PER_CHUNK", 2)   # force plusieurs paquets
    zone = LandingZone(lake_settings)
    part = tmp_path / "part-00000.ndjson.gz"
    with gzip.open(part, "wt", encoding="utf-8") as fh:
        for i in range(5):
            fh.write(_cve_record(f"CVE-2024-000{i}") + "\n")
    _land(zone, "cve/baseline/2026-11-26", part,
          "cve/baseline/date=2026-11-26/part-00000.ndjson.gz", records=5)

    res = bronze.run("cve", settings=lake_settings)["cve"]
    assert [(r.rows, r.version) for r in res] == [(5, 0)]     # 3 paquets, UNE transaction
    t = _read(lake.table_uri("bronze", "raw_cve", lake_settings))
    assert t.num_rows == 5
    assert set(t.column("_batch_id").to_pylist()) == {"cve_baseline_2026-11-26"}
