"""Fonctionnalités lakehouse des démos : effacement RGPD dans toutes les couches + VACUUM,
contrainte CHECK et atomicité. Sur un petit lakehouse local complet (atterrissage → gold)."""

import dataclasses
import gzip
import json

import pyarrow as pa
import pytest
from deltalake.exceptions import DeltaError

from vulnwatch import bronze, gold, lake, silver
from vulnwatch.landing.common import LandingZone, Manifest
from vulnwatch.meta import erasure

NAME = "Jöhn Dœ-Smith"


@pytest.fixture
def s(settings, tmp_path):
    cfg = dict(settings.gold)
    cfg["priority"] = {**cfg["priority"], "start_date": "2026-11-25"}
    return dataclasses.replace(settings, lake_root=(tmp_path / "lake").as_posix(), gold=cfg)


def _land(zone, logical_key, path, key, records=None):
    obj = zone.put_file(path, key, records=records)
    zone.commit(Manifest(logical_key.split("/")[0], logical_key, "https://x", obj.sha256,
                         obj.bytes, "t", objects=[obj], extra={"day": logical_key.split("/")[-1]}))


def _cve(cve_id, credits=(), title=None):
    return {"dataType": "CVE_RECORD", "dataVersion": "5.2",
            "cveMetadata": {"cveId": cve_id, "state": "PUBLISHED", "dateReserved": "2026-01-01T00:00:00Z",
                            "datePublished": "2026-02-01T00:00:00Z", "dateUpdated": "2026-02-01T00:00:00Z"},
            "containers": {"cna": {"title": title or cve_id,
                                   "descriptions": [{"lang": "en", "value": "desc"}],
                                   "metrics": [{"cvssV3_1": {"baseScore": 8.0, "baseSeverity": "HIGH",
                                                             "vectorString": "CVSS:3.1/AV:N"}}],
                                   "affected": [{"vendor": "Acme", "product": "P"}],
                                   "credits": [{"lang": "en", "type": "finder", "value": c} for c in credits]}}}


@pytest.fixture
def full_lake(s, tmp_path):
    zone = LandingZone(s)
    recs = [_cve("CVE-2026-0001", credits=(NAME, "Alice Martin")),
            _cve("CVE-2026-0002", credits=("Alice Martin",), title=f"Bug signalé par {NAME.upper()}"),
            _cve("CVE-2026-0003")]
    p = tmp_path / "b.ndjson.gz"
    with gzip.open(p, "wt", encoding="utf-8") as fh:
        fh.writelines(json.dumps(r, ensure_ascii=False) + "\n" for r in recs)
    _land(zone, "cve/baseline/2026-11-26", p, "cve/baseline/date=2026-11-26/part-00000.ndjson.gz", 3)
    e = tmp_path / "e.csv.gz"
    with gzip.open(e, "wt", encoding="utf-8") as fh:
        fh.write("#model_version:v1,score_date:2026-11-25T00:00:00Z\ncve,epss,percentile\n"
                 "CVE-2026-0001,0.5,0.9\nCVE-2026-0002,0.2,0.8\nCVE-2026-0003,0.01,0.1\n")
    _land(zone, "epss/2026-11-25", e, "epss/date=2026-11-25/epss_scores-2026-11-25.csv.gz")
    k = tmp_path / "k.json"
    k.write_text(json.dumps({"vulnerabilities": [{"cveID": "CVE-2026-0003", "vendorProject": "Acme",
                                                 "dateAdded": "2026-03-01", "dueDate": "2026-03-22"}]}))
    _land(zone, "kev/2026-11-26", k, "kev/date=2026-11-26/known_exploited_vulnerabilities.json")
    (s.cache_dir / "cve" / "2026-11-26").mkdir(parents=True)
    (s.cache_dir / "cve" / "2026-11-26" / "origine.zip").write_bytes(b"zip avec le nom")
    bronze.run(settings=s)
    silver.run(settings=s)
    gold.run(settings=s)
    return s


def test_erasure_everywhere_then_vacuum(full_lake):
    s = full_lake
    counts = {t.full: erasure.count_in_table(t, NAME, s) for t in erasure.TARGETS}
    assert counts["bronze.raw_cve"] == 2 and counts["silver.cve"] == 2
    assert counts["gold.patch_priority"] == 1                     # le titre de CVE-2026-0002
    assert erasure.count_in_landing(NAME, s) == 2
    silver_cve = next(t for t in erasure.TARGETS if t.full == "silver.cve")
    old_version = lake.open_table(lake.table_uri("silver", "cve", s), s).version()

    res = erasure.erase(NAME, settings=s)

    # 1. plus aucune trace dans la version courante, à aucun étage
    assert all(erasure.count_in_table(t, NAME, s) in (0, None) for t in erasure.TARGETS)
    assert erasure.count_in_landing(NAME, s) == 0
    assert res.landing_files == 1 and res.cache_files == 1
    assert not (s.cache_dir / "cve").exists()
    rows = {r["cve_id"]: r for r in lake.open_table(lake.table_uri("silver", "cve", s), s)
            .to_pyarrow_dataset().to_table().to_pylist()}
    assert [c["value"] for c in rows["CVE-2026-0001"]["credits"]] == ["[effacé RGPD]", "Alice Martin"]
    assert rows["CVE-2026-0002"]["title"] == "Bug signalé par [effacé RGPD]"     # insensible à la casse
    # le manifeste d'atterrissage suit (nouvelle empreinte + trace de la demande)
    m = LandingZone(s).get_manifest("cve/baseline/2026-11-26")
    assert m.extra["erasures"][0]["request_id"] == res.request_id
    assert m.objects[0].sha256 != m.source_sha256

    # 2. avant VACUUM, l'ancienne version contient ENCORE le nom
    assert erasure.count_in_table(silver_cve, NAME, s, version=old_version) == 2

    # 3. après VACUUM, l'ancienne version n'est plus lisible
    removed = erasure.vacuum(res, s)
    assert removed >= 3
    with pytest.raises(Exception):
        lake.open_table(lake.table_uri("silver", "cve", s), s, version=old_version) \
            .to_pyarrow_dataset().to_table()

    # 4. registre : deux événements, l'empreinte du nom, jamais le nom
    reg = lake.open_table(lake.table_uri("meta", "erasure_register", s), s).to_pyarrow_dataset().to_table()
    assert reg.column("status").to_pylist() == ["erased", "vacuumed"] or \
        sorted(reg.column("status").to_pylist()) == ["erased", "vacuumed"]
    assert set(reg.column("subject_sha256").to_pylist()) == {erasure.subject_hash(NAME)}
    assert NAME.casefold() not in json.dumps(reg.to_pylist(), default=str, ensure_ascii=False).casefold()


def test_erasure_refuses_short_names(full_lake):
    with pytest.raises(ValueError):
        erasure.erase("Doe", settings=full_lake)


def test_catalog_is_generated_from_delta_metadata(full_lake, tmp_path):
    from vulnwatch.meta import catalog

    n_tables, n_cols, undocumented = catalog.run(full_lake, doc_path=tmp_path / "catalogue.md")
    assert n_tables >= 15 and n_cols > 150
    assert undocumented == 0                       # toutes les colonnes ont une description
    tables = {t["table_name"]: t for t in lake.open_table(
        lake.table_uri("meta", "catalog_tables", full_lake), full_lake).to_pyarrow_dataset().to_table().to_pylist()}
    pp = tables["gold.patch_priority"]
    assert pp["partition_columns"] == ["snapshot_date"] and pp["rows"] == 3
    assert "silver.epss_daily" in pp["upstream"]                       # d'après le lignage
    cols = [c for c in lake.open_table(lake.table_uri("meta", "catalog_columns", full_lake), full_lake)
            .to_pyarrow_dataset().to_table().to_pylist() if c["table_name"] == "silver.cve"]
    title = next(c for c in cols if c["column_name"] == "title")
    assert title["description"] and title["null_pct"] == 0.0          # NULL % depuis les statistiques
    assert "gold.patch_priority" in (tmp_path / "catalogue.md").read_text(encoding="utf-8")


def test_undocumented_column_is_flagged(full_lake, tmp_path):
    from vulnwatch.meta import catalog

    cat = {**full_lake.catalog, "columns": {k: v for k, v in full_lake.catalog["columns"].items()
                                            if k != "epss_band"}}
    s = dataclasses.replace(full_lake, catalog=cat)
    tables, _ = catalog.build(s)
    flagged = {t["table_name"]: t["undocumented_columns"] for t in tables.to_pylist()}
    assert flagged["silver.epss_daily"] == ["epss_band"]


def test_analysis_scenarios_run_on_gold_only(full_lake, tmp_path):
    from vulnwatch import analysis
    from vulnwatch.analysis.scenarios import SCENARIOS

    assert 6 <= len(SCENARIOS) <= 8
    assert sum(1 for sc in SCENARIOS if sc.lakehouse) >= 2
    for sc in SCENARIOS:                                       # seule la couche gold est lue
        for q in sc.queries:
            assert "silver" not in q.sql and "bronze" not in q.sql
    report = tmp_path / "analyses.md"
    done = analysis.run(full_lake, results_dir=tmp_path / "res", report_path=report)
    assert [d["scenario"].number for d in done] == [sc.number for sc in SCENARIOS]
    top = done[0]["results"][0]
    assert top["rows"][0][1] == "CVE-2026-0003"                 # la seule faille dans KEV → rang 1
    assert (tmp_path / "res" / "01_top_correctifs_1.csv").exists()
    assert "<svg" in (tmp_path / "res" / "02_cvss_suffit_il.svg").read_text(encoding="utf-8")
    assert "Interprétation" in report.read_text(encoding="utf-8")


def test_check_constraint_and_atomicity(full_lake):
    s = full_lake
    uri = lake.table_uri("gold", "patch_priority", s)
    dt = lake.open_table(uri, s)
    dt.alter.add_constraint({"priority_score_0_100": "priority_score >= 0 AND priority_score <= 100"})
    dt.update_incremental()
    version, rows = dt.version(), dt.to_pyarrow_dataset().count_rows()

    good = dt.to_pyarrow_dataset().to_table()
    bad = good.set_column(good.schema.get_field_index("priority_score"), "priority_score",
                          pa.array([150.0] + [1.0] * (good.num_rows - 1)))
    with pytest.raises(DeltaError, match="1 rows failed validation check"):
        lake.overwrite_partitions(uri, bad, "snapshot_date", ["2026-11-25"], s)
    after = lake.open_table(uri, s)
    # rien n'a été écrit, rien n'a été effacé : ni nouvelle version, ni ligne perdue
    assert after.version() == version and after.to_pyarrow_dataset().count_rows() == rows
