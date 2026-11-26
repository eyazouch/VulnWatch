"""Couche gold de bout en bout sur des tables Delta locales : classement des correctifs,
risque par éditeur, tendance mensuelle, dérive EPSS, et recalcul par partition."""

import dataclasses
import gzip
import json

import pytest

from vulnwatch import bronze, gold, lake, silver
from vulnwatch.landing.common import LandingZone, Manifest
from vulnwatch.meta import lineage


@pytest.fixture
def s(settings, tmp_path):
    cfg = dict(settings.gold)
    cfg["priority"] = {**cfg["priority"], "start_date": "2026-11-20"}
    return dataclasses.replace(settings, lake_root=(tmp_path / "lake").as_posix(), gold=cfg)


def _land(zone, logical_key, path, key, records=None):
    obj = zone.put_file(path, key, records=records)
    zone.commit(Manifest(logical_key.split("/")[0], logical_key, "https://x", obj.sha256,
                         obj.bytes, "t", objects=[obj], extra={"day": logical_key.split("/")[-1]}))


def _cve(cve_id, score, published="2026-01-15T00:00:00Z", vendor="Acme", updated="2026-02-01T00:00:00Z"):
    sev = "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW"
    return {"dataType": "CVE_RECORD", "dataVersion": "5.2",
            "cveMetadata": {"cveId": cve_id, "state": "PUBLISHED", "dateReserved": "2026-01-01T00:00:00Z",
                            "datePublished": published, "dateUpdated": updated},
            "containers": {"cna": {"title": cve_id, "descriptions": [{"lang": "en", "value": "d"}],
                                   "metrics": [{"cvssV3_1": {"baseScore": score, "baseSeverity": sev,
                                                             "vectorString": "CVSS:3.1/AV:N"}}],
                                   "affected": [{"vendor": vendor, "product": "P"}]}}}


def _epss(zone, tmp_path, day, rows, model="v2025.03.14"):
    p = tmp_path / f"e{day}.csv.gz"
    with gzip.open(p, "wt", encoding="utf-8") as fh:
        fh.write(f"#model_version:{model},score_date:{day}T00:00:00Z\ncve,epss,percentile\n")
        fh.writelines(f"{c},{e},0.5\n" for c, e in rows)
    _land(zone, f"epss/{day}", p, f"epss/date={day}/epss_scores-{day}.csv.gz")


@pytest.fixture
def lake_with_data(s, tmp_path):
    zone = LandingZone(s)
    records = [
        _cve("CVE-2026-0001", 9.8),                           # critique mais EPSS très bas
        _cve("CVE-2026-0002", 5.0, vendor="Globex"),          # moyenne, mais dans KEV
        _cve("CVE-2026-0003", 8.0),                           # haute + EPSS élevé
        _cve("CVE-2026-0004", 3.0, published="2026-11-25T00:00:00Z",   # publiée le 25/11
             updated="2026-11-25T00:00:00Z"),
    ]
    p = tmp_path / "base.ndjson.gz"
    with gzip.open(p, "wt", encoding="utf-8") as fh:
        fh.writelines(json.dumps(r) + "\n" for r in records)
    _land(zone, "cve/baseline/2026-11-26", p, "cve/baseline/date=2026-11-26/p.ndjson.gz", records=4)
    _epss(zone, tmp_path, "2026-11-23", [("CVE-2026-0001", 0.001), ("CVE-2026-0002", 0.02),
                                         ("CVE-2026-0003", 0.05)])
    _epss(zone, tmp_path, "2026-11-24", [("CVE-2026-0001", 0.001), ("CVE-2026-0002", 0.02),
                                         ("CVE-2026-0003", 0.40)])          # +35 points en 1 jour
    _epss(zone, tmp_path, "2026-11-25", [("CVE-2026-0001", 0.002), ("CVE-2026-0002", 0.05),
                                         ("CVE-2026-0003", 0.42), ("CVE-2026-0004", 0.001)],
          model="v2026.06.15")                                               # changement de modèle
    k = tmp_path / "kev.json"
    k.write_text(json.dumps({"catalogVersion": "x", "vulnerabilities": [
        {"cveID": "CVE-2026-0002", "vendorProject": "Globex", "product": "P", "dateAdded": "2026-11-24",
         "dueDate": "2026-12-15", "knownRansomwareCampaignUse": "Known", "cwes": []}]}), encoding="utf-8")
    _land(zone, "kev/2026-11-26", k, "kev/date=2026-11-26/known_exploited_vulnerabilities.json")
    bronze.run(settings=s)
    silver.run(settings=s)
    return s


def _rows(s, name):
    return lake.open_table(lake.table_uri("gold", name, s), s).to_pyarrow_dataset().to_table().to_pylist()


def test_patch_priority_ranking(lake_with_data):
    s = lake_with_data
    out = {t: (parts, rows) for t, parts, rows, _ in gold.run(settings=s)}
    assert out["patch_priority"][0] == 3                         # 23, 24, 25/11
    pp = _rows(s, "patch_priority")
    day = {r["cve_id"]: r for r in pp if str(r["snapshot_date"]) == "2026-11-25"}
    # KEV (ajoutée le 24/11) → P1 et rang 1, même avec un CVSS moyen
    assert day["CVE-2026-0002"]["priority_tier"] == "P1" and day["CVE-2026-0002"]["rank_in_day"] == 1
    assert day["CVE-2026-0002"]["priority_score"] == 50.0       # 100 × 5.0/10 × 1
    assert day["CVE-2026-0002"]["ransomware_known"] is True
    # EPSS 0.42 et CVSS 8 → P2 ; CVSS 9.8 mais EPSS 0.002 → P3 seulement
    assert day["CVE-2026-0003"]["priority_tier"] == "P2" and day["CVE-2026-0003"]["rank_in_day"] == 2
    assert day["CVE-2026-0001"]["priority_tier"] == "P3"
    assert day["CVE-2026-0003"]["priority_score"] == pytest.approx(33.6)
    # « ce qu'on savait ce jour-là » : le 23/11, la faille n'était pas encore dans KEV,
    # et la CVE publiée le 25/11 n'apparaît pas avant cette date
    d23 = {r["cve_id"]: r for r in pp if str(r["snapshot_date"]) == "2026-11-23"}
    assert d23["CVE-2026-0002"]["in_kev"] is False and d23["CVE-2026-0002"]["priority_tier"] == "P3"
    assert "CVE-2026-0004" not in d23 and "CVE-2026-0004" in day
    assert day["CVE-2026-0004"]["sla_days"] == 90


def test_vendor_trend_and_drift(lake_with_data):
    s = lake_with_data
    gold.run(settings=s)
    vr = {(str(r["snapshot_date"]), r["vendor_key"]): r for r in _rows(s, "vendor_risk")}
    globex, acme = vr[("2026-11-25", "globex")], vr[("2026-11-25", "acme")]
    assert globex["kev_count"] == 1 and globex["risk_rank"] == 1 and acme["cve_count"] == 3

    tr = {str(r["published_month"]): r for r in _rows(s, "cve_trend_monthly")}
    assert tr["2026-01-01"]["cve_published"] == 3 and tr["2026-01-01"]["kev_count"] == 1
    assert tr["2026-01-01"]["critical_count"] == 1 and tr["2026-11-01"]["cve_published"] == 1

    dr = {(str(r["snapshot_date"]), r["cve_id"]): r for r in _rows(s, "epss_drift")}
    jump = dr[("2026-11-24", "CVE-2026-0003")]
    assert jump["drift_1d"] == pytest.approx(0.35) and jump["direction"] == "hausse"
    assert jump["model_changed"] is False
    assert dr[("2026-11-25", "CVE-2026-0002")]["model_changed"] is True     # v2025 → v2026
    assert ("2026-11-24", "CVE-2026-0001") not in dr                         # variation négligeable


def test_partition_recompute_is_incremental(lake_with_data, tmp_path):
    s = lake_with_data
    gold.run(settings=s)
    uri = lake.table_uri("gold", "patch_priority", s)
    v1 = lake.open_table(uri, s).version()
    assert gold.run(settings=s) == []                                       # rien n'a changé
    assert lake.open_table(uri, s).version() == v1

    # un nouveau jour EPSS → seule sa partition est calculée, les autres ne sont pas réécrites
    zone = LandingZone(s)
    _epss(zone, tmp_path, "2026-11-26", [("CVE-2026-0001", 0.5), ("CVE-2026-0003", 0.42)],
          model="v2026.06.15")
    bronze.run("epss", settings=s)
    silver.run("epss", settings=s)
    out = {t: parts for t, parts, _, _ in gold.run(settings=s)}
    assert out == {"patch_priority": 1, "vendor_risk": 1, "epss_drift": 1}
    hist = lake.open_table(uri, s).history(1)[0]
    assert hist["operation"] == "WRITE" and hist["operationParameters"]["mode"] == "Overwrite"
    assert "2026-11-26" in hist["operationParameters"]["predicate"]
    pp = _rows(s, "patch_priority")
    assert sorted({str(r["snapshot_date"]) for r in pp}) == ["2026-11-23", "2026-11-24", "2026-11-25",
                                                            "2026-11-26"]
    assert sum(1 for r in pp if str(r["snapshot_date"]) == "2026-11-23") == 3    # inchangée

    # lignage : gold.patch_priority pointe vers la version de silver.epss_daily utilisée
    log = lake.open_table(lake.table_uri("meta", "lineage_log", s), s).to_pyarrow_dataset().to_table().to_pylist()
    last = max((r for r in log if r["target_table"] == "gold.patch_priority"
                and r["source"] == "silver.epss_daily"), key=lambda r: r["target_version"])
    assert last["source_version"] == lake.open_table(lake.table_uri("silver", "epss_daily", s), s).version()
    assert last["run_id"] == lineage.RUN_ID
