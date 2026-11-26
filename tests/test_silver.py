"""Couche silver de bout en bout, sur de vraies tables Delta dans un dossier temporaire :
atterrissage simulé → bronze → silver, puis vérification du MERGE, de la quarantaine,
du blocage d'un lot, de l'idempotence et des dimensions."""

import copy
import dataclasses
import gzip
import json

import pyarrow as pa
import pytest

from vulnwatch import bronze, lake, quality, silver
from vulnwatch.landing.common import LandingZone, Manifest
from vulnwatch.silver.common import session


@pytest.fixture
def s(settings, tmp_path):
    return dataclasses.replace(settings, lake_root=(tmp_path / "lake").as_posix())


def _land(zone, logical_key, path, key, records=None):
    obj = zone.put_file(path, key, records=records)
    zone.commit(Manifest(logical_key.split("/")[0], logical_key, "https://x", obj.sha256,
                         obj.bytes, "t", objects=[obj], extra={"day": logical_key.split("/")[-1]}))


def _read(s, layer, name):
    dt = lake.open_table(lake.table_uri(layer, name, s), s)
    return None if dt is None else dt.to_pyarrow_dataset().to_table().to_pylist()


def cve(cve_id, updated, score=7.5, v4=None, vendors=("Acme",), cwe="CWE-79", credits=(),
        state="PUBLISHED"):
    def sev(x):
        return "CRITICAL" if x >= 9 else "HIGH" if x >= 7 else "MEDIUM" if x >= 4 else "LOW"

    metrics = [{"cvssV3_1": {"baseScore": score, "baseSeverity": sev(score),
                             "vectorString": "CVSS:3.1/AV:N"}}]
    if v4 is not None:
        metrics.append({"cvssV4_0": {"baseScore": v4, "baseSeverity": "CRITICAL",
                                     "vectorString": "CVSS:4.0/AV:N"}})
    return {
        "dataType": "CVE_RECORD", "dataVersion": "5.2",
        "cveMetadata": {"cveId": cve_id, "state": state, "assignerShortName": "mitre",
                        "dateReserved": "2024-01-01T00:00:00Z", "datePublished": "2024-02-01T00:00:00Z",
                        "dateUpdated": updated},
        "containers": {"cna": {
            "title": f"Faille {cve_id}", "descriptions": [{"lang": "en", "value": "desc"}],
            "metrics": metrics,
            "affected": [{"vendor": v, "product": "Widget", "defaultStatus": "affected",
                          "versions": [{"version": "1.0"}]} for v in vendors],
            "problemTypes": [{"descriptions": [{"cweId": cwe, "description": f"{cwe} Cross-site Scripting",
                                                "lang": "en", "type": "CWE"}]}],
            "credits": [{"lang": "en", "type": "finder", "value": c} for c in credits],
        }},
        "adp": [],
    }


def _write_cve(zone, tmp_path, logical_key, key, records):
    p = tmp_path / (logical_key.replace("/", "_") + ".ndjson.gz")
    with gzip.open(p, "wt", encoding="utf-8") as fh:
        for r in records:
            fh.write(json.dumps(r) + "\n")
    _land(zone, logical_key, p, key, records=len(records))


def _write_epss(zone, tmp_path, day, rows):
    p = tmp_path / f"epss_{day}.csv.gz"
    with gzip.open(p, "wt", encoding="utf-8") as fh:
        fh.write(f"#model_version:v2025.03.14,score_date:{day}T00:00:00Z\ncve,epss,percentile\n")
        for c, e, pc in rows:
            fh.write(f"{c},{e},{pc}\n")
    _land(zone, f"epss/{day}", p, f"epss/date={day}/epss_scores-{day}.csv.gz")


def _write_kev(zone, tmp_path, day, vulns):
    p = tmp_path / f"kev_{day}.json"
    p.write_text(json.dumps({"catalogVersion": day, "dateReleased": f"{day}T00:00:00Z",
                             "vulnerabilities": vulns}), encoding="utf-8")
    _land(zone, f"kev/{day}", p, f"kev/date={day}/known_exploited_vulnerabilities.json")


# ---------------------------------------------------------------------------
def test_quality_quarantine_and_block(s):
    con = session(s)
    data = pa.table({"cve_id": ["CVE-2024-0001", "pas-un-id", "CVE-2024-0003"],
                     "epss": [0.5, 0.2, 1.7], "percentile": [0.9, None, 0.5]})
    out = quality.evaluate(con, "epss_daily", data, "b1", settings=s)
    # 2 lignes fautives sur 3 (> 5 %) sur des règles bloquantes → lot bloqué
    assert out.blocked
    assert out.clean.column("cve_id").to_pylist() == ["CVE-2024-0001"]
    assert sorted(out.failed_keys) == ["CVE-2024-0003", "pas-un-id"]
    rules = {r["rule_name"]: r for r in out.log}
    assert rules["epss_cve_id_format"]["rows_failed"] == 1
    assert rules["epss_probability_range"]["outcome"] == "blocked"
    assert rules["epss_percentile_range"]["outcome"] == "pass"         # NULL autorisé
    payload = json.loads(out.quarantine.column("payload")[0].as_py())
    assert "_row_in_batch" in payload                                    # ligne complète gardée

    relaxed = copy.deepcopy(s.quality)
    relaxed["defaults"]["block_threshold_pct"] = 90.0
    out = quality.evaluate(con, "epss_daily", data, "b1", settings=dataclasses.replace(s, quality=relaxed))
    assert not out.blocked and out.clean.num_rows == 1                  # quarantaine seule


def test_quarantined_cvss_is_not_the_main_score(s, tmp_path):
    zone = LandingZone(s)
    bad = cve("CVE-2024-0001", "2024-03-01T00:00:00Z", score=7.5, v4=9.3)
    # gravité déclarée incohérente avec le score v4 (9.3 doit être CRITICAL)
    bad["containers"]["cna"]["metrics"][1]["cvssV4_0"]["baseSeverity"] = "LOW"
    fillers = [cve(f"CVE-2024-1{i:03d}", "2024-03-01T00:00:00Z") for i in range(30)]
    _write_cve(zone, tmp_path, "cve/baseline/2026-11-26", "cve/baseline/date=2026-11-26/p.ndjson.gz",
               [bad] + fillers)
    bronze.run("cve", settings=s)
    silver.run("cve", settings=s)
    row = [r for r in _read(s, "silver", "cve") if r["cve_id"] == "CVE-2024-0001"][0]
    assert (row["cvss_version"], row["cvss_score"]) == ("3.1", 7.5)     # la mesure v4 est écartée
    q = _read(s, "silver", "quarantine")
    assert [(r["rule_name"], r["record_key"]) for r in q] == [("cvss_severity_matches_score", "CVE-2024-0001")]


def test_rebuild_reprocesses_everything(s, tmp_path):
    zone = LandingZone(s)
    _write_cve(zone, tmp_path, "cve/baseline/2026-11-26", "cve/baseline/date=2026-11-26/p.ndjson.gz",
               [cve(f"CVE-2024-1{i:03d}", "2024-03-01T00:00:00Z") for i in range(5)])
    bronze.run("cve", settings=s)
    silver.run("cve", settings=s)
    assert silver.run("cve", settings=s)["cve"] == []                     # rien à refaire
    res = silver.run("cve", settings=s, rebuild_first=True)["cve"]
    assert [r["status"] for r in res] == ["done"]                         # tout retraité
    assert len(_read(s, "silver", "cve")) == 5
    assert lake.open_table(lake.table_uri("silver", "cve", s), s).version() == 0   # table neuve
    reg = [r for r in _read(s, "meta", "batch_registry") if r["source_table"] == "raw_cve"]
    assert len(reg) == 1                                                  # l'ancienne entrée est retirée


def test_rules_config_has_at_least_five_rules(s):
    rules = quality.load_rules(s)
    assert len(rules) >= 5
    assert {"cve", "cve_cvss", "epss_daily", "kev"} <= {r.table for r in rules}


def test_cve_merge_corrections_quarantine_and_idempotence(s, tmp_path):
    zone = LandingZone(s)
    # 1 fiche invalide sur 33 (3 %, sous le seuil de 5 %) : quarantaine sans bloquer le lot
    fillers = [cve(f"CVE-2024-1{i:03d}", "2024-03-01T00:00:00Z") for i in range(30)]
    base = [cve("CVE-2024-0001", "2024-03-01T00:00:00Z", vendors=("Acme", "Globex"), credits=("Jane Doe",)),
            cve("CVE-2024-0002", "2024-03-01T00:00:00Z", score=5.0),
            cve("CVE-2024-0003", "2024-03-01T00:00:00Z", state="BIZARRE")] + fillers
    _write_cve(zone, tmp_path, "cve/baseline/2026-11-26", "cve/baseline/date=2026-11-26/part-00000.ndjson.gz", base)
    # delta cumulatif : 0001 corrigée (score 9.8 + CVSS v4, Globex retiré), 0002 inchangée
    delta = [cve("CVE-2024-0001", "2026-11-26T10:00:00Z", score=9.8, v4=9.3, vendors=("Acme",),
                 credits=("Jane Doe",)),
             cve("CVE-2024-0002", "2024-03-01T00:00:00Z", score=5.0)]
    _write_cve(zone, tmp_path, "cve/delta/2026-11-26/1000Z",
               "cve/delta/date=2026-11-26/hour=1000Z/part-00000.ndjson.gz", delta)
    bronze.run("cve", settings=s)

    res = silver.run("cve", settings=s)["cve"]
    assert [(r["batch"], r["status"]) for r in res] == [
        ("cve_baseline_2026-11-26", "done"), ("cve_delta_2026-11-26_1000Z", "done")]
    assert res[0]["quarantined"] == 1
    assert res[1]["effective"] == 1                       # seule la fiche corrigée est retraitée
    assert res[1]["metrics"]["num_target_rows_updated"] == 1

    rows = {r["cve_id"]: r for r in _read(s, "silver", "cve")}
    assert len(rows) == 32 and "CVE-2024-0003" not in rows                # 0003 en quarantaine
    c1 = rows["CVE-2024-0001"]
    assert (c1["cvss_score"], c1["cvss_version"], c1["has_cvss_v4"]) == (9.3, "4.0", True)
    assert c1["credits"][0]["value"] == "Jane Doe" and c1["credits_count"] == 1
    assert c1["_silver_batch_id"] == "cve_delta_2026-11-26_1000Z"
    assert rows["CVE-2024-0002"]["_silver_batch_id"] == "cve_baseline_2026-11-26"
    assert rows["CVE-2024-0002"]["cve_sk"] != c1["cve_sk"]

    # tables filles : Globex a disparu de la fiche corrigée → ligne supprimée
    prods = {(p["cve_id"], p["vendor_key"]) for p in _read(s, "silver", "cve_products")}
    assert ("CVE-2024-0001", "globex") not in prods and ("CVE-2024-0001", "acme") in prods
    cvss = {(c["cve_id"], c["cvss_version"]): c["base_score"] for c in _read(s, "silver", "cve_cvss")}
    assert cvss[("CVE-2024-0001", "3.1")] == 9.8 and cvss[("CVE-2024-0001", "4.0")] == 9.3
    assert not any(k[0] == "CVE-2024-0003" for k in cvss)                 # pas de fille orpheline

    # quarantaine + journal qualité + registre + lignage
    q = _read(s, "silver", "quarantine")
    assert {(r["rule_name"], r["record_key"]) for r in q} == {("cve_state_known", "CVE-2024-0003")}
    reg = _read(s, "meta", "batch_registry")
    assert {r["batch_id"] for r in reg if r["status"] == "done"} == {
        "cve_baseline_2026-11-26", "cve_delta_2026-11-26_1000Z"}
    lin = _read(s, "meta", "lineage_log")
    assert any(r["target_table"] == "silver.cve" and r["source"] == "bronze.raw_cve" for r in lin)

    # time travel : la version 0 de silver.cve garde l'ancien score
    v0 = lake.open_table(lake.table_uri("silver", "cve", s), s, version=0)
    old = {r["cve_id"]: r["cvss_score"] for r in v0.to_pyarrow_dataset().to_table().to_pylist()}
    assert old["CVE-2024-0001"] == 7.5

    # idempotence : relancer ne traite rien
    before = lake.open_table(lake.table_uri("silver", "cve", s), s).version()
    assert silver.run("cve", settings=s)["cve"] == []
    assert lake.open_table(lake.table_uri("silver", "cve", s), s).version() == before


def test_epss_partitions_block_and_dims(s, tmp_path):
    zone = LandingZone(s)
    _write_epss(zone, tmp_path, "2026-11-25", [("CVE-2024-0001", 0.2, 0.9), ("CVE-2024-0002", 0.004, 0.3)])
    _write_epss(zone, tmp_path, "2026-11-26", [("CVE-2024-0001", 0.4, 0.95), ("pas-un-id", 0.1, 0.5)])
    _write_kev(zone, tmp_path, "2026-11-26", [
        {"cveID": "CVE-2024-0001", "vendorProject": "Acme ", "product": "Widget", "dateAdded": "2026-11-01",
         "dueDate": "2026-11-22", "knownRansomwareCampaignUse": "Known", "cwes": ["CWE-79"]}])
    _write_cve(zone, tmp_path, "cve/baseline/2026-11-26", "cve/baseline/date=2026-11-26/p.ndjson.gz",
               [cve("CVE-2024-0001", "2024-03-01T00:00:00Z", vendors=("ACME",))])
    bronze.run(settings=s)

    res = silver.run(settings=s)
    epss = {r["batch"]: r["status"] for r in res["epss"]}
    # 1 identifiant invalide sur 2 lignes (50 % > 5 %) → le jour 26 est refusé en entier
    assert epss == {"epss_2026-11-25": "done", "epss_2026-11-26": "blocked"}
    daily = _read(s, "silver", "epss_daily")
    assert {str(r["score_date"]) for r in daily} == {"2026-11-25"}
    assert {r["epss_band"] for r in daily} == {"élevé (≥ 10 %)", "faible (< 1 %)"}
    log = _read(s, "meta", "quality_log")
    assert any(r["batch_id"] == "epss_2026-11-26" and r["outcome"] == "blocked" for r in log)

    kev = _read(s, "silver", "kev")[0]
    assert kev["ransomware_known"] is True and kev["remediation_days"] == 21
    assert kev["vendor_key"] == "acme"

    vendors = {v["vendor_key"]: v for v in _read(s, "silver", "dim_vendor")}
    assert vendors["acme"]["spellings_count"] == 2          # « ACME » (CVE) et « Acme » (KEV)
    assert vendors["acme"]["cve_count"] == 1 and vendors["acme"]["kev_count"] == 1
    cwe = {c["cwe_id"]: c for c in _read(s, "silver", "dim_cwe")}
    assert cwe["CWE-79"]["cwe_name"] == "Cross-site Scripting"

    # un lot bloqué est retenté au lancement suivant (règles ou données corrigées entre-temps)
    again = silver.run("epss", settings=s)["epss"]
    assert [(r["batch"], r["status"]) for r in again] == [("epss_2026-11-26", "blocked")]
