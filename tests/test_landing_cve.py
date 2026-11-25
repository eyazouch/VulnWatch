import gzip
import io
import json
import zipfile

import pytest

from vulnwatch.landing import cve


def record(cve_id, published=None, reserved="2022-01-01T00:00:00.000Z", state="PUBLISHED",
           dv="5.1"):
    meta = {"cveId": cve_id, "state": state, "dateReserved": reserved}
    if published:
        meta["datePublished"] = published
    return {"dataType": "CVE_RECORD", "dataVersion": dv, "cveMetadata": meta, "containers": {}}


@pytest.mark.parametrize("rec, kept", [
    (record("CVE-2023-0001", "2023-01-01T10:00:00Z"), True),
    (record("CVE-2022-9999", "2023-02-01T00:00:00Z"), True),   # ID 2022 publié en 2023
    (record("CVE-2023-0002", "2022-12-31T23:59:59Z"), False),
    (record("CVE-2024-0003", None, "2024-05-01T00:00:00Z", "REJECTED"), True),
    (record("CVE-2021-0004", None, "2021-05-01T00:00:00Z", "REJECTED"), False),
    ({"cveMetadata": {}}, False),
])
def test_keep_record_uses_publication_date(rec, kept):
    assert cve.keep_record(rec, "2023-01-01") is kept


def _zip_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


def _records():
    return {
        "cves/2023/0xxx/CVE-2023-0001.json": json.dumps(record("CVE-2023-0001", "2023-03-01T00:00:00Z")).encode(),
        "cves/2020/1xxx/CVE-2020-1000.json": json.dumps(record("CVE-2020-1000", "2020-03-01T00:00:00Z")).encode(),
        "cves/2025/0xxx/CVE-2025-0042.json": json.dumps(record("CVE-2025-0042", "2025-03-01T00:00:00Z", dv="5.2")).encode(),
        "cves/2025/0xxx/CVE-2025-0043.json": b"{pas du json",
        "cves/delta.json": b"{}",            # fichier technique du dépôt, ignoré
    }


def test_nested_baseline_zip_is_filtered(tmp_path):
    inner = _zip_bytes(_records())
    outer = tmp_path / "2026-11-25_all_CVEs_at_midnight.zip.zip"
    outer.write_bytes(_zip_bytes({"cves.zip": inner}))

    parts, stats = cve.write_filtered_parts(
        cve.iter_cve_records(outer, tmp_path), "2023-01-01", tmp_path / "parts", 1)

    assert stats.seen == 4 and stats.kept == 2
    assert stats.dropped_old == 1 and stats.unreadable == 1
    assert stats.data_versions == {"5.1": 1, "5.2": 1}
    assert [n for _, n in parts] == [1, 1]          # 1 fiche par fichier demandée
    ids = []
    for path, _ in parts:
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            ids += [json.loads(line)["cveMetadata"]["cveId"] for line in fh]
    assert ids == ["CVE-2023-0001", "CVE-2025-0042"]


def test_delta_zip_flat(tmp_path):
    z = tmp_path / "delta.zip"
    z.write_bytes(_zip_bytes({f"deltaCves/{k.rsplit('/', 1)[1]}": v
                              for k, v in _records().items() if "CVE-" in k}))
    names = [n for n, _ in cve.iter_cve_records(z, tmp_path)]
    assert len(names) == 4


def test_record_content_is_preserved(tmp_path):
    rec = record("CVE-2024-1234", "2024-01-01T00:00:00Z")
    rec["containers"] = {"cna": {"credits": [{"lang": "en", "value": "Jöhn Dœ"}]}}
    parts, _ = cve.write_filtered_parts(
        [("x/CVE-2024-1234.json", json.dumps(rec).encode())], "2023-01-01", tmp_path, 10)
    with gzip.open(parts[0][0], "rt", encoding="utf-8") as fh:
        assert json.loads(fh.readline()) == rec


def _asset(kind, day, hour=None):
    name = (f"{day}_all_CVEs_at_midnight.zip.zip" if kind == "baseline"
            else f"{day}_delta_CVEs_at_{hour}Z.zip")
    return cve.ReleaseAsset(kind, day, hour, name, f"https://x/{name}", 1, "tag")


def test_pick_assets_latest_day_and_last_deltas():
    assets = [_asset("baseline", "2026-11-24"), _asset("baseline", "2026-11-25")] + [
        _asset("delta", "2026-11-25", f"{h:02d}00") for h in range(1, 6)
    ] + [_asset("delta", "2026-11-24", "2300")]
    base, deltas = cve.pick_assets(assets, None, 3)
    assert base.day == "2026-11-25"
    assert [d.hour for d in deltas] == ["0300", "0400", "0500"]
    base, deltas = cve.pick_assets(assets, "2026-11-24", 3)
    assert base.day == "2026-11-24" and [d.hour for d in deltas] == ["2300"]


@pytest.mark.parametrize("name, kind", [
    ("2026-11-25_all_CVEs_at_midnight.zip.zip", "baseline"),
    ("2026-11-25_delta_CVEs_at_2200Z.zip", "delta"),
    ("release_notes.md", None),
])
def test_asset_name_patterns(name, kind):
    found = ("baseline" if cve.BASELINE_RE.match(name)
             else "delta" if cve.DELTA_RE.match(name) else None)
    assert found == kind


def test_logical_keys():
    assert cve.logical_key(_asset("baseline", "2026-11-25")) == "cve/baseline/2026-11-25"
    assert cve.logical_key(_asset("delta", "2026-11-25", "2200")) == "cve/delta/2026-11-25/2200Z"
