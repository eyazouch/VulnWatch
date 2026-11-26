import gzip
from datetime import date

from vulnwatch.landing import epss, kev
from vulnwatch.landing.common import Download, utc_now


def test_header_2021_no_comment_no_header():
    info = epss.parse_header(["CVE-2021-0001,0.00042\n", "CVE-2021-0002,0.1\n"])
    assert info["has_comment"] is False and info["columns"] is None
    assert info["n_fields"] == 2


def test_header_2022_with_percentile():
    info = epss.parse_header([
        "#model_version:v2022.01.01,score_date:2022-06-01T00:00:00+0000\n",
        "cve,epss,percentile\n",
    ])
    assert info["model_version"] == "v2022.01.01"
    assert info["columns"] == ["cve", "epss", "percentile"]


def test_header_v4_model():
    info = epss.parse_header([
        "#model_version:v2025.03.14,score_date:2025-03-17T12:55:00Z\n", "cve,epss,percentile\n"])
    assert info["model_version"] == "v2025.03.14"
    assert info["score_date"].startswith("2025-03-17")


def test_target_dates_combines_snapshots_and_recent(settings):
    days = epss.target_dates(settings, recent_days=3, today=date(2026, 11, 25))
    assert {"2026-11-25", "2026-11-24", "2026-11-23"} <= set(days)
    assert "2026-11-22" not in days
    assert "2021-06-01" in days and "2025-03-17" in days
    assert days == sorted(days)


def _fake_epss_download(url, dest, retries=None):
    dest.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(dest, "wt") as fh:
        fh.write("#model_version:v2025.03.14,score_date:2025-03-17T00:00:00Z\n")
        fh.write("cve,epss,percentile\nCVE-2024-0001,0.5,0.9\n")
    return Download(url, dest, "abc123", dest.stat().st_size, utc_now())


def test_epss_landing_is_idempotent(local_zone, monkeypatch):
    calls = []

    def fake(url, dest, retries=None):
        calls.append(url)
        return _fake_epss_download(url, dest, retries)

    monkeypatch.setattr(epss, "download", fake)
    first = epss.land_day(local_zone, "2025-03-17")
    assert first is not None
    assert first.objects[0].key == "epss/date=2025-03-17/epss_scores-2025-03-17.csv.gz"
    assert local_zone.path(first.objects[0].key).is_file()
    assert first.extra["format"]["model_version"] == "v2025.03.14"

    assert epss.land_day(local_zone, "2025-03-17") is None     # 2e passage : rien
    assert len(calls) == 1
    assert epss.land_day(local_zone, "2025-03-17", force=True) is not None
    assert len(calls) == 2


def test_epss_missing_day_is_skipped(local_zone, monkeypatch):
    from vulnwatch.landing.common import NotPublishedYet

    def missing(url, dest, retries=None):
        raise NotPublishedYet(url)

    monkeypatch.setattr(epss, "download", missing)
    assert epss.land_day(local_zone, "2099-01-01") is None
    assert not local_zone.is_landed("epss/2099-01-01")


import pytest  # noqa: E402


@pytest.mark.parametrize("code", [403, 404])
def test_missing_file_codes_mean_not_published(monkeypatch, tmp_path, code):
    import urllib.error

    from vulnwatch.landing import common

    def refuse(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, code, "missing", {}, None)

    monkeypatch.setattr(common.urllib.request, "urlopen", refuse)
    with pytest.raises(common.NotPublishedYet):
        common.download("https://example.invalid/x.csv.gz", tmp_path / "x.csv.gz", retries=1)
    assert not (tmp_path / "x.csv.gz.part").exists()


class _FlakyResponse:
    """Réponse HTTP qui envoie un morceau puis coupe la connexion (WinError 10054)."""

    def __init__(self, body: bytes, fail: bool):
        self.body, self.fail, self.sent = body, fail, False
        self.headers = {"Content-Length": str(len(body))}

    def read(self, n=-1):
        if self.sent:
            if self.fail:
                raise ConnectionResetError(10054, "connexion fermée par l'hôte distant")
            return b""
        self.sent = True
        return self.body[: len(self.body) // 2] if self.fail else self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _flaky_urlopen(body: bytes, failures: int):
    calls = {"n": 0}

    def urlopen(req, timeout=None):
        calls["n"] += 1
        return _FlakyResponse(body, fail=calls["n"] <= failures)

    return urlopen, calls


def test_download_retries_after_connection_reset(monkeypatch, tmp_path):
    from vulnwatch.landing import common

    monkeypatch.setattr(common.time, "sleep", lambda s: None)
    urlopen, calls = _flaky_urlopen(b"0123456789" * 100, failures=2)
    monkeypatch.setattr(common.urllib.request, "urlopen", urlopen)
    dl = common.download("https://example.invalid/f.gz", tmp_path / "f.gz", retries=4)
    assert calls["n"] == 3
    assert (tmp_path / "f.gz").read_bytes() == b"0123456789" * 100
    assert dl.size == 1000 and not (tmp_path / "f.gz.part").exists()


def test_json_read_is_retried_too(monkeypatch):
    from vulnwatch.landing import common

    monkeypatch.setattr(common.time, "sleep", lambda s: None)
    urlopen, calls = _flaky_urlopen(b'[{"tag_name": "x"}]', failures=1)
    monkeypatch.setattr(common.urllib.request, "urlopen", urlopen)
    assert common.http_get_json("https://example.invalid/api", retries=3) == [{"tag_name": "x"}]
    assert calls["n"] == 2


def test_gives_up_after_max_retries(monkeypatch, tmp_path):
    from vulnwatch.landing import common

    monkeypatch.setattr(common.time, "sleep", lambda s: None)
    urlopen, calls = _flaky_urlopen(b"x" * 100, failures=99)
    monkeypatch.setattr(common.urllib.request, "urlopen", urlopen)
    with pytest.raises(ConnectionResetError):
        common.download("https://example.invalid/f.gz", tmp_path / "f.gz", retries=3)
    assert calls["n"] == 3 and not (tmp_path / "f.gz.part").exists()


def test_kev_describe():
    doc = {"catalogVersion": "2026.11.24", "count": 2, "vulnerabilities": [
        {"cveID": "CVE-2024-1", "dateAdded": "2024-01-01", "dueDate": "2024-01-22"},
        {"cveID": "CVE-2024-2", "dateAdded": "2024-01-02", "cwes": ["CWE-79"]},
    ]}
    info = kev.describe(doc)
    assert info["rows"] == 2 and info["catalog_version"] == "2026.11.24"
    assert "cwes" in info["columns"] and "cveID" in info["columns"]
