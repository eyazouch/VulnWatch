import os

import pytest

from vulnwatch import versions
from vulnwatch.landing.common import LandingZone, Manifest
from vulnwatch.settings import load_dotenv


def test_pinned_versions_installed():
    """L'environnement de test doit être exactement la pile imposée."""
    bad = [r for r in versions.collect() if not r[3]]
    assert bad == []


def test_version_check_raises_on_mismatch(monkeypatch):
    monkeypatch.setitem(versions.REQUIRED_PACKAGES, "duckdb", "0.0.1")
    with pytest.raises(versions.VersionError):
        versions.check(strict=True)


def test_dotenv_does_not_override_environment(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("# commentaire\nVW_TEST_A=fichier\nVW_TEST_B='quoted'\n", encoding="utf-8")
    monkeypatch.setenv("VW_TEST_A", "deja-la")
    monkeypatch.delenv("VW_TEST_B", raising=False)
    values = load_dotenv(env)
    assert values == {"VW_TEST_A": "fichier", "VW_TEST_B": "quoted"}
    assert os.environ["VW_TEST_A"] == "deja-la"
    assert os.environ["VW_TEST_B"] == "quoted"


def test_manifest_written_last_and_listed(local_zone: LandingZone, tmp_path):
    f = tmp_path / "x.json"
    f.write_text('{"a": 1}', encoding="utf-8")
    obj = local_zone.put_file(f, "kev/date=2026-11-25/x.json", records=1)
    # tant que le manifeste n'est pas écrit, l'unité n'est pas considérée comme atterrie
    assert not local_zone.is_landed("kev/2026-11-25")
    m = Manifest("kev", "kev/2026-11-25", "https://x", "sha", 8, "t", objects=[obj])
    local_zone.commit(m)
    assert local_zone.is_landed("kev/2026-11-25")
    listed = local_zone.list_manifests("kev")
    assert [x.logical_key for x in listed] == ["kev/2026-11-25"]
    assert listed[0].objects[0].key == "kev/date=2026-11-25/x.json"
    assert listed[0].objects[0].records == 1
    # sur disque, hors du stockage objet, et sans fichier .part résiduel
    landed = local_zone.path("kev/date=2026-11-25/x.json")
    assert landed.read_text(encoding="utf-8") == '{"a": 1}'
    assert not list(local_zone.root.rglob("*.part"))


def test_default_landing_dir_is_on_disk_in_project():
    from vulnwatch.settings import PROJECT_ROOT, get_settings

    s = get_settings()
    assert s.landing_dir.is_relative_to(PROJECT_ROOT) or s.landing_dir.is_absolute()
    assert not str(s.landing_dir).startswith("s3:")
