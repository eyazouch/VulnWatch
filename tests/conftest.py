import dataclasses
import sys
from pathlib import Path

import pyarrow.fs as pafs
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from vulnwatch.landing.common import LandingZone  # noqa: E402
from vulnwatch.settings import get_settings  # noqa: E402


def pytest_configure(config):
    config.addinivalue_line("markers", "s3: nécessite SeaweedFS démarré (docker compose up -d)")
    config.addinivalue_line("markers", "network: télécharge depuis les vraies sources")


@pytest.fixture
def settings(tmp_path):
    """Configuration réelle, mais cache local dans un dossier temporaire."""
    return dataclasses.replace(get_settings(), cache_dir=tmp_path / "cache")


@pytest.fixture
def local_zone(tmp_path, settings):
    """Zone d'atterrissage sur disque local : même code que sur S3, sans Docker."""
    root = tmp_path / "s3"
    root.mkdir()
    fs = pafs.SubTreeFileSystem(str(root), pafs.LocalFileSystem())
    return LandingZone(settings, fs=fs)
