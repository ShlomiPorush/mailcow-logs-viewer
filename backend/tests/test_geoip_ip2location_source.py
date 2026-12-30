import io
import os
import time
import zipfile
from datetime import datetime, timezone

import pytest
from fastapi import HTTPException

from app.config import normalize_geoip_source, settings
from app.routers import settings as settings_router
from app.services import geoip_downloader as gd

BUILT = (2026, 12, 15, 2, 0, 0)


def _zip(content: bytes, name: str = "IP2LOCATION-LITE-DB11.MMDB") -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(zipfile.ZipInfo("README_LITE.TXT", date_time=BUILT), b"readme")
        archive.writestr(zipfile.ZipInfo(name, date_time=BUILT), content)
    return buffer.getvalue()


class _Download:
    status_code = 200

    def __init__(self, body: bytes):
        self.body = body
        self.headers = {"content-length": str(len(body))}

    def iter_content(self, chunk_size):
        yield self.body


@pytest.fixture
def city(monkeypatch, tmp_path):
    (tmp_path / "data").mkdir()
    database = tmp_path / "data" / "GeoLite2-City.mmdb"
    monkeypatch.setitem(gd.DATABASES, "City", {**gd.DATABASES["City"], "path": str(database)})
    monkeypatch.setattr(settings._inner, "maxmind_account_id", None)
    monkeypatch.setattr(settings._inner, "maxmind_license_key", None)
    return database


def _source(monkeypatch, source):
    monkeypatch.setattr(settings._inner, "geoip_source", source)


def test_ip2location_downloads_the_zip_without_an_account(monkeypatch, city):
    calls = []

    def get(url, **kwargs):
        calls.append((url, kwargs))
        return _Download(_zip(b"lite" * 4096))

    monkeypatch.setattr(gd.requests, "get", get)

    assert gd.download_single_database("City", "ip2location") is True
    assert city.read_bytes()[:4] == b"lite"
    assert int(city.stat().st_mtime) == int(datetime(*BUILT, tzinfo=timezone.utc).timestamp())
    assert gd.installed_source("City") == "ip2location"
    assert sorted(os.listdir(city.parent)) == ["GeoLite2-City.mmdb", "GeoLite2-City.mmdb.source"]
    [(url, kwargs)] = calls
    assert url == gd.IP2LOCATION_DOWNLOAD_URLS["City"]
    assert "auth" not in kwargs and "params" not in kwargs


def test_a_zip_without_a_database_keeps_the_old_one(monkeypatch, city):
    city.write_bytes(b"old" * 4096)
    monkeypatch.setattr(gd.requests, "get", lambda *a, **k: _Download(_zip(b"x", name="README.TXT")))

    assert gd.download_single_database("City", "ip2location") is False
    assert city.read_bytes()[:3] == b"old"
    assert os.listdir(city.parent) == ["GeoLite2-City.mmdb"]


def test_a_database_from_before_this_change_counts_as_maxmind(monkeypatch, city):
    city.write_bytes(b"old")

    assert gd.installed_source("City") == "maxmind"
    assert gd.should_update_database("City", "maxmind") is False


def test_switching_the_source_makes_a_fresh_database_due(monkeypatch, city):
    city.write_bytes(b"old")
    os.utime(city, (time.time(), time.time()))

    assert gd.should_update_database("City", "ip2location") is True

    gd.Path(f"{city}.source").write_text("ip2location", encoding="utf-8")
    assert gd.should_update_database("City", "ip2location") is False


def test_one_update_run_keeps_the_source_it_started_with(monkeypatch, city):
    _source(monkeypatch, "ip2location")
    used = []

    def download(name, source):
        used.append(source)
        _source(monkeypatch, "off")
        return True

    monkeypatch.setattr(gd, "should_update_database", lambda name, source: True)
    monkeypatch.setattr(gd, "download_single_database", download)

    gd.update_geoip_database_if_needed("ip2location")

    assert used == ["ip2location", "ip2location"]


def test_ip2location_needs_no_maxmind_keys(monkeypatch, city):
    _source(monkeypatch, "maxmind")
    assert gd.is_geoip_configured() is False
    _source(monkeypatch, "ip2location")
    assert gd.is_geoip_configured() is True


def test_the_status_says_where_each_database_came_from(monkeypatch, city):
    _source(monkeypatch, "ip2location")
    city.write_bytes(b"old")

    status = gd.get_geoip_status()

    assert status["source"] == "ip2location"
    assert status["City"]["source"] == "maxmind"


@pytest.mark.parametrize("value, expected", [
    ("IP2Location ", "ip2location"), ("maxmind", "maxmind"), ("OFF", "off"), ("", None), ("dbip", None), (None, None),
])
def test_an_unknown_or_empty_source_means_automatic(value, expected):
    assert normalize_geoip_source(value) == expected


@pytest.mark.parametrize("account, key, expected", [
    ("123", "secret", "maxmind"), ("123", None, "ip2location"), (None, None, "ip2location"),
])
def test_without_a_chosen_source_maxmind_keys_decide(monkeypatch, city, account, key, expected):
    _source(monkeypatch, None)
    monkeypatch.setattr(settings._inner, "maxmind_account_id", account)
    monkeypatch.setattr(settings._inner, "maxmind_license_key", key)

    assert settings.active_geoip_source == expected
    assert gd.is_geoip_configured() is True


def test_a_chosen_source_wins_over_maxmind_keys(monkeypatch, city):
    monkeypatch.setattr(settings._inner, "maxmind_account_id", "123")
    monkeypatch.setattr(settings._inner, "maxmind_license_key", "secret")
    _source(monkeypatch, "ip2location")

    assert settings.active_geoip_source == "ip2location"


def test_off_downloads_nothing_and_looks_nothing_up(monkeypatch, city):
    from app.services import geoip_service

    city.write_bytes(b"old")
    _source(monkeypatch, "off")

    assert gd.is_geoip_configured() is False
    assert geoip_service.is_geoip_available() is False
    assert geoip_service.get_city_reader() is None
    assert settings_router._job_off_reason("update_geoip") == ("GeoIP is turned off", "geoip")


def test_settings_show_the_source_in_force(monkeypatch, city):
    _source(monkeypatch, None)

    assert settings_router._effective_config_for_editable(settings)["geoip_source"] == "ip2location"


def test_saving_an_unknown_source_is_refused():
    with pytest.raises(HTTPException) as refused:
        settings_router._validate_choices({"geoip_source": "dbip"})
    assert refused.value.status_code == 400

    allowed = {"geoip_source": "IP2LOCATION"}
    settings_router._validate_choices(allowed)
    assert allowed == {"geoip_source": "ip2location"}
