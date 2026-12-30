import hashlib
import io
import os
import secrets
import tarfile
import time
import zipfile

import pytest
import requests

from app.config import settings
from app.services import geoip_downloader as gd
from app.services import geoip_service

KEY = secrets.token_hex(16)
BUILT = time.time() - 15 * 86400
RELEASED = "Tue, 15 Dec 2026 17:15:36 GMT"
NEXT_RELEASE = "Fri, 18 Dec 2026 17:15:36 GMT"


def _zip(content: bytes) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(zipfile.ZipInfo("IP2LOCATION-LITE-DB11.MMDB", date_time=time.gmtime(BUILT)[:6]), content)
    return buffer.getvalue()


def _tar(content: bytes) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        info = tarfile.TarInfo("GeoLite2-City_20261215/GeoLite2-City.mmdb")
        info.size = len(content)
        info.mtime = int(BUILT)
        archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


class _Answer:
    def __init__(self, body: bytes = b"", status: int = 200, headers=None):
        self.body = body
        self.status_code = status
        self.headers = headers or {}
        self.text = body.decode("latin-1")

    def iter_content(self, chunk_size):
        yield self.body

    def close(self):
        pass


class _Publisher:
    def __init__(self):
        self.release(b"first", RELEASED)
        self.check_status = 200
        self.unreachable = False
        self.downloads = 0

    def release(self, content: bytes, released: str):
        self.zip, self.tar, self.released = _zip(content), _tar(content), released

    def _check(self, answer):
        if self.unreachable:
            raise requests.exceptions.ConnectionError(f"no route for {KEY}")
        return answer

    def get(self, url, **kwargs):
        if url.endswith(".md5"):
            line = f"{hashlib.md5(self.zip).hexdigest()}  IP2LOCATION-LITE-DB11.MMDB.ZIP\n"
            return self._check(_Answer(line.encode(), self.check_status))
        self.downloads += 1
        if "ip2location" in url:
            return _Answer(self.zip)
        return _Answer(self.tar, headers={"last-modified": self.released})

    def head(self, url, **kwargs):
        assert kwargs["auth"] == ("123456", KEY)
        assert KEY not in url
        return self._check(_Answer(status=self.check_status, headers={"last-modified": self.released}))


@pytest.fixture
def city(monkeypatch, tmp_path):
    database = tmp_path / "GeoLite2-City.mmdb"
    monkeypatch.setitem(gd.DATABASES, "City", {**gd.DATABASES["City"], "path": str(database)})
    monkeypatch.setattr(settings._inner, "maxmind_account_id", "123456")
    monkeypatch.setattr(settings._inner, "maxmind_license_key", KEY)
    monkeypatch.setattr(geoip_service, "_geoip_db_valid", True)
    return database


@pytest.fixture
def publisher(monkeypatch):
    fake = _Publisher()
    monkeypatch.setattr(gd.requests, "get", fake.get)
    monkeypatch.setattr(gd.requests, "head", fake.head)
    return fake


both_sources = pytest.mark.parametrize("source", ["ip2location", "maxmind"])


@both_sources
def test_an_old_database_that_is_still_the_latest_release_is_not_due(city, publisher, source):
    assert gd.download_single_database("City", source) is True
    assert gd.get_db_age_days(str(city)) >= gd.UPDATE_CHECK_DAYS

    assert gd.should_update_database("City", source) is False
    assert gd.installed_source("City") == source
    assert publisher.downloads == 1


@both_sources
def test_a_new_release_is_downloaded_once(city, publisher, source):
    gd.download_single_database("City", source)
    publisher.release(b"second", NEXT_RELEASE)

    assert gd.should_update_database("City", source) is True
    assert gd.download_single_database("City", source) is True
    assert city.read_bytes() == b"second"
    assert gd.should_update_database("City", source) is False


@both_sources
def test_a_check_that_gets_no_answer_downloads_as_before(city, publisher, source, caplog):
    gd.download_single_database("City", source)

    publisher.check_status = 404
    assert gd.should_update_database("City", source) is True

    publisher.unreachable = True
    assert gd.should_update_database("City", source) is True
    assert "Could not check for a new City database" in caplog.text
    assert KEY not in caplog.text


@both_sources
def test_a_damaged_database_is_downloaded_again(monkeypatch, city, publisher, source):
    gd.download_single_database("City", source)
    monkeypatch.setattr(geoip_service, "_geoip_db_valid", False)

    assert gd.should_update_database("City", source) is True


@pytest.mark.parametrize("marker, source", [(None, "maxmind"), ("ip2location", "ip2location")])
def test_a_database_without_a_known_release_is_due(city, publisher, marker, source):
    city.write_bytes(b"old")
    os.utime(city, (BUILT, BUILT))
    if marker:
        gd.Path(f"{city}.source").write_text(marker, encoding="utf-8")

    assert gd.installed_source("City") == source
    assert gd.should_update_database("City", source) is True


def test_another_source_is_downloaded_without_asking_for_its_release(city, publisher):
    gd.download_single_database("City", "ip2location")
    publisher.unreachable = True

    assert gd.should_update_database("City", "maxmind") is True
