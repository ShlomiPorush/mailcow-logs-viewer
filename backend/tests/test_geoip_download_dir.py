import io
import os
import tarfile
import tempfile

import pytest

from app.services import geoip_downloader as gd

BUILD_TIME = 1766400000


def _archive(content: bytes) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        info = tarfile.TarInfo("GeoLite2-City_20261222/GeoLite2-City.mmdb")
        info.size = len(content)
        info.mtime = BUILD_TIME
        archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


class _Download:
    status_code = 200

    def __init__(self, body: bytes):
        self.body = body
        self.headers = {"content-length": str(len(body))}

    def iter_content(self, chunk_size):
        yield self.body


@pytest.fixture
def dirs(monkeypatch, tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    temporary = tmp_path / "tmp"
    temporary.mkdir()
    database = data / "GeoLite2-City.mmdb"
    database.write_bytes(b"old" * 4096)
    monkeypatch.setattr(tempfile, "tempdir", str(temporary))
    monkeypatch.setattr(gd, "GEOIP_DB_DIR", str(data))
    monkeypatch.setitem(gd.DATABASES, "City", {**gd.DATABASES["City"], "path": str(database)})
    monkeypatch.setattr(gd, "get_maxmind_license_key", lambda: "key")
    monkeypatch.setattr(gd, "get_maxmind_account_id", lambda: "account")
    monkeypatch.setattr(gd.settings._inner, "geoip_source", "maxmind")
    return data, temporary, database


def _serve(monkeypatch, body: bytes):
    monkeypatch.setattr(gd.requests, "get", lambda *args, **kwargs: _Download(body))


def test_a_download_does_not_use_the_temporary_directory(monkeypatch, dirs):
    data, temporary, database = dirs
    temporary.rmdir()
    _serve(monkeypatch, _archive(b"new" * 4096))

    assert gd.download_single_database("City") is True
    assert database.read_bytes()[:3] == b"new"
    assert int(database.stat().st_mtime) == BUILD_TIME
    assert sorted(os.listdir(data)) == ["GeoLite2-City.mmdb", "GeoLite2-City.mmdb.source"]


def test_a_failed_download_leaves_no_files_and_keeps_the_old_database(monkeypatch, dirs):
    data, temporary, database = dirs
    _serve(monkeypatch, b"not an archive")

    assert gd.download_single_database("City") is False
    assert database.read_bytes()[:3] == b"old"
    assert os.listdir(data) == ["GeoLite2-City.mmdb"]
    assert os.listdir(temporary) == []


def test_an_archive_without_a_database_leaves_no_files(monkeypatch, dirs):
    data, temporary, database = dirs
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        info = tarfile.TarInfo("GeoLite2-City_20261222/README.txt")
        info.size = 2
        archive.addfile(info, io.BytesIO(b"hi"))
    _serve(monkeypatch, buffer.getvalue())

    assert gd.download_single_database("City") is False
    assert database.read_bytes()[:3] == b"old"
    assert os.listdir(data) == ["GeoLite2-City.mmdb"]


def test_files_of_an_interrupted_download_are_replaced_by_the_next_one(monkeypatch, dirs):
    data, temporary, database = dirs
    (data / "GeoLite2-City.mmdb.download.tar.gz").write_bytes(b"partial")
    (data / "GeoLite2-City.mmdb.new").write_bytes(b"partial")
    _serve(monkeypatch, _archive(b"new" * 4096))

    assert gd.download_single_database("City") is True
    assert database.read_bytes()[:3] == b"new"
    assert sorted(os.listdir(data)) == ["GeoLite2-City.mmdb", "GeoLite2-City.mmdb.source"]
