import gzip

import pytest
from resolver import dns_geo


@pytest.fixture
def geo(tmp_path, monkeypatch):
    bundled = tmp_path / "bundled"
    bundled.mkdir()
    target = tmp_path / "installed"
    monkeypatch.setattr(dns_geo, "_BUNDLED_GEO_DIRS", [bundled])
    monkeypatch.setattr(dns_geo, "GEO_DIR", target)
    return bundled / "city.mmdb.gz", target / "city.mmdb"


def test_stream_and_preserve_local_db(geo, monkeypatch):
    source, target = geo
    content = b"example" * 100000
    source.write_bytes(gzip.compress(content))
    original = gzip.GzipFile.read
    reads = []

    def bounded(self, size=-1):
        reads.append(size)
        return original(self, size)

    monkeypatch.setattr(gzip.GzipFile, "read", bounded)
    dns_geo._install_bundled_dbs()
    assert target.read_bytes() == content
    assert len(reads) >= 3 and all(0 < size <= 262144 for size in reads)
    target.write_bytes(b"custom")
    dns_geo._install_bundled_dbs()
    assert target.read_bytes() == b"custom"


def test_corrupt_archive_leaves_no_partial_file(geo):
    source, target = geo
    data = gzip.compress(b"z" * 800000)
    source.write_bytes(data[:-4])
    dns_geo._install_bundled_dbs()
    assert not list(target.parent.iterdir())
    source.write_bytes(data)
    dns_geo._install_bundled_dbs()
    assert target.stat().st_size == 800000


def test_concurrent_local_install_wins(geo, monkeypatch):
    source, target = geo
    source.write_bytes(gzip.compress(b"bundled"))
    copy = dns_geo.shutil.copyfileobj

    def install_during_copy(*args, **kwargs):
        copy(*args, **kwargs)
        target.write_bytes(b"local")

    monkeypatch.setattr(dns_geo.shutil, "copyfileobj", install_during_copy)
    dns_geo._install_bundled_dbs()
    assert target.read_bytes() == b"local"
    assert list(target.parent.iterdir()) == [target]
