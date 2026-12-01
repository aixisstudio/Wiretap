"""
Wiretap — legacy Snitch data-dir adoption regression tests.

EN: Pre-rename installs (Snitch <= 1.6.4) stored db/config/token in the
    Snitch-flavoured platform data dir. First Wiretap launch must adopt
    it (never overwrite an existing Wiretap dir, never crash without one).
FR: Les installs d'avant renommage stockaient tout dans le dossier Snitch.
    Le premier lancement Wiretap doit l'adopter sans écraser ni planter.
"""

import sys

import paths


def _platform_dirs(home):
    """EN: (legacy, current) data dirs for the running platform."""
    if sys.platform == "win32":
        base = home / "AppData" / "Local"
        return base / "Snitch", base / "Wiretap"
    if sys.platform == "darwin":
        base = home / "Library" / "Application Support"
        return base / "Snitch", base / "Wiretap"
    base = home / ".local" / "share"
    return base / "snitch", base / "wiretap"


def _use_tmp_home(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("WIRETAP_USER_DATA", "1")
    monkeypatch.delenv("WIRETAP_DATA_DIR", raising=False)
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    if sys.platform == "win32":
        monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "AppData" / "Local"))


def test_legacy_snitch_dir_adopted(monkeypatch, tmp_path):
    _use_tmp_home(monkeypatch, tmp_path)
    legacy, current = _platform_dirs(tmp_path)
    legacy.mkdir(parents=True)
    (legacy / "wiretap.db").write_text("history")
    d = paths.data_dir()
    assert d == current
    assert (d / "wiretap.db").read_text() == "history"
    assert not legacy.exists()


def test_existing_wiretap_dir_never_overwritten(monkeypatch, tmp_path):
    _use_tmp_home(monkeypatch, tmp_path)
    legacy, current = _platform_dirs(tmp_path)
    legacy.mkdir(parents=True)
    (legacy / "wiretap.db").write_text("old")
    current.mkdir(parents=True)
    (current / "wiretap.db").write_text("new")
    d = paths.data_dir()
    assert (d / "wiretap.db").read_text() == "new"
    assert legacy.exists()  # EN: legacy left in place, untouched


def test_no_legacy_dir_fresh_start(monkeypatch, tmp_path):
    _use_tmp_home(monkeypatch, tmp_path)
    _, current = _platform_dirs(tmp_path)
    d = paths.data_dir()
    assert d == current and d.is_dir()
