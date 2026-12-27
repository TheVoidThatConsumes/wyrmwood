from __future__ import annotations

import hashlib
import io
import shutil
import tarfile
import subprocess
from pathlib import Path

import pytest

from wyrm import update


def _product_tarball(path: Path, marker: str = "packages/wyrm-common/MARKER") -> None:
    with tarfile.open(path, "w:gz") as archive:
        data = b"x"
        info = tarfile.TarInfo(marker)
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))


def _release(tmp_path: Path, version: str = "9.9.9", prefix: str = "wyrm") -> update.Release:
    tarball = tmp_path / f"{prefix}-{version}.tar.gz"
    _product_tarball(tarball)
    sums = tmp_path / "SHA256SUMS"
    digest = hashlib.sha256(tarball.read_bytes()).hexdigest()
    sums.write_text(f"{digest}  {tarball.name}\n", encoding="utf-8")
    signature = tmp_path / "SHA256SUMS.sig"
    signature.write_bytes(b"signature")
    return update.Release(version, tarball, sums, signature)


def test_version_order_rejects_bad_versions():
    assert update._version_tuple("0.3.0") > update._version_tuple("0.2.9")
    with pytest.raises(update.UpdateError):
        update._version_tuple("0.3")


def test_discover_picks_newest_signed(tmp_path, monkeypatch):
    older = tmp_path / "older"
    newer = tmp_path / "newer"
    older.mkdir()
    newer.mkdir()
    _release(older, "0.3.0")
    _release(newer, "0.4.0")
    (newer / "wyrmwood-0.5.0.tar.gz").write_bytes(b"unsigned")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(update, "DEFAULT_UPDATE_DIRS", (older, newer))
    monkeypatch.setattr(update, "MEDIA_ROOTS", ())
    versions = [item.version for item in update.discover()]
    assert versions == ["0.4.0", "0.3.0"]


def test_explicit_release_requires_manifest(tmp_path):
    tarball = tmp_path / "wyrmwood-9.9.9.tar.gz"
    tarball.write_bytes(b"x")
    with pytest.raises(update.UpdateError):
        update.discover(tarball)


def test_check_returns_none_when_current(tmp_path, monkeypatch):
    _release(tmp_path, "0.3.0")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(update, "DEFAULT_UPDATE_DIRS", (tmp_path,))
    monkeypatch.setattr(update, "MEDIA_ROOTS", ())
    assert update.check() is None


def test_verify_round_trip_and_tamper(tmp_path):
    if not subprocess.run(["sh", "-c", "command -v openssl"], capture_output=True).returncode == 0:
        pytest.skip("openssl not available")
    release = _release(tmp_path)
    key = tmp_path / "release.pem"
    pub = tmp_path / "release.pub"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ED25519", "-aes-256-cbc",
         "-pass", "pass:test", "-out", str(key)],
        check=True, capture_output=True,
    )
    subprocess.run(
        ["openssl", "pkey", "-in", str(key), "-passin", "pass:test",
         "-pubout", "-out", str(pub)],
        check=True, capture_output=True,
    )
    subprocess.run(
        ["openssl", "pkeyutl", "-sign", "-rawin", "-in", str(release.sums),
         "-inkey", str(key), "-passin", "pass:test", "-out", str(release.signature)],
        check=True, capture_output=True,
    )
    update.verify(release, pub)
    release.tarball.write_bytes(b"tampered\n")
    with pytest.raises(update.UpdateError):
        update.verify(release, pub)


def test_installed_mismatches_does_not_flag_component_patch_skew(monkeypatch):
    import importlib.metadata

    versions = {
        "wyrm-common": "0.4.1",
        "wyrm-ids": "0.4.1",
        "wyrm-vpn": "0.4.2",
        "wyrm-pot": "0.4.1",
        "wyrm-canary": "0.4.1",
        "wyrm-uplink": "0.1.1",
        "wyrmwood": "0.4.0",
        "wyrmtap": "0.1.1",
    }

    def fake_version(name):
        if name in versions:
            return versions[name]
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(importlib.metadata, "version", fake_version)
    assert update.installed_mismatches() == []


def test_installed_mismatches_reports_missing_components(monkeypatch):
    import importlib.metadata

    def fake_version(name):
        if name == "wyrmtap":
            raise importlib.metadata.PackageNotFoundError(name)
        return "0.4.1"

    monkeypatch.setattr(importlib.metadata, "version", fake_version)
    assert update.installed_mismatches() == ["wyrmtap missing"]


def test_check_does_not_offer_same_release_repair_for_patch_skew(tmp_path, monkeypatch):
    _release(tmp_path, "0.4.0")
    # Discovery also looks at the current directory: never let a built
    # dist/ in the checkout leak into this test.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(update, "PRODUCT_VERSION", "0.4.0")
    monkeypatch.setattr(update, "DEFAULT_UPDATE_DIRS", (tmp_path,))
    monkeypatch.setattr(update, "MEDIA_ROOTS", ())
    monkeypatch.setattr(update, "installed_mismatches", lambda: [])
    monkeypatch.setattr(update, "find_pubkey", lambda explicit: tmp_path / "release.pub")
    monkeypatch.setattr(update, "verify", lambda *a, **k: None)
    assert update.check() is None
    monkeypatch.setattr(update, "installed_mismatches", lambda: ["wyrmtap missing"])
    assert update.check() is not None


def test_run_update_check_only_does_not_need_root(tmp_path, monkeypatch, capsys):
    if not subprocess.run(["sh", "-c", "command -v openssl"], capture_output=True).returncode == 0:
        pytest.skip("openssl not available")
    release = _release(tmp_path, "9.9.9")
    key = tmp_path / "release.pem"
    pub = tmp_path / "release.pub"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ED25519", "-aes-256-cbc",
         "-pass", "pass:test", "-out", str(key)],
        check=True, capture_output=True,
    )
    subprocess.run(
        ["openssl", "pkey", "-in", str(key), "-passin", "pass:test",
         "-pubout", "-out", str(pub)],
        check=True, capture_output=True,
    )
    subprocess.run(
        ["openssl", "pkeyutl", "-sign", "-rawin", "-in", str(release.sums),
         "-inkey", str(key), "-passin", "pass:test", "-out", str(release.signature)],
        check=True, capture_output=True,
    )
    assert update.run_update(
        explicit=release.tarball, pubkey=pub, check_only=True
    ) == 0
    assert "update available: 9.9.9" in capsys.readouterr().out


def test_find_pubkey_does_not_trust_cwd(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "packaging").mkdir()
    (tmp_path / "packaging" / "wyrm-release-ed25519.pub").write_text("rogue")
    monkeypatch.setattr(update, "DEFAULT_PUBKEY", tmp_path / "missing.pub")
    with pytest.raises(update.UpdateError):
        update.find_pubkey()


def test_stage_uses_a_private_copy(tmp_path):
    release = _release(tmp_path)
    staged, directory = update._stage(release)
    try:
        assert directory.stat().st_mode & 0o077 == 0
        assert staged.tarball.stat().st_mode & 0o077 == 0
        assert staged.tarball.read_bytes() == release.tarball.read_bytes()
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def test_pypi_sdist_is_not_a_product_bundle(tmp_path, monkeypatch):
    tarball = tmp_path / "wyrmwood-9.9.9.tar.gz"
    with tarfile.open(tarball, "w:gz") as archive:
        data = b"x"
        info = tarfile.TarInfo("wyrmwood-9.9.9/pyproject.toml")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    sums = tmp_path / "SHA256SUMS"
    sums.write_text(
        f"{hashlib.sha256(tarball.read_bytes()).hexdigest()}  {tarball.name}\n"
    )
    (tmp_path / "SHA256SUMS.sig").write_bytes(b"signature")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(update, "DEFAULT_UPDATE_DIRS", (tmp_path,))
    monkeypatch.setattr(update, "MEDIA_ROOTS", ())
    assert update.discover() == []
    with pytest.raises(update.UpdateError, match="PyPI sdist"):
        update.discover(tarball)


def test_wyrm_product_name_wins_over_the_legacy_name(tmp_path, monkeypatch):
    legacy = tmp_path / "legacy"
    current = tmp_path / "current"
    legacy.mkdir()
    current.mkdir()
    _release(legacy, "9.9.9", prefix="wyrmwood")
    _release(current, "9.9.9", prefix="wyrm")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(update, "DEFAULT_UPDATE_DIRS", (legacy, current))
    monkeypatch.setattr(update, "MEDIA_ROOTS", ())
    releases = update.discover()
    assert len(releases) == 1
    assert releases[0].tarball.name == "wyrm-9.9.9.tar.gz"
