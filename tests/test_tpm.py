from __future__ import annotations

import pytest

from wyrm import tpm
from wyrm.cli import main


@pytest.mark.skipif(not tpm.tpm_available(), reason="no TPM 2.0 / tpm2-tools")
def test_seal_unseal_round_trip(tmp_path):
    secret = bytes(range(32))
    priv = tpm.seal_secret(secret, directory=tmp_path, name="audit")
    assert priv.exists()
    assert (tmp_path / "audit.pub").exists()
    assert tpm.unseal_secret(tmp_path, name="audit") == secret


def test_tpm_unavailable_raises_without_device(monkeypatch):
    monkeypatch.setattr(tpm, "tpm_available", lambda: False)
    with pytest.raises(tpm.TpmUnavailable):
        tpm.seal_secret(b"x", directory=None, name="audit")


def test_self_test_ok_when_round_trip_succeeds(monkeypatch, capsys, tmp_path):
    sealed: dict = {}

    def fake_seal(secret, *, directory, name):
        sealed["secret"] = secret
        return directory / f"{name}.priv"

    def fake_unseal(directory, name):
        return sealed["secret"]

    monkeypatch.setattr(tpm, "tpm_available", lambda: True)
    monkeypatch.setattr(tpm, "seal_secret", fake_seal)
    monkeypatch.setattr(tpm, "unseal_secret", fake_unseal)
    # Point the sealed-blob check at an empty dir → "not yet sealed" branch.
    monkeypatch.setattr("wyrm.cli.AUDIT_KEY_PATH", tmp_path / "enforcer-audit.key")
    assert main(["tpm", "self-test"]) == 0
    assert "tpm self-test: OK" in capsys.readouterr().out


def test_self_test_fails_on_mismatch(monkeypatch, capsys, tmp_path):
    def fake_seal(secret, *, directory, name):
        return directory / f"{name}.priv"

    def fake_unseal(directory, name):
        return b"\x00" * 32  # wrong bytes

    monkeypatch.setattr(tpm, "tpm_available", lambda: True)
    monkeypatch.setattr(tpm, "seal_secret", fake_seal)
    monkeypatch.setattr(tpm, "unseal_secret", fake_unseal)
    monkeypatch.setattr("wyrm.cli.AUDIT_KEY_PATH", tmp_path / "enforcer-audit.key")
    assert main(["tpm", "self-test"]) == 1
    assert "FAIL" in capsys.readouterr().err


def test_self_test_skips_without_tpm(monkeypatch, capsys):
    monkeypatch.setattr(tpm, "tpm_available", lambda: False)
    assert main(["tpm", "self-test"]) == 1
    assert "SKIP" in capsys.readouterr().out


def test_self_test_checks_sealed_audit_blobs_if_present(monkeypatch, capsys, tmp_path):
    sealed: dict = {}

    def fake_seal(secret, *, directory, name):
        sealed["secret"] = secret
        return directory / f"{name}.priv"

    def fake_unseal(directory, name):
        # The standalone round-trip uses name="selftest"; the blob check uses
        # name="enforcer-audit" and must yield 32 bytes.
        if name == "selftest":
            return sealed["secret"]
        return b"R" * 32

    monkeypatch.setattr(tpm, "tpm_available", lambda: True)
    monkeypatch.setattr(tpm, "seal_secret", fake_seal)
    monkeypatch.setattr(tpm, "unseal_secret", fake_unseal)
    (tmp_path / "enforcer-audit.pub").touch()
    (tmp_path / "enforcer-audit.priv").touch()
    monkeypatch.setattr("wyrm.cli.AUDIT_KEY_PATH", tmp_path / "enforcer-audit.key")
    assert main(["tpm", "self-test"]) == 0
    assert "sealed audit key unseals" in capsys.readouterr().out
