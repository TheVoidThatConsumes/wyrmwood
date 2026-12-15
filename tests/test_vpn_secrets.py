from __future__ import annotations

from types import SimpleNamespace

import wyrm_vpn.vpn as vpn
from wyrm.config import Config
from wyrm_vpn.vpn import StrongSwanProvider


def _provider(tmp_path) -> tuple[Config, StrongSwanProvider]:
    cfg = Config()
    cfg.vpn.provider = "strongswan"
    cfg.vpn.enabled = True
    cfg.vpn.strongswan.config_dir = str(tmp_path / "conf.d")
    cfg.vpn.strongswan.psk_credential = "wyrm-psk"
    cfg.vpn.strongswan.xfrm_if_id = 42
    return cfg, StrongSwanProvider(cfg)


def test_resolve_from_credentials_directory(tmp_path, monkeypatch):
    cfg, provider = _provider(tmp_path)
    creds = tmp_path / "creds"
    creds.mkdir()
    (creds / "wyrm-psk").write_text("ramfs-secret\n")
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(creds))
    assert provider._resolve_psk_secret() == "ramfs-secret"


def test_resolve_legacy_file(tmp_path, monkeypatch):
    cfg, provider = _provider(tmp_path)
    cfg.vpn.strongswan.psk_credential = None
    psk = tmp_path / "wyrm.psk"
    psk.write_text("legacy-secret\n")
    cfg.vpn.strongswan.psk_file = str(psk)
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    assert provider._resolve_psk_secret() == "legacy-secret"


def test_resolve_sealed_credential(tmp_path, monkeypatch):
    cfg, provider = _provider(tmp_path)
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    sealed_dir = tmp_path / "credstore"
    sealed_dir.mkdir()
    (sealed_dir / "wyrm-psk.cred").write_text("ciphertext")
    monkeypatch.setattr(vpn, "_SEALED_CRED_DIR", sealed_dir)
    monkeypatch.setattr(vpn.shutil, "which", lambda name: "/usr/bin/systemd-creds")
    monkeypatch.setattr(
        vpn.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0, stdout="sealed-secret\n", stderr=""
        ),
    )
    assert provider._resolve_psk_secret() == "sealed-secret"


def test_write_secrets_tmpfs_symlink(tmp_path, monkeypatch):
    cfg, provider = _provider(tmp_path)
    run_dir = tmp_path / "run"
    monkeypatch.setattr(vpn, "_RUN_SECRETS_DIR", run_dir)
    conf_dir = tmp_path / "conf.d"
    conf_dir.mkdir()
    had_previous, backup = provider._write_secrets("s3cr3t")
    secrets_path = conf_dir / "wyrm-secrets.conf"
    assert secrets_path.is_symlink()
    target = run_dir / "wyrm-secrets.conf"
    assert target.read_text().strip().startswith(vpn.StrongSwanProvider.marker)
    assert "s3cr3t" in target.read_text()
    assert (target.stat().st_mode & 0o777) == 0o600
    assert backup is None
    assert had_previous is False


def test_write_secrets_falls_back_to_managed_file(tmp_path, monkeypatch):
    cfg, provider = _provider(tmp_path)
    from pathlib import Path

    monkeypatch.setattr(vpn, "_RUN_SECRETS_DIR", Path("/proc/1"))
    conf_dir = tmp_path / "conf.d"
    conf_dir.mkdir()
    had_previous, backup = provider._write_secrets("fallback-secret")
    secrets_path = conf_dir / "wyrm-secrets.conf"
    assert not secrets_path.is_symlink()
    assert secrets_path.read_text().strip().startswith(vpn.StrongSwanProvider.marker)
    assert "fallback-secret" in secrets_path.read_text()
    assert (secrets_path.stat().st_mode & 0o777) == 0o600


def test_down_removes_managed_symlink_and_tmpfs_target(tmp_path, monkeypatch):
    cfg, provider = _provider(tmp_path)
    run_dir = tmp_path / "run"
    monkeypatch.setattr(vpn, "_RUN_SECRETS_DIR", run_dir)
    monkeypatch.setattr(vpn.os, "geteuid", lambda: 0)
    conf_dir = tmp_path / "conf.d"
    conf_dir.mkdir()
    provider._write_secrets("s3cr3t")
    (conf_dir / "wyrm.conf").write_text(
        vpn.StrongSwanProvider.marker + "\nconn wyrm {}\n"
    )
    monkeypatch.setattr(provider, "_run_swanctl", lambda *args, **kwargs: None)
    monkeypatch.setattr(provider, "_remove_xfrmi", lambda: None)
    result = provider.down()
    assert result["status"] == "down"
    secrets_path = conf_dir / "wyrm-secrets.conf"
    assert not secrets_path.exists() and not secrets_path.is_symlink()
    assert not (run_dir / "wyrm-secrets.conf").exists()


def test_down_removes_dangling_managed_symlink(tmp_path, monkeypatch):
    cfg, provider = _provider(tmp_path)
    run_dir = tmp_path / "run"
    monkeypatch.setattr(vpn, "_RUN_SECRETS_DIR", run_dir)
    monkeypatch.setattr(vpn.os, "geteuid", lambda: 0)
    conf_dir = tmp_path / "conf.d"
    conf_dir.mkdir()
    provider._write_secrets("s3cr3t")
    (conf_dir / "wyrm.conf").write_text(vpn.StrongSwanProvider.marker + "\n")
    (run_dir / "wyrm-secrets.conf").unlink()  # simulate reboot-cleared tmpfs
    monkeypatch.setattr(provider, "_run_swanctl", lambda *args, **kwargs: None)
    monkeypatch.setattr(provider, "_remove_xfrmi", lambda: None)
    result = provider.down()
    assert result["status"] == "down"
    assert not (conf_dir / "wyrm-secrets.conf").is_symlink()
