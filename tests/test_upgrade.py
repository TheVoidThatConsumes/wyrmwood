from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from wyrm_ids.cli import main
from wyrm.config import CONFIG_SCHEMA_VERSION, Config
from wyrm.upgrade import inspect_config, rollback_config, upgrade_config


def legacy_config() -> dict:
    return {
        "interface": "wlan9",
        "channel": 11,
        "outputs": {"oculi_token": "secret-token"},
    }


def write_legacy(path, mode=0o640):
    path.write_text(json.dumps(legacy_config()), encoding="utf-8")
    os.chmod(path, mode)


def test_config_migration_adds_version_and_defaults(tmp_path):
    path = tmp_path / "config.json"
    write_legacy(path)

    inspected = inspect_config(path)
    assert inspected["schema_version"] == CONFIG_SCHEMA_VERSION
    assert inspected["compatible"] is True
    assert inspected["needs_upgrade"] is True

    result = upgrade_config(path)
    assert result["changed"] is True
    assert result["backup"]
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    assert stat.S_IMODE(Path(result["backup"]).stat().st_mode) == 0o600

    cfg = Config.load(path)
    assert cfg.schema_version == CONFIG_SCHEMA_VERSION
    assert cfg.interface == "wlan9"
    assert cfg.outputs.oculi_token == "secret-token"
    assert cfg.retention.outbox_days == 30


def test_upgrade_is_idempotent_and_check_does_not_write(tmp_path):
    path = tmp_path / "config.json"
    write_legacy(path)
    before = path.read_text(encoding="utf-8")

    checked = upgrade_config(path, check=True)
    assert checked["changed"] is True
    assert checked["backup"] is None
    assert path.read_text(encoding="utf-8") == before

    first = upgrade_config(path)
    assert first["changed"] is True
    second = upgrade_config(path)
    assert second["changed"] is False
    assert second["backup"] is None


def test_upgrade_preserves_keys_and_rollback_restores(tmp_path):
    path = tmp_path / "config.json"
    write_legacy(path)
    first = upgrade_config(path)
    backup = first["backup"]

    cfg = Config.load(path)
    cfg.interface = "wlan10"
    cfg.save(path)
    assert Config.load(path).interface == "wlan10"

    restored = rollback_config(path, backup)
    assert restored["restored_from"] == backup
    assert restored["safety_backup"]
    cfg = Config.load(path)
    assert cfg.interface == "wlan9"
    assert cfg.outputs.oculi_token == "secret-token"


def test_future_schema_is_rejected():
    with pytest.raises(ValueError, match="newer than supported"):
        Config.from_dict({"schema_version": 999})


def test_cli_upgrade_check(tmp_path, capsys):
    path = tmp_path / "config.json"
    write_legacy(path)
    assert main(["--config", str(path), "config-migrate", "--check"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["changed"] is True
    assert path.read_text(encoding="utf-8").startswith("{")


def test_schema_one_ocelli_keys_migrate(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "interface": "wlan9",
                "channel": 11,
                "outputs": {
                    "ocelli_url": "https://oculi.example:8443",
                    "ocelli_token": "secret-token",
                    "ocelli_verify_tls": False,
                },
            }
        ),
        encoding="utf-8",
    )

    inspected = inspect_config(path)
    assert inspected["schema_version"] == 1
    assert inspected["compatible"] is True
    assert inspected["needs_upgrade"] is True

    result = upgrade_config(path)
    assert result["changed"] is True
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["schema_version"] == CONFIG_SCHEMA_VERSION
    assert data["outputs"]["oculi_url"] == "https://oculi.example:8443"
    assert data["outputs"]["oculi_token"] == "secret-token"
    assert "ocelli_url" not in data["outputs"]


def test_cli_upgrade_dry_run_does_not_write(tmp_path, capsys):
    path = tmp_path / "config.json"
    write_legacy(path)
    before = path.read_text(encoding="utf-8")

    assert main(["--config", str(path), "config-migrate", "--dry-run"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["changed"] is True
    assert path.read_text(encoding="utf-8") == before
