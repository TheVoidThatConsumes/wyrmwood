from __future__ import annotations

import io
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

from wyrm_vpn import cli as cli_module
from wyrm_ids.cli import main
from wyrm.config import Config


def _ns(**kwargs) -> SimpleNamespace:
    base = dict(
        action="enable-ikev2",
        config="",
        username=None,
        cert=None,
        password_file=None,
        psk=False,
        l7=False,
        no_start=True,
        qr=False,
        rotate=False,
        no_seal=True,
        seal_pcrs="0+7",
        install=False,
        psk_file=None,
    )
    base.update(kwargs)
    return SimpleNamespace(**base)


def _ike_config(path):
    cfg = Config()
    cfg.vpn.endpoint_name = "sensor.test"
    cfg.save(path)


def test_psk_refuses_existing_without_rotate(tmp_path, monkeypatch):
    path = tmp_path / "config.json"
    _ike_config(path)
    psk = tmp_path / "wyrm.psk"
    psk.write_text("old-secret\n")
    monkeypatch.setattr(cli_module, "is_root", lambda: True)
    monkeypatch.setattr(cli_module, "which", lambda name: None)
    monkeypatch.setattr(cli_module, "_write_vpn_setup", lambda content, qr: None)
    rc = cli_module.cmd_vpn(_ns(config=str(path), psk=True, psk_file=str(psk)))
    assert rc == 2
    assert psk.read_text().strip() == "old-secret"


def test_psk_rotates_with_force_and_redacts(tmp_path, monkeypatch, capsys):
    path = tmp_path / "config.json"
    _ike_config(path)
    psk = tmp_path / "wyrm.psk"
    psk.write_text("old-secret\n")
    monkeypatch.setattr(cli_module, "is_root", lambda: True)
    monkeypatch.setattr(cli_module, "which", lambda name: None)
    monkeypatch.setattr(cli_module, "_write_vpn_setup", lambda content, qr: None)
    rc = cli_module.cmd_vpn(
        _ns(config=str(path), psk=True, psk_file=str(psk), rotate=True)
    )
    assert rc == 0
    new = psk.read_text().strip()
    assert new != "old-secret"
    out = capsys.readouterr().out
    assert new not in out
    assert "old-secret" not in out
    assert len(list(tmp_path.glob("wyrm.psk.bak-*"))) == 1
    assert Config.load(path).vpn.strongswan.psk_file == str(psk)


def test_psk_setup_file_contains_secret_but_stdout_does_not(tmp_path, monkeypatch, capsys):
    path = tmp_path / "config.json"
    _ike_config(path)
    captured: dict[str, str] = {}

    def fake_setup(content, qr):
        captured["content"] = content
        return tmp_path / "setup.txt"

    monkeypatch.setattr(cli_module, "is_root", lambda: True)
    monkeypatch.setattr(cli_module, "which", lambda name: None)
    monkeypatch.setattr(cli_module, "_write_vpn_setup", fake_setup)
    rc = cli_module.cmd_vpn(
        _ns(config=str(path), psk=True, psk_file=str(tmp_path / "wyrm.psk"))
    )
    assert rc == 0
    cfg = Config.load(path)
    secret = Path(cfg.vpn.strongswan.psk_file).read_text().strip()
    out = capsys.readouterr().out
    assert secret not in out
    assert secret in captured["content"]


def test_config_show_redacts_secrets(tmp_path, capsys):
    path = tmp_path / "config.json"
    cfg = Config()
    cfg.outputs.oculi_token = "secret-token-123"
    cfg.save(path)
    assert main(["--config", str(path), "config", "show", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["outputs"]["oculi_token"] == "***"
    assert (
        main(["--config", str(path), "config", "show", "--show-secrets", "--json"]) == 0
    )
    data = json.loads(capsys.readouterr().out)
    assert data["outputs"]["oculi_token"] == "secret-token-123"
    # The human-readable default must also redact.
    assert main(["--config", str(path), "config", "show"]) == 0
    out = capsys.readouterr().out
    assert "secret-token-123" not in out
    assert "outputs.oculi_token = ***" in out


def test_config_oculi_token_stdin(tmp_path, monkeypatch, capsys):
    path = tmp_path / "config.json"
    _ike_config(path)
    monkeypatch.setattr(sys, "stdin", io.StringIO("stdin-token-456\n"))
    rc = main(
        ["--config", str(path), "config", "oculi", "--url", "https://x", "--token-stdin"]
    )
    assert rc == 0
    assert Config.load(path).outputs.oculi_token == "stdin-token-456"


def test_config_oculi_token_file(tmp_path, capsys):
    path = tmp_path / "config.json"
    _ike_config(path)
    token_file = tmp_path / "tok"
    token_file.write_text("file-token-789\n")
    os.chmod(token_file, 0o600)
    rc = main(
        [
            "--config",
            str(path),
            "config",
            "oculi",
            "--url",
            "https://x",
            "--token-file",
            str(token_file),
        ]
    )
    assert rc == 0
    assert Config.load(path).outputs.oculi_token == "file-token-789"


def test_ikev2_missing_swanctl_hint(tmp_path, monkeypatch, capsys):
    path = tmp_path / "config.json"
    _ike_config(path)
    psk = tmp_path / "wyrm.psk"
    monkeypatch.setattr(cli_module, "is_root", lambda: True)
    monkeypatch.setattr(cli_module, "which", lambda name: None)
    monkeypatch.setattr(cli_module, "_write_vpn_setup", lambda content, qr: None)
    rc = cli_module.cmd_vpn(
        _ns(config=str(path), psk=True, psk_file=str(psk), no_start=False)
    )
    assert rc == 2
    assert "--install" in capsys.readouterr().err


def test_ikev2_install_flag_installs_strongswan(tmp_path, monkeypatch, capsys):
    path = tmp_path / "config.json"
    _ike_config(path)
    psk = tmp_path / "wyrm.psk"
    state = {"swanctl": False, "calls": []}

    def fake_which(name):
        if name == "swanctl":
            return "/usr/sbin/swanctl" if state["swanctl"] else None
        if name == "apt-get":
            return "/usr/bin/apt-get"
        return None

    def fake_run(cmd, timeout=30):
        state["calls"].append(cmd)
        if cmd[:2] == ["apt-get", "install"]:
            state["swanctl"] = True
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(cli_module, "is_root", lambda: True)
    monkeypatch.setattr(cli_module, "which", fake_which)
    monkeypatch.setattr(cli_module, "run", fake_run)
    monkeypatch.setattr(cli_module, "_write_vpn_setup", lambda content, qr: None)
    monkeypatch.setattr(cli_module, "_start_vpn_service", lambda: True)
    rc = cli_module.cmd_vpn(
        _ns(
            config=str(path),
            psk=True,
            psk_file=str(psk),
            no_start=False,
            install=True,
        )
    )
    assert rc == 0
    assert any(cmd[:2] == ["apt-get", "install"] for cmd in state["calls"])
    assert "VPN enabled and started" in capsys.readouterr().out
