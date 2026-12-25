from __future__ import annotations

import json
import stat
from types import SimpleNamespace

import pytest

from wyrm import pairing
from wyrm_ids.cli import cmd_control
from wyrm.config import Config


def _oculi_config(tmp_path):
    path = tmp_path / "oculi" / "server.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"role": "all", "listen": "127.0.0.1:6969"}) + "\n")
    path.chmod(0o600)
    return path


def test_pair_oculi_writes_token_and_both_configs(tmp_path, monkeypatch):
    control_token = tmp_path / "wyrm" / "control.token"
    monkeypatch.setattr(pairing, "CONTROL_TOKEN_FILE", control_token)
    monkeypatch.setattr(pairing, "_wyrm_control_gid", lambda: 0)
    wyrm_path = tmp_path / "wyrm" / "config.json"
    Config(state_dir=str(tmp_path / "state")).save(wyrm_path)
    oculi = _oculi_config(tmp_path)
    cfg = Config.load(wyrm_path)
    result = pairing.pair_oculi(
        cfg, wyrm_path, oculi_config=str(oculi)
    )
    token_file = tmp_path / "oculi" / "wyrm-control.token"
    assert result["oculi_token_file"] == str(token_file)
    assert result["control_enabled"] is True
    assert "token" not in result
    token = token_file.read_text().strip()
    assert len(token) >= 32
    assert stat.S_IMODE(token_file.stat().st_mode) == 0o600
    saved = Config.load(wyrm_path)
    assert saved.control.enabled is True
    assert saved.control.bind == "127.0.0.1"
    # The control token is stored out-of-band in a group-restricted file, not
    # inline in the group-wyrm-readable config.json.
    assert saved.control.token is None
    assert saved.control.token_file == str(control_token)
    assert control_token.read_text().strip() == token
    assert saved.outputs.oculi_url == "https://127.0.0.1:6969"
    data = json.loads(oculi.read_text())
    assert data["wyrm"]["enabled"] is True
    assert data["wyrm"]["token_file"] == str(token_file)
    assert data["wyrm"]["base_url"] == (
        f"http://127.0.0.1:{result['port']}/api/v1"
    )


def test_pair_oculi_falls_back_to_inline_token_without_group(tmp_path, monkeypatch):
    monkeypatch.setattr(pairing, "CONTROL_TOKEN_FILE", tmp_path / "control.token")
    monkeypatch.setattr(pairing, "_wyrm_control_gid", lambda: -1)
    wyrm_path = tmp_path / "wyrm" / "config.json"
    Config(state_dir=str(tmp_path / "state")).save(wyrm_path)
    oculi = _oculi_config(tmp_path)
    cfg = Config.load(wyrm_path)
    pairing.pair_oculi(cfg, wyrm_path, oculi_config=str(oculi))
    saved = Config.load(wyrm_path)
    assert saved.control.token is not None
    assert len(saved.control.token) >= 16
    assert saved.control.token_file is None


def test_free_loopback_port_prefers_6666(monkeypatch):
    seen = []

    class FakeSocket:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def bind(self, address):
            seen.append(address)

        def getsockname(self):
            return ("127.0.0.1", 6666)

        def close(self):
            pass

    monkeypatch.setattr(pairing.socket, "socket", FakeSocket)
    assert pairing._free_loopback_port() == 6666
    assert seen == [("127.0.0.1", 6666)]


def test_cmd_control_does_not_print_token(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(pairing, "oculi_running", lambda uid=None: True)
    monkeypatch.setattr(pairing, "CONTROL_TOKEN_FILE", tmp_path / "control.token")
    monkeypatch.setattr(pairing, "_wyrm_control_gid", lambda: 0)
    monkeypatch.setattr("wyrm_ids.cli.is_root", lambda: True)
    monkeypatch.setattr(
        "wyrm_ids.cli.subprocess.run",
        lambda *args, **kwargs: SimpleNamespace(returncode=0),
    )
    wyrm_path = tmp_path / "wyrm" / "config.json"
    Config(state_dir=str(tmp_path / "state")).save(wyrm_path)
    oculi = _oculi_config(tmp_path)
    rc = cmd_control(
        SimpleNamespace(
            action="enable",
            config=str(wyrm_path),
            oculi_config=str(oculi),
            oculi_token_file=None,
            json=False,
        )
    )
    assert rc == 0
    output = capsys.readouterr().out
    token = (tmp_path / "oculi" / "wyrm-control.token").read_text().strip()
    assert token not in output
    assert "control API: enabled" in output
    assert "Oculi: restart required" in output


def test_atomic_write_ignores_a_preexisting_tmp_symlink(tmp_path):
    import os

    target = tmp_path / "wyrm-control.token"
    victim = tmp_path / "victim"
    victim.write_text("keep")
    (tmp_path / "wyrm-control.token.tmp").symlink_to(victim)
    pairing._atomic_write(target, b"secret\n", 0o600, os.getuid(), os.getgid())
    assert victim.read_text() == "keep"
    assert target.read_text() == "secret\n"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_discover_oculi_config_rejects_foreign_owned_config(tmp_path, monkeypatch):
    home = tmp_path / "attacker"
    cfg = home / ".config" / "oculi" / "server.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text("{}")
    monkeypatch.delenv("SUDO_USER", raising=False)
    monkeypatch.delenv("WYRM_OCULI_CONFIG", raising=False)
    # The invoking user is simulated as a uid the planted file is not owned by,
    # so the generic fallback must skip it instead of adopting it.
    monkeypatch.setattr(pairing.os, "getuid", lambda: 12345)
    monkeypatch.setattr(
        pairing.pwd,
        "getpwall",
        lambda: [SimpleNamespace(pw_dir=str(home), pw_uid=99999)],
    )
    with pytest.raises(pairing.PairingError):
        pairing.discover_oculi_config()
