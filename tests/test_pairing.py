from __future__ import annotations

import json
import stat
from types import SimpleNamespace

from wyrm import pairing
from wyrm_ids.cli import cmd_control
from wyrm.config import Config


def _ocelli_config(tmp_path):
    path = tmp_path / "ocelli" / "server.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"role": "all", "listen": "127.0.0.1:7777"}) + "\n")
    path.chmod(0o600)
    return path


def test_pair_ocelli_writes_token_and_both_configs(tmp_path, monkeypatch):
    monkeypatch.setattr(pairing, "_ocelli_process_owner", lambda: None)
    wyrm_path = tmp_path / "wyrm" / "config.json"
    Config(state_dir=str(tmp_path / "state")).save(wyrm_path)
    ocelli = _ocelli_config(tmp_path)
    cfg = Config.load(wyrm_path)
    result = pairing.pair_ocelli(
        cfg, wyrm_path, ocelli_config=str(ocelli)
    )
    token_file = tmp_path / "ocelli" / "wyrm-control.token"
    assert result["ocelli_token_file"] == str(token_file)
    assert result["control_enabled"] is True
    assert "token" not in result
    token = token_file.read_text().strip()
    assert len(token) >= 32
    assert stat.S_IMODE(token_file.stat().st_mode) == 0o600
    saved = Config.load(wyrm_path)
    assert saved.control.enabled is True
    assert saved.control.bind == "127.0.0.1"
    assert saved.control.token == token
    data = json.loads(ocelli.read_text())
    assert data["wyrm"]["enabled"] is True
    assert data["wyrm"]["token_file"] == str(token_file)
    assert data["wyrm"]["base_url"] == (
        f"http://127.0.0.1:{result['port']}/api/v1"
    )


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

    monkeypatch.setattr(pairing.socket, "socket", FakeSocket)
    assert pairing._free_loopback_port() == 6666
    assert seen == [("127.0.0.1", 6666)]


def test_cmd_control_does_not_print_token(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(pairing, "_ocelli_process_owner", lambda: None)
    monkeypatch.setattr(pairing, "ocelli_running", lambda uid=None: True)
    monkeypatch.setattr("wyrm_ids.cli.is_root", lambda: True)
    monkeypatch.setattr(
        "wyrm_ids.cli.subprocess.run",
        lambda *args, **kwargs: SimpleNamespace(returncode=0),
    )
    wyrm_path = tmp_path / "wyrm" / "config.json"
    Config(state_dir=str(tmp_path / "state")).save(wyrm_path)
    ocelli = _ocelli_config(tmp_path)
    rc = cmd_control(
        SimpleNamespace(
            action="enable",
            config=str(wyrm_path),
            ocelli_config=str(ocelli),
            ocelli_token_file=None,
            json=False,
        )
    )
    assert rc == 0
    output = capsys.readouterr().out
    token = (tmp_path / "ocelli" / "wyrm-control.token").read_text().strip()
    assert token not in output
    assert "control API: enabled" in output
    assert "Ocelli: restart required" in output
