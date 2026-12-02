from __future__ import annotations

import json
import os
import socket
import stat
import subprocess

import pytest

from wyrm.cli import main
from wyrm.config import Config
from wyrm.vpn import (
    VpnError,
    WireGuardPeerStore,
    WireGuardProvider,
    generate_keypair,
)


def make_config(tmp_path) -> Config:
    cfg = Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(tmp_path / "spool"),
        alert_file=str(tmp_path / "alerts.jsonl"),
    )
    cfg.vpn.enabled = True
    cfg.vpn.interface = "wg0"
    cfg.vpn.address = "10.8.0.1/24"
    cfg.vpn.peer_dir = str(tmp_path / "peers")
    cfg.vpn.private_key_file = str(tmp_path / "server.key")
    return cfg


def mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def test_vpn_disabled_by_default():
    cfg = Config()
    assert cfg.vpn.enabled is False
    cfg.validate()
    provider = WireGuardProvider(cfg)
    status = provider.status()
    assert status["enabled"] is False
    assert status["state"] == "disabled"
    assert status["listening"] is False
    assert status["applied"] is False


def test_vpn_config_validation():
    cfg = Config()
    cfg.vpn.listen_port = 0
    with pytest.raises(ValueError, match="listen_port"):
        cfg.validate()

    cfg = Config()
    cfg.vpn.interface = "not a valid interface"
    with pytest.raises(ValueError, match="vpn.interface"):
        cfg.validate()

    cfg = Config()
    cfg.vpn.address = "not-a-cidr"
    with pytest.raises(ValueError, match="vpn.address"):
        cfg.validate()

    cfg = Config()
    cfg.vpn.peer_dir = "/etc/wireguard/../peers"
    with pytest.raises(ValueError, match="vpn.peer_dir"):
        cfg.validate()

    cfg = Config()
    cfg.vpn.public_endpoint = "vpn.example.com"
    with pytest.raises(ValueError, match="public_endpoint"):
        cfg.validate()

    cfg = Config()
    cfg.vpn.public_endpoint = "vpn.example.com:51820"
    cfg.validate()

    cfg = Config()
    cfg.vpn.enabled = "yes"  # type: ignore[assignment]
    with pytest.raises(ValueError, match="vpn.enabled"):
        cfg.validate()


def test_add_peer_permissions_and_redaction(tmp_path):
    cfg = make_config(tmp_path)
    provider = WireGuardProvider(cfg)

    peer, created = provider.add_peer("laptop")
    assert created is True
    assert peer.active is True
    assert peer.allowed_ips == ("10.8.0.2/32",)

    peer_dir = tmp_path / "peers"
    key_path = peer_dir / "laptop.key"
    meta_path = peer_dir / "laptop.json"
    assert mode(peer_dir) == 0o700
    assert mode(key_path) == 0o600
    assert mode(meta_path) == 0o600

    private_key = key_path.read_text(encoding="ascii").strip()
    assert len(private_key) == 44
    assert private_key not in json.dumps(peer.to_dict())
    assert private_key not in repr(peer)
    assert private_key not in meta_path.read_text(encoding="utf-8")
    assert "private" not in json.dumps(peer.to_dict()).lower()
    assert "private" not in repr(peer).lower()


def test_add_list_revoke_idempotent(tmp_path):
    cfg = make_config(tmp_path)
    provider = WireGuardProvider(cfg)

    first, created = provider.add_peer("phone")
    assert created is True
    second, created = provider.add_peer("phone")
    assert created is False
    assert second.public_key == first.public_key

    assert [p.name for p in provider.list_peers()] == ["phone"]

    revoked, changed = provider.revoke_peer("phone")
    assert changed is True
    assert revoked is not None and revoked.active is False
    assert not (tmp_path / "peers" / "phone.key").exists()
    assert provider.list_peers() == []
    assert [p.name for p in provider.list_peers(include_revoked=True)] == ["phone"]

    _, changed = provider.revoke_peer("phone")
    assert changed is False
    missing, changed = provider.revoke_peer("absent")
    assert missing is None and changed is False

    with pytest.raises(VpnError, match="revoked"):
        provider.add_peer("phone")


def test_add_peer_allocates_distinct_addresses(tmp_path):
    cfg = make_config(tmp_path)
    provider = WireGuardProvider(cfg)

    one, _ = provider.add_peer("one")
    two, _ = provider.add_peer("two")
    explicit, _ = provider.add_peer("explicit", ["10.9.0.0/24"])

    assert one.allowed_ips == ("10.8.0.2/32",)
    assert two.allowed_ips == ("10.8.0.3/32",)
    assert explicit.allowed_ips == ("10.9.0.0/24",)


def test_peer_name_validation(tmp_path):
    cfg = make_config(tmp_path)
    provider = WireGuardProvider(cfg)
    for name in ("", "../escape", "a/b", ".hidden", "x" * 33):
        with pytest.raises(VpnError):
            provider.add_peer(name)


def test_peer_directory_must_be_private(tmp_path):
    cfg = make_config(tmp_path)
    peer_dir = tmp_path / "peers"
    peer_dir.mkdir(mode=0o755)
    os.chmod(peer_dir, 0o755)
    provider = WireGuardProvider(cfg)
    with pytest.raises(VpnError, match="not private"):
        provider.add_peer("laptop")


def test_status_reports_metadata_errors_without_writing(tmp_path):
    cfg = make_config(tmp_path)
    peer_dir = tmp_path / "peers"
    peer_dir.mkdir(mode=0o700)
    os.chmod(peer_dir, 0o700)
    (peer_dir / "broken.json").write_text("{", encoding="utf-8")
    provider = WireGuardProvider(cfg)
    status = provider.status()
    assert status["metadata_errors"] == 1
    assert status["peer_count"] == 0


def test_no_listener_or_network_calls(tmp_path, monkeypatch):
    cfg = make_config(tmp_path)

    def forbidden(*args, **kwargs):
        raise AssertionError("VPN status must not spawn processes, open sockets, or apply state")

    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)

    provider = WireGuardProvider(cfg)
    status = provider.status()
    assert status["enabled"] is True
    assert status["state"] == "configured"
    assert status["listening"] is False
    assert status["applied"] is False
    assert status["apply_supported"] is False

    peer, created = provider.add_peer("laptop")
    assert created is True
    assert peer.public_key


def test_key_generation_is_wireguard_base64():
    private, public = generate_keypair()
    assert len(private) == 44
    assert len(public) == 44
    assert private != public


def test_cli_default_off_and_peer_management(tmp_path, capsys):
    cfg = make_config(tmp_path)
    cfg.vpn.enabled = False
    path = cfg.save(tmp_path / "config.json")

    assert main(["--config", str(path), "vpn", "status", "--json"]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["enabled"] is False
    assert status["listening"] is False

    assert main(["--config", str(path), "vpn", "add-peer", "--name", "laptop", "--json"]) == 0
    added = json.loads(capsys.readouterr().out)
    assert added["created"] is True
    assert "private" not in json.dumps(added).lower()

    private_key = (tmp_path / "peers" / "laptop.key").read_text(encoding="ascii").strip()
    assert main(["--config", str(path), "vpn", "list", "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert [peer["name"] for peer in listed] == ["laptop"]
    assert private_key not in json.dumps(listed)

    assert main(["--config", str(path), "vpn", "revoke", "--name", "laptop", "--json"]) == 0
    revoked = json.loads(capsys.readouterr().out)
    assert revoked["revoked"] is True
    assert not (tmp_path / "peers" / "laptop.key").exists()


def test_store_can_be_used_directly(tmp_path):
    store = WireGuardPeerStore(tmp_path / "peers", "10.8.0.1/24")
    peer, created = store.add_peer("router", ["10.8.0.9/32"])
    assert created and peer.allowed_ips == ("10.8.0.9/32",)
