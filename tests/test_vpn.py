from __future__ import annotations

import base64
import json
import os
import socket
import sqlite3
import stat
import subprocess
import time

import pytest

import wyrm_vpn.vpn as vpn_mod
from wyrm_ids.cli import main
from wyrm.config import Config
from wyrm_vpn.vpn import VpnError, WireGuardPeerStore, WireGuardProvider, collect_vpn_health, generate_keypair


def make_config(tmp_path) -> Config:
    cfg = Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(tmp_path / "spool"),
        alert_file=str(tmp_path / "alerts.jsonl"),
    )
    cfg.vpn.enabled = True
    cfg.vpn.interface = "wgtest0"
    cfg.vpn.address = "10.8.0.1/24"
    cfg.vpn.peer_dir = str(tmp_path / "peers")
    cfg.vpn.private_key_file = str(tmp_path / "server.key")
    return cfg


def mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def test_vpn_disabled_by_default():
    cfg = Config()
    cfg.vpn.interface = "wgtest0"  # never collides with a live host tunnel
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


def test_peer_psk_generated_persisted_and_redacted(tmp_path):
    cfg = make_config(tmp_path)
    provider = WireGuardProvider(cfg)

    peer, created = provider.add_peer("laptop")
    assert created is True
    psk = peer.preshared_key
    assert psk is not None
    assert len(psk) == 44
    assert len(base64.b64decode(psk, validate=True)) == 32

    # Public shape and repr must not leak the key.
    assert psk not in json.dumps(peer.to_dict())
    assert psk not in repr(peer)
    assert "preshared" not in json.dumps(peer.to_dict()).lower()

    meta_path = tmp_path / "peers" / "laptop.json"
    assert mode(meta_path) == 0o600
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert meta["preshared_key"] == psk

    reloaded = provider.store.get("laptop")
    assert reloaded is not None
    assert reloaded.preshared_key == psk

    # Idempotent re-add keeps the original PSK (never rotates silently).
    again, created = provider.add_peer("laptop")
    assert created is False
    assert again.preshared_key == psk


def test_peer_psk_supplied_and_disabled(tmp_path):
    cfg = make_config(tmp_path)
    provider = WireGuardProvider(cfg)

    explicit = base64.b64encode(b"x" * 32).decode("ascii")
    peer, _ = provider.add_peer("explicit", preshared_key=explicit)
    assert peer.preshared_key == explicit

    no_psk, _ = provider.add_peer("classic", generate_psk=False)
    assert no_psk.preshared_key is None
    assert "preshared_key" not in json.loads(
        (tmp_path / "peers" / "classic.json").read_text(encoding="utf-8")
    )

    with pytest.raises(VpnError, match="preshared_key"):
        provider.add_peer("broken", preshared_key="not-a-key")


def test_psk_rendered_in_server_and_client_configs(tmp_path):
    from wyrm_vpn.vpn import build_peer_conf

    cfg = make_config(tmp_path)
    provider = WireGuardProvider(cfg)
    peer, _ = provider.add_peer("laptop")
    psk = peer.preshared_key
    assert psk is not None

    rendered = provider._render_config("SERVERKEY", [peer])
    assert f"PresharedKey = {psk}" in rendered

    conf = build_peer_conf(
        cfg, peer, "SERVERKEY", endpoint="192.0.2.77:51820", full_tunnel=False
    )
    assert conf is not None
    assert f"PresharedKey = {psk}" in conf


def test_client_supplied_key_peer_gets_psk(tmp_path):
    store = WireGuardPeerStore(str(tmp_path / "peers"), "10.8.0.1/24")
    peer, _ = store.add_peer(
        "phone", public_key="nRzcXE5HQbgTQgLId5+vmTopr0S/ETwhdbJjwpffVnY="
    )
    assert peer.preshared_key is not None
    assert len(peer.preshared_key) == 44
    meta = json.loads((tmp_path / "peers" / "phone.json").read_text(encoding="utf-8"))
    assert meta["preshared_key"] == peer.preshared_key


def test_cli_add_peer_never_prints_psk(tmp_path, capsys):
    cfg = make_config(tmp_path)
    cfg.vpn.enabled = False
    path = cfg.save(tmp_path / "config.json")
    store = WireGuardPeerStore(cfg.vpn.peer_dir, cfg.vpn.address)

    assert main(["--config", str(path), "vpn", "add-peer", "--name", "laptop"]) == 0
    out = capsys.readouterr().out
    peer = store.get("laptop")
    assert peer is not None and peer.preshared_key
    assert peer.preshared_key not in out
    assert "PSK: embedded in the peer config/QR" in out

    assert (
        main(["--config", str(path), "vpn", "add-peer", "--name", "tablet", "--json"])
        == 0
    )
    payload = capsys.readouterr().out
    tablet = store.get("tablet")
    assert tablet is not None and tablet.preshared_key
    assert tablet.preshared_key not in payload
    assert json.loads(payload)["psk"] is True


def test_cli_add_peer_no_psk_omits_it(tmp_path, capsys):
    from wyrm_vpn.vpn import build_peer_conf

    cfg = make_config(tmp_path)
    cfg.vpn.enabled = False
    path = cfg.save(tmp_path / "config.json")

    assert (
        main(
            [
                "--config",
                str(path),
                "vpn",
                "add-peer",
                "--name",
                "router",
                "--no-psk",
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "PSK" not in out

    store = WireGuardPeerStore(cfg.vpn.peer_dir, cfg.vpn.address)
    peer = store.get("router")
    assert peer is not None
    assert peer.preshared_key is None
    assert "preshared_key" not in json.loads(
        (tmp_path / "peers" / "router.json").read_text(encoding="utf-8")
    )

    conf = build_peer_conf(
        cfg, peer, "SERVERKEY", endpoint="192.0.2.77:51820", full_tunnel=False
    )
    assert conf is not None
    assert "PresharedKey" not in conf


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
    assert status["state"] == "down"
    assert status["listening"] is False
    assert status["applied"] is False
    assert status["apply_supported"] is True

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


def test_apply_refuses_when_disabled_and_makes_no_calls(tmp_path, monkeypatch):
    cfg = make_config(tmp_path)
    cfg.vpn.enabled = False
    provider = WireGuardProvider(cfg)

    def forbidden(*args, **kwargs):
        raise AssertionError("disabled VPN must not invoke ip or wg")

    monkeypatch.setattr(vpn_mod.os, "geteuid", lambda: 0)
    monkeypatch.setattr(vpn_mod.subprocess, "run", forbidden)

    with pytest.raises(VpnError, match="disabled"):
        provider.apply()


def test_apply_fails_closed_without_wg(tmp_path, monkeypatch):
    cfg = make_config(tmp_path)
    provider = WireGuardProvider(cfg)

    def forbidden(*args, **kwargs):
        raise AssertionError("missing tools must fail before any command")

    monkeypatch.setattr(vpn_mod.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        vpn_mod,
        "ensure_wireguard",
        lambda **kwargs: (_ for _ in ()).throw(
            vpn_mod.WireguardRuntimeError("wireguard-tools unavailable")
        ),
    )
    monkeypatch.setattr(vpn_mod.subprocess, "run", forbidden)

    with pytest.raises(VpnError, match="wireguard-tools"):
        provider.apply()


def test_apply_uses_explicit_ip_and_wg_without_routes(tmp_path, monkeypatch):
    cfg = make_config(tmp_path)
    provider = WireGuardProvider(cfg)
    peer, _ = provider.add_peer("laptop")

    calls: list[tuple[list[str], dict]] = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(vpn_mod.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        vpn_mod.shutil,
        "which",
        lambda name: f"/usr/bin/{name}" if name in {"wg", "ip"} else None,
    )
    monkeypatch.setattr(vpn_mod, "interface_state", lambda name: (False, False))
    monkeypatch.setattr(vpn_mod.subprocess, "run", fake_run)

    result = provider.apply()
    assert result["status"] == "applied"
    assert result["created_interface"] is True
    assert result["server_key_generated"] is True
    assert result["peers"] == 1

    commands = [" ".join(cmd) for cmd, _ in calls]
    assert any("ip link add dev wgtest0 type wireguard" in command for command in commands)
    assert any("ip addr replace 10.8.0.1/24 dev wgtest0" in command for command in commands)
    assert any("wg setconf wgtest0 /dev/stdin" in command for command in commands)
    assert any("ip link set dev wgtest0 up" in command for command in commands)

    flattened = " ".join(commands).lower()
    for forbidden in ("route", "iptables", "nft", "sysctl", "wg-quick", "resolv"):
        assert forbidden not in flattened

    private_key = (tmp_path / "server.key").read_text(encoding="ascii").strip()
    for cmd, _ in calls:
        assert private_key not in " ".join(cmd)
    wg_calls = [(cmd, kwargs) for cmd, kwargs in calls if cmd[0].endswith("/wg")]
    assert len(wg_calls) == 1
    assert private_key in wg_calls[0][1]["input"]
    assert peer.public_key in wg_calls[0][1]["input"]
    assert "ListenPort = 42069" in wg_calls[0][1]["input"]

    second = provider.apply()
    assert second["server_key_generated"] is False


def test_down_removes_only_wireguard_interface(tmp_path, monkeypatch):
    cfg = make_config(tmp_path)
    provider = WireGuardProvider(cfg)
    calls: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if "-d" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "wireguard", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(vpn_mod.os, "geteuid", lambda: 0)
    monkeypatch.setattr(vpn_mod.shutil, "which", lambda name: "/usr/bin/ip" if name == "ip" else None)
    monkeypatch.setattr(vpn_mod, "interface_state", lambda name: (True, True))
    monkeypatch.setattr(vpn_mod.subprocess, "run", fake_run)

    assert provider.down()["status"] == "down"
    assert ["/usr/bin/ip", "link", "del", "dev", "wgtest0"] in calls


def test_down_refuses_non_wireguard_interface(tmp_path, monkeypatch):
    cfg = make_config(tmp_path)
    provider = WireGuardProvider(cfg)
    calls: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "ether", "")

    monkeypatch.setattr(vpn_mod.os, "geteuid", lambda: 0)
    monkeypatch.setattr(vpn_mod.shutil, "which", lambda name: "/usr/bin/ip" if name == "ip" else None)
    monkeypatch.setattr(vpn_mod, "interface_state", lambda name: (True, True))
    monkeypatch.setattr(vpn_mod.subprocess, "run", fake_run)

    with pytest.raises(VpnError, match="not a WireGuard"):
        provider.down()
    assert not any("del" in cmd for cmd in calls)


def test_health_vpn_reports_disabled_provider(tmp_path):
    cfg = make_config(tmp_path)
    cfg.vpn.enabled = False
    state = collect_vpn_health(cfg)
    assert state["provider"] == "wireguard"
    assert state["state"] == "disabled"


def test_health_vpn_reports_down_when_enabled_but_not_applied(tmp_path, monkeypatch):
    cfg = make_config(tmp_path)
    monkeypatch.setattr(vpn_mod, "interface_state", lambda name: (False, False))
    monkeypatch.setattr(vpn_mod.shutil, "which", lambda name: None)

    health = collect_vpn_health(cfg)
    assert health is not None
    assert health["state"] == "down"
    assert health["listening"] is False
    assert health["wg_available"] is False
    assert health["peer_count"] == 0


def test_health_vpn_reports_connected_peer(tmp_path, monkeypatch):
    cfg = make_config(tmp_path)
    cfg.vpn.enabled = True
    provider = WireGuardProvider(cfg)
    peer, _ = provider.add_peer("laptop")

    monkeypatch.setattr(vpn_mod, "interface_state", lambda name: (True, True))
    monkeypatch.setattr(
        vpn_mod.shutil,
        "which",
        lambda name: "/usr/bin/wg" if name == "wg" else None,
    )
    handshake = int(time.time()) - 10
    dump = (
        "server-private\t server-public\t51820\toff\n"
        f"{peer.public_key}\t(none)\t203.0.113.9:5555\t"
        f"{peer.allowed_ips[0]}\t{handshake}\t0\t0\toff\n"
    )
    monkeypatch.setattr(
        vpn_mod,
        "_run",
        lambda cmd, input_text=None: subprocess.CompletedProcess(cmd, 0, dump, ""),
    )

    health = collect_vpn_health(cfg)
    assert health is not None
    assert health["state"] == "up"
    assert health["listening"] is True
    assert health["peer_count"] == 1
    assert health["connected_peer_count"] == 1
    assert health["peers"][0]["name"] == "laptop"
    assert health["query_error"] is None
    assert "server-private" not in json.dumps(health)


def test_lifecycle_events_are_queued_in_outbox(tmp_path, capsys):
    cfg = make_config(tmp_path)
    cfg.vpn.enabled = False
    cfg.outputs.oculi_url = "https://127.0.0.1:8443"
    cfg.outputs.oculi_host = "sensor-1"
    path = cfg.save(tmp_path / "config.json")

    assert main(["--config", str(path), "vpn", "add-peer", "--name", "laptop", "--json"]) == 0
    added = json.loads(capsys.readouterr().out)
    assert added["event"]["status"] == "queued"
    private_key = (tmp_path / "peers" / "laptop.key").read_text(encoding="ascii").strip()

    assert main(["--config", str(path), "vpn", "revoke", "--name", "laptop", "--json"]) == 0
    revoked = json.loads(capsys.readouterr().out)
    assert revoked["event"]["status"] == "queued"

    conn = sqlite3.connect(str(tmp_path / "state" / "outbox.db"))
    try:
        rows = [json.loads(row[0]) for row in conn.execute("SELECT payload FROM outbox")]
    finally:
        conn.close()
    by_event = {row["data"]["vpn"]["event"]: row for row in rows}
    assert set(by_event) == {"key_added", "key_revoked"}
    for payload in rows:
        assert payload["source"] == "wyrm-vpn"
        assert payload["event_type"] == "alert"
        assert payload["data"]["alert"]["category"] == "vpn"
        assert isinstance(payload["data"]["alert"]["severity"], int)
        assert private_key not in json.dumps(payload)
    assert by_event["key_added"]["data"]["vpn"]["peer"] == "laptop"
    assert by_event["key_revoked"]["data"]["vpn"]["peer"] == "laptop"


def test_add_peer_with_client_public_key(tmp_path):
    from wyrm_vpn.vpn import WireGuardPeerStore

    store = WireGuardPeerStore(str(tmp_path / "peers"), "10.8.0.1/24")
    valid_pub = "nRzcXE5HQbgTQgLId5+vmTopr0S/ETwhdbJjwpffVnY="
    peer, created = store.add_peer("phone", public_key=valid_pub)
    assert created is True
    assert peer.public_key == valid_pub
    assert not (tmp_path / "peers" / "phone.key").exists()  # no private key on host
    assert (tmp_path / "peers" / "phone.json").exists()

    peer2, created2 = store.add_peer("phone")
    assert created2 is False
    assert peer2.public_key == valid_pub


def test_add_peer_rejects_invalid_public_key(tmp_path):
    from wyrm_vpn.vpn import VpnError, WireGuardPeerStore

    store = WireGuardPeerStore(str(tmp_path / "peers"), "10.8.0.1/24")
    with pytest.raises(VpnError, match="public_key"):
        store.add_peer("phone", public_key="not-a-key")


def test_build_peer_conf_and_lan_ip(monkeypatch, tmp_path):
    import subprocess

    from wyrm_vpn import vpn as vpn_module
    from wyrm_vpn.vpn import Peer, WireGuardPeerStore, build_peer_conf, lan_ip

    monkeypatch.setattr(
        vpn_module.shutil, "which", lambda name: "/usr/bin/" + name
    )
    monkeypatch.setattr(
        vpn_module.subprocess,
        "run",
        lambda *a, **k: subprocess.CompletedProcess(
            a, 0, "1.1.1.1 via 192.0.2.1 dev wlan0 src 192.0.2.77 uid 1000\n", ""
        ),
    )
    assert lan_ip() == "192.0.2.77"

    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.vpn.peer_dir = str(tmp_path / "peers")
    store = WireGuardPeerStore(cfg.vpn.peer_dir, cfg.vpn.address)
    peer, _ = store.add_peer("phone")
    conf = build_peer_conf(
        cfg, peer, "SERVERKEY", endpoint="192.0.2.77:51820", full_tunnel=True
    )
    assert "[Interface]" in conf
    assert "Address = 10.8.0.2/32" in conf
    assert "PublicKey = SERVERKEY" in conf
    assert "Endpoint = 192.0.2.77:51820" in conf
    assert "AllowedIPs = 0.0.0.0/0, ::/0" in conf

    split = build_peer_conf(
        cfg, peer, "SERVERKEY", endpoint="192.0.2.77:51820", full_tunnel=False
    )
    assert "AllowedIPs = 10.8.0.2/32" in split


def test_build_peer_conf_none_for_client_key(monkeypatch, tmp_path):
    from wyrm_vpn.vpn import WireGuardPeerStore, build_peer_conf

    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.vpn.peer_dir = str(tmp_path / "peers")
    store = WireGuardPeerStore(cfg.vpn.peer_dir, cfg.vpn.address)
    peer, _ = store.add_peer(
        "phone", public_key="nRzcXE5HQbgTQgLId5+vmTopr0S/ETwhdbJjwpffVnY="
    )
    conf = build_peer_conf(
        cfg, peer, "SERVERKEY", endpoint="192.0.2.77:51820", full_tunnel=True
    )
    assert conf is None


def test_apply_nat_sets_forwarding_and_masquerade(monkeypatch, tmp_path):
    import subprocess

    from wyrm_vpn import vpn as vpn_module
    from wyrm_vpn.vpn import apply_nat

    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.vpn.nat = True
    calls = []
    monkeypatch.setattr(vpn_module.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(
        vpn_module.subprocess,
        "run",
        lambda cmd, *a, **k: calls.append(list(cmd))
        or subprocess.CompletedProcess(cmd, 0, "", ""),
    )
    writes = []
    monkeypatch.setattr(
        vpn_module.Path,
        "write_text",
        lambda self, text, encoding=None: writes.append((str(self), text)),
    )
    result = apply_nat(cfg)
    assert result["ip_forward"] is True
    assert any("ip_forward" in path for path, _ in writes)
    assert any("masquerade" in " ".join(c) for c in calls)
    assert any("10.8.0.0/24" in " ".join(c) for c in calls)
    # Forwarding must be accepted in the host's real forward chain (Docker
    # sets FORWARD policy drop), and repeated applies must flush old rules.
    assert any("insert" in c and "accept" in " ".join(c) for c in calls)
    assert any("iifname" in c and "wg0" in c for c in calls)
    assert any("ct" in c and "established,related" in " ".join(c) for c in calls)
    assert any("flush" in c for c in calls)
    assert any("maxseg" in " ".join(c) for c in calls)
    assert any("gt" in c and "1200" in c for c in calls)
    assert any("set" in c and "1200" in c for c in calls)
    assert result["forward_chain"] == "ip filter DOCKER-USER"
    assert result["mss_clamped"] is True


def test_swanctl_errors_are_redacted(monkeypatch, tmp_path):
    import subprocess

    from wyrm_vpn import vpn as vpn_module
    from wyrm_vpn.vpn import StrongSwanProvider, VpnError

    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.vpn.provider = "strongswan"
    cfg.vpn.strongswan.psk_file = "/etc/swanctl/private/TOP-SECRET.psk"
    monkeypatch.setattr(vpn_module.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(
        vpn_module.subprocess,
        "run",
        lambda *a, **k: subprocess.CompletedProcess(
            a,
            2,
            "",
            "parse error in /etc/swanctl/private/TOP-SECRET.psk\n"
            "  secret = hunter2\n"
            "valid parse error line\n",
        ),
    )
    provider = StrongSwanProvider(cfg)
    with pytest.raises(VpnError) as excinfo:
        provider._run_swanctl(["--load-all"])
    message = str(excinfo.value)
    assert "TOP-SECRET" not in message
    assert "hunter2" not in message
    assert "valid parse error line" in message


def test_lan_cidr_reads_kernel_prefix(monkeypatch):
    import subprocess

    from wyrm_vpn import vpn as vpn_module

    monkeypatch.setattr(vpn_module.shutil, "which", lambda name: "/usr/sbin/ip")

    def fake_run(cmd, *a, **k):
        if "route" in cmd:
            assert "main" in cmd or "get" in cmd
            return subprocess.CompletedProcess(
                cmd, 0, "default via 192.0.2.1 dev eth0 src 192.0.2.77\n", ""
            )
        return subprocess.CompletedProcess(
            cmd, 0, "2: eth0    inet 192.0.2.77/24 brd 192.0.2.255 scope global eth0\n", ""
        )

    monkeypatch.setattr(vpn_module.subprocess, "run", fake_run)
    assert vpn_module.lan_cidr() == "192.0.2.0/24"
    assert vpn_module.lan_ip() == "192.0.2.77"
    assert vpn_module.lan_interface() == "eth0"


def test_lan_helpers_ignore_policy_routed_uplink(monkeypatch):
    import subprocess

    from wyrm_vpn import vpn as vpn_module

    monkeypatch.setattr(vpn_module.shutil, "which", lambda name: "/usr/sbin/ip")
    calls = []

    def fake_run(cmd, *a, **k):
        calls.append(cmd)
        text = " ".join(cmd)
        if "route" in cmd and "show" in cmd and "main" in text:
            return subprocess.CompletedProcess(
                cmd, 0, "default via 192.168.1.1 dev wlan0 proto dhcp src 192.168.1.50 metric 600\n", ""
            )
        if "route" in cmd and "get" in text:
            return subprocess.CompletedProcess(
                cmd, 0, "1.1.1.1 dev wyrmup0 table 51820 src 172.16.0.2 uid 0\n", ""
            )
        if "addr" in cmd:
            return subprocess.CompletedProcess(
                cmd, 0, "2: wlan0    inet 192.168.1.50/24 brd 192.168.1.255 scope global wlan0\n", ""
            )
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(vpn_module.subprocess, "run", fake_run)
    assert vpn_module.lan_interface() == "wlan0"
    assert vpn_module.lan_ip() == "192.168.1.50"
    assert vpn_module.lan_cidr() == "192.168.1.0/24"
    assert not any("get" in c and "1.1.1.1" in c for c in calls)


def test_apply_vpn_firewall_scopes_ikev2_to_lan(monkeypatch, tmp_path):
    from wyrm_vpn import vpn as vpn_module

    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.vpn.provider = "strongswan"
    cfg.vpn.public_endpoint = None
    calls = []
    deleted = []
    monkeypatch.setattr(vpn_module, "_nft_chain_exists", lambda *a: True)
    monkeypatch.setattr(
        vpn_module,
        "_nft_delete_commented",
        lambda *a: deleted.append(a),
    )
    monkeypatch.setattr(vpn_module, "lan_cidr", lambda: "192.0.2.0/24")
    monkeypatch.setattr(vpn_module, "_run_nft", lambda args: calls.append(list(args)))

    detail = vpn_module._apply_vpn_firewall(cfg)
    assert detail == (
        "inet filter input: udp 500/4500 from RFC1918 LANs (IPv6 closed)"
    )
    assert deleted
    joined = [" ".join(c) for c in calls]
    assert sum("accept" in c for c in joined) == 6
    for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"):
        assert sum("accept" in c and cidr in c for c in joined) == 2
    assert sum("drop" in c for c in joined) == 4
    assert sum("nfproto ipv6" in c for c in joined) == 2
    assert any("dport 500" in c for c in joined)
    assert any("dport 4500" in c for c in joined)


def test_apply_vpn_firewall_public_endpoint_opens_and_cleans(monkeypatch, tmp_path):
    from wyrm_vpn import vpn as vpn_module

    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.vpn.provider = "strongswan"
    cfg.vpn.public_endpoint = "vpn.example.net"
    deleted = []
    monkeypatch.setattr(vpn_module, "_nft_chain_exists", lambda *a: True)
    monkeypatch.setattr(
        vpn_module,
        "_nft_delete_commented",
        lambda *a: deleted.append(a),
    )
    monkeypatch.setattr(vpn_module, "lan_cidr", lambda: "192.0.2.0/24")
    monkeypatch.setattr(
        vpn_module, "_run_nft", lambda args: (_ for _ in ()).throw(AssertionError())
    )

    detail = vpn_module._apply_vpn_firewall(cfg)
    assert detail == "open (vpn.public_endpoint configured)"
    assert deleted


def test_endpoint_for_client_defaults_to_mdns(tmp_path):
    cfg = Config(state_dir=str(tmp_path / "state"))
    auto = vpn_mod.endpoint_for_client(cfg)
    assert auto and auto.endswith(".local")
    cfg.vpn.endpoint_name = "auto"
    assert vpn_mod.endpoint_for_client(cfg) == auto
    cfg.vpn.endpoint_name = "sensor-01.lan.example"
    assert vpn_mod.endpoint_for_client(cfg) == "sensor-01.lan.example"
    assert (
        vpn_mod.endpoint_for_client(cfg, with_port=True)
        == "sensor-01.lan.example:42069"
    )
    cfg.vpn.public_endpoint = "vpn.example.net:443"
    assert (
        vpn_mod.endpoint_for_client(cfg, with_port=True)
        == "vpn.example.net:443"
    )


def test_record_profile_stores_metadata_not_content_or_hash(tmp_path):
    from pathlib import Path

    cfg = Config(state_dir=str(tmp_path / "state"))
    data = vpn_mod.record_profile(
        cfg, kind="ikev2-psk", endpoint="sensor.lan", content="PSK TOP-SECRET"
    )
    assert "sha256" not in data
    raw = (Path(cfg.state_dir) / "vpn-profile.json").read_text()
    assert "TOP-SECRET" not in raw
    assert "sha256" not in raw
    assert vpn_mod.profile_state(cfg)["endpoint"] == "sensor.lan"


def test_network_reconciler_reapplies_on_change(monkeypatch, tmp_path):
    from wyrm_vpn import netwatch

    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.vpn.enabled = True
    cfg.vpn.provider = "strongswan"
    calls = []
    monkeypatch.setattr(netwatch, "lan_interface", lambda: "wlan0")
    monkeypatch.setattr(netwatch, "lan_ip", lambda: "10.0.0.5")
    monkeypatch.setattr(netwatch, "lan_cidr", lambda: "10.0.0.0/24")
    monkeypatch.setattr(
        netwatch,
        "_apply_vpn_firewall",
        lambda config: calls.append("apply") or "ok",
    )
    monkeypatch.setattr(
        netwatch,
        "ensure_mdns",
        lambda config: {"avahi_active": True, "name": "test.local"},
    )
    reconciler = netwatch.NetworkReconciler(cfg)
    assert reconciler.reconcile()["status"] == "reconciled"
    assert calls == ["apply"]
    assert reconciler.reconcile()["status"] == "unchanged"
    monkeypatch.setattr(netwatch, "lan_cidr", lambda: "10.1.0.0/24")
    assert reconciler.reconcile()["status"] == "reconciled"
    assert calls == ["apply", "apply"]


def test_vpn_endpoint_validation(tmp_path):
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.vpn.endpoint_name = "https://bad/path"
    with pytest.raises(ValueError):
        cfg.validate()
    cfg.vpn.endpoint_name = "sensor.lan"
    cfg.vpn.endpoint_mode = "bogus"
    with pytest.raises(ValueError):
        cfg.validate()
    cfg.vpn.endpoint_name = "auto"
    cfg.vpn.endpoint_mode = "lan"
    cfg.validate()


def test_verify_vpn_live_wireguard_reports_peer_counts(monkeypatch, tmp_path):
    from wyrm_vpn import vpn as vpn_mod

    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.vpn.enabled = True
    cfg.vpn.provider = "wireguard"
    cfg.vpn.interface = "wg0"
    monkeypatch.setattr(vpn_mod, "interface_state", lambda name: (True, True))
    monkeypatch.setattr(
        vpn_mod.shutil, "which", lambda name: "/usr/bin/wg" if name == "wg" else None
    )
    now = int(time.time())
    monkeypatch.setattr(
        vpn_mod,
        "read_wg_peers",
        lambda name: {
            "peer-a": {"latest_handshake": now - 10},
            "peer-b": {"latest_handshake": 0},
        },
    )
    result = vpn_mod.verify_vpn_live(cfg)
    assert result["state"] == "up"
    assert result["live_state"] == "up"
    assert result["provider"] == "wireguard"
    assert result["peer_count"] == 2
    assert result["connected_peer_count"] == 1
    assert result["sa_count"] is None
    assert "public_key" not in json.dumps(result)
    assert "endpoint" not in json.dumps(result)


def test_verify_vpn_live_wireguard_down_is_not_green(monkeypatch, tmp_path):
    from wyrm_vpn import vpn as vpn_mod

    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.vpn.enabled = True
    cfg.vpn.interface = "wg0"
    monkeypatch.setattr(vpn_mod, "interface_state", lambda name: (True, False))
    result = vpn_mod.verify_vpn_live(cfg)
    assert result["state"] == "down"
    assert result["live_state"] == "down"
    assert result["connected_peer_count"] == 0


def test_verify_vpn_live_strongswan_uses_live_sas(monkeypatch, tmp_path):
    from wyrm_vpn import vpn as vpn_mod

    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.vpn.enabled = True
    cfg.vpn.provider = "strongswan"
    monkeypatch.setattr(
        vpn_mod.shutil, "which",
        lambda name: "/usr/sbin/swanctl" if name == "swanctl" else None,
    )
    monkeypatch.setattr(
        vpn_mod, "_run",
        lambda command, **kwargs: type(
            "P", (), {"stdout": "  child-sa:\n    state: INSTALLED\n"}
        )(),
    )
    result = vpn_mod.verify_vpn_live(cfg)
    assert result["state"] == "up"
    assert result["live_state"] == "up"
    assert result["sa_count"] == 1


def test_verify_vpn_live_strongswan_no_sa_is_down(monkeypatch, tmp_path):
    from wyrm_vpn import vpn as vpn_mod

    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.vpn.enabled = True
    cfg.vpn.provider = "strongswan"
    monkeypatch.setattr(
        vpn_mod.shutil, "which",
        lambda name: "/usr/sbin/swanctl" if name == "swanctl" else None,
    )
    monkeypatch.setattr(
        vpn_mod, "_run", lambda command, **kwargs: type("P", (), {"stdout": ""})()
    )
    result = vpn_mod.verify_vpn_live(cfg)
    assert result["state"] == "down"
    assert result["sa_count"] == 0


def test_vpn_live_state_round_trip_and_staleness(tmp_path, monkeypatch):
    from wyrm_vpn import vpn as vpn_mod

    cfg = Config(state_dir=str(tmp_path / "state"))
    payload = {
        "state": "up",
        "live_state": "up",
        "provider": "wireguard",
        "peer_count": 1,
        "connected_peer_count": 1,
        "sa_count": None,
        "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "error": None,
    }
    vpn_mod.write_vpn_live_state(cfg, payload)
    assert vpn_mod.read_vpn_live_state(cfg)["live_state"] == "up"
    payload["checked_at"] = "2020-01-01T00:00:00Z"
    vpn_mod.write_vpn_live_state(cfg, payload)
    stale = vpn_mod.read_vpn_live_state(cfg)
    assert stale["live_state"] == "unknown"
    assert stale["error"] == "live verification stale"


def test_strongswan_psk_road_warrior_needs_no_global_secret(tmp_path):
    from wyrm_vpn.vpn import StrongSwanProvider

    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.vpn.enabled = True
    cfg.vpn.provider = "strongswan"
    cfg.vpn.strongswan.psk_file = None
    cfg.vpn.strongswan.psk_credential = None
    text = StrongSwanProvider(cfg).render_config()
    assert "auth = psk" in text
    assert "auth = pubkey" not in text


def test_strongswan_down_ignores_no_matching_sas(tmp_path, monkeypatch):
    from wyrm_vpn.vpn import StrongSwanProvider

    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.vpn.enabled = True
    cfg.vpn.provider = "strongswan"
    cfg.vpn.strongswan.config_dir = str(tmp_path / "swanctl")
    config_dir = tmp_path / "swanctl"
    config_dir.mkdir()
    conf = config_dir / "wyrm.conf"
    conf.write_text(StrongSwanProvider.marker + "\n", encoding="utf-8")
    monkeypatch.setattr(vpn_mod.os, "geteuid", lambda: 0)
    monkeypatch.setattr(StrongSwanProvider, "_remove_xfrmi", lambda self: None)

    def terminate(self, args):
        raise VpnError(
            "swanctl --terminate failed (exit 1): terminate failed: "
            "no matching SAs to terminate found"
        )

    monkeypatch.setattr(StrongSwanProvider, "_run_swanctl", terminate)
    result = StrongSwanProvider(cfg).down()
    assert result["status"] == "down"
    assert not conf.exists()


def test_strongswan_down_surfaces_other_terminate_errors(tmp_path, monkeypatch):
    from wyrm_vpn.vpn import StrongSwanProvider

    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.vpn.enabled = True
    cfg.vpn.provider = "strongswan"
    cfg.vpn.strongswan.config_dir = str(tmp_path / "swanctl")
    config_dir = tmp_path / "swanctl"
    config_dir.mkdir()
    (config_dir / "wyrm.conf").write_text(
        StrongSwanProvider.marker + "\n", encoding="utf-8"
    )
    monkeypatch.setattr(vpn_mod.os, "geteuid", lambda: 0)
    monkeypatch.setattr(StrongSwanProvider, "_remove_xfrmi", lambda self: None)

    def terminate(self, args):
        raise VpnError("swanctl --terminate failed (exit 1): permission denied")

    monkeypatch.setattr(StrongSwanProvider, "_run_swanctl", terminate)
    with pytest.raises(VpnError):
        StrongSwanProvider(cfg).down()


def test_wireguard_apply_passes_self_config_to_nat():
    import inspect

    from wyrm_vpn.vpn import WireGuardProvider

    source = inspect.getsource(WireGuardProvider.apply)
    assert "apply_nat(self.config)" in source
    assert "apply_nat(config)" not in source


def test_vpn_recover_prepares_a_valid_psk_config(tmp_path):
    from types import SimpleNamespace

    from wyrm_vpn.cli import _prepare_recover_config

    path = tmp_path / "config.json"
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.vpn.enabled = True
    cfg.vpn.provider = "wireguard"
    cfg.save(path)
    recovered = _prepare_recover_config(SimpleNamespace(config=str(path)))
    assert recovered.vpn.enabled is True
    assert recovered.vpn.provider == "strongswan"
    assert recovered.vpn.strongswan.per_device_psk is True
    assert Config.load(path).vpn.strongswan.per_device_psk is True


def test_strongswan_probe_reports_remote_identity(monkeypatch):
    from wyrm_vpn import vpn as vpn_mod

    text = (
        "wyrm: #2, reqid 1, ESTABLISHED, IKEv2, abc\n"
        "  local  '192.168.1.215' @ 192.168.1.215[500]\n"
        "  remote 'tablet' @ 192.168.1.216[500]\n"
        "  wyrm: #1, reqid 2, INSTALLED, TUNNEL\n"
    )
    monkeypatch.setattr(
        vpn_mod.shutil, "which",
        lambda name: "/usr/sbin/swanctl" if name == "swanctl" else None,
    )
    monkeypatch.setattr(
        vpn_mod, "_run", lambda command: type("P", (), {"stdout": text})()
    )
    count, peers = vpn_mod._strongswan_probe()
    assert count == 1
    assert peers == ["tablet"]


def test_strongswan_probe_skips_an_ike_sa_without_installed_child(monkeypatch):
    from wyrm_vpn import vpn as vpn_mod

    text = (
        "wyrm: #2, reqid 1, ESTABLISHED, IKEv2, abc\n"
        "  remote 'tablet' @ 192.168.1.216[500]\n"
    )
    monkeypatch.setattr(
        vpn_mod.shutil, "which",
        lambda name: "/usr/sbin/swanctl" if name == "swanctl" else None,
    )
    monkeypatch.setattr(
        vpn_mod, "_run", lambda command: type("P", (), {"stdout": text})()
    )
    count, peers = vpn_mod._strongswan_probe()
    assert count == 1  # established fallback, same as before
    assert peers == []  # but no installed child => no connected identity


def test_live_snapshot_keeps_bounded_connected_peers(tmp_path):
    from wyrm_vpn.vpn import read_vpn_live_state, write_vpn_live_state

    cfg = Config(state_dir=str(tmp_path / "state"))
    write_vpn_live_state(
        cfg,
        {
            "state": "up", "live_state": "up", "provider": "strongswan",
            "sa_count": 1, "connected_peer_count": 2,
            "connected_peers": ["tablet", "laptop", 7],
            "checked_at": "2099-01-01T00:00:00Z", "error": None,
        },
    )
    snapshot = read_vpn_live_state(cfg)
    assert snapshot["connected_peers"] == ["tablet", "laptop", "7"]
    assert snapshot["connected_peer_count"] == 2


def test_queue_vpn_event_labels_active_provider(tmp_path, monkeypatch):
    from wyrm_vpn import cli as cli_module

    cfg = make_config(tmp_path)
    cfg.vpn.provider = "strongswan"
    cfg.outputs.oculi_url = "http://127.0.0.1:6666"
    captured = []
    monkeypatch.setattr(
        cli_module,
        "publish",
        lambda events, config: captured.extend(events) or len(events),
    )
    result = cli_module._queue_vpn_event(cfg, "key_added", peer="phone")
    assert result["status"] == "queued"
    assert captured[0]["data"]["vpn"]["provider"] == "strongswan"


def test_live_snapshot_preserves_uplink_health_field(tmp_path):
    from wyrm_vpn.vpn import read_vpn_live_state, write_vpn_live_state

    cfg = Config(state_dir=str(tmp_path / "state"))
    uplink = {"enabled": True, "state": "up", "interface": "wyrmup0"}
    write_vpn_live_state(
        cfg,
        {
            "state": "up",
            "live_state": "up",
            "provider": "wireguard",
            "checked_at": "2099-01-01T00:00:00Z",
            "error": None,
            "uplink": uplink,
        },
    )
    assert read_vpn_live_state(cfg)["uplink"] == uplink
