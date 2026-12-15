from __future__ import annotations

import hashlib
import plistlib
import stat
from datetime import datetime, timedelta, timezone

import pytest

from wyrm_vpn import profiles
from wyrm_vpn.profiles import ProfileError, ProfileStore, ikev2_psk_mobileconfig


def test_issue_consume_is_one_time_and_secret_free(tmp_path):
    store = ProfileStore(tmp_path / "profiles")
    profile = store.issue(
        name="tablet",
        kind="ikev2-psk",
        endpoint="sensor.lan",
        payload=b"secret payload",
        ttl_seconds=3600,
    )
    listed = store.list()
    assert listed[0]["id"] == profile.id
    assert "payload" not in listed[0]
    assert "secret" not in str(listed)
    artifact = store.artifact_path(profile.id)
    assert stat.S_IMODE(artifact.stat().st_mode) == 0o600
    assert store.consume(profile.id) == b"secret payload"
    with pytest.raises(ProfileError):
        store.consume(profile.id)
    assert not artifact.exists()


def test_profile_revision_is_not_a_hash_of_the_secret_payload(tmp_path):
    store = ProfileStore(tmp_path / "profiles")
    profile = store.issue(
        name="tablet",
        kind="ikev2-psk",
        endpoint="sensor.lan",
        payload=b"TOP-SECRET-PSK",
    )
    assert profile.revision != hashlib.sha256(b"TOP-SECRET-PSK").hexdigest()
    assert "TOP-SECRET" not in profile.revision


def test_revoke_removes_artifact_and_blocks_download(tmp_path):
    store = ProfileStore(tmp_path / "profiles")
    profile = store.issue(
        name="tablet",
        kind="ikev2-psk",
        endpoint="sensor.lan",
        payload=b"x",
    )
    store.revoke(profile.id)
    assert not store.artifact_path(profile.id).exists()
    with pytest.raises(ProfileError):
        store.consume(profile.id)


def test_expired_profile_cannot_be_consumed(tmp_path, monkeypatch):
    store = ProfileStore(tmp_path / "profiles")
    profile = store.issue(
        name="tablet",
        kind="ikev2-psk",
        endpoint="sensor.lan",
        payload=b"x",
        ttl_seconds=60,
    )
    future = datetime.now(timezone.utc) + timedelta(hours=2)
    monkeypatch.setattr(profiles, "_now", lambda: future)
    with pytest.raises(ProfileError):
        store.consume(profile.id)


def test_ikev2_mobileconfig_contains_endpoint_and_psk():
    payload = ikev2_psk_mobileconfig(
        endpoint="sensor.lan", psk="test-psk", name="tablet"
    )
    parsed = plistlib.loads(payload)
    assert parsed["PayloadType"] == "Configuration"
    content = parsed["PayloadContent"][0]
    assert content["VPNType"] == "IKEv2"
    assert content["IKEv2"]["RemoteAddress"] == "sensor.lan"
    assert content["IKEv2"]["AuthenticationMethod"] == "SharedSecret"
    assert content["IKEv2"]["SharedSecret"] == b"test-psk"


def test_unknown_kind_and_empty_payload_rejected(tmp_path):
    store = ProfileStore(tmp_path / "profiles")
    with pytest.raises(ProfileError):
        store.issue(
            name="tablet", kind="bogus", endpoint="sensor.lan", payload=b"x"
        )
    with pytest.raises(ProfileError):
        store.issue(
            name="tablet", kind="ikev2-psk", endpoint="sensor.lan", payload=b""
        )


def test_cli_profile_issue_does_not_print_secret(tmp_path, monkeypatch, capsys):
    import json
    from types import SimpleNamespace

    from wyrm_ids import cli as cli_module
    from wyrm.config import Config

    path = tmp_path / "config.json"
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.vpn.endpoint_name = "sensor.lan"
    cfg.vpn.provider = "strongswan"
    cfg.save(path)
    monkeypatch.setattr(cli_module, "is_root", lambda: True)
    monkeypatch.setattr(
        "wyrm_vpn.vpn.StrongSwanProvider._resolve_psk_secret",
        lambda self: "TOP-SECRET-PSK",
    )
    rc = cli_module.cmd_vpn(
        SimpleNamespace(
            action="profile",
            profile_action="issue",
            config=str(path),
            name="tablet",
            kind="ikev2-psk",
            ttl=3600,
        )
    )
    assert rc == 0
    output = capsys.readouterr().out
    assert "TOP-SECRET-PSK" not in output
    assert "sensor.lan" in output
    store = tmp_path / "state" / "vpn-profiles"
    assert (store / "profiles.json").is_file()
    assert list(store.glob("*.profile"))


def test_cli_profile_issue_uses_auto_mdns_endpoint(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    from wyrm_ids import cli as cli_module
    from wyrm.config import Config

    path = tmp_path / "config.json"
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.vpn.provider = "strongswan"
    cfg.save(path)
    monkeypatch.setattr(cli_module, "is_root", lambda: True)
    monkeypatch.setattr(
        "wyrm_vpn.vpn.StrongSwanProvider._resolve_psk_secret",
        lambda self: "TOP-SECRET-PSK",
    )
    rc = cli_module.cmd_vpn(
        SimpleNamespace(
            action="profile",
            profile_action="issue",
            config=str(path),
            name="tablet",
            kind="ikev2-psk",
            ttl=3600,
        )
    )
    assert rc == 0
    output = capsys.readouterr().out
    assert ".local" in output
    assert "TOP-SECRET-PSK" not in output


def test_rotate_revokes_old_and_issues_new_artifact(tmp_path):
    store = ProfileStore(tmp_path / "profiles")
    old = store.issue(
        name="tablet",
        kind="ikev2-psk",
        endpoint="sensor.lan",
        payload=b"old",
    )
    new = store.rotate(old.id, b"new")
    assert new.id != old.id
    old_meta = next(p for p in store.list() if p["id"] == old.id)
    assert old_meta["revoked"] is True
    assert old_meta["rotated_to"] == new.id
    assert not store.artifact_path(old.id).exists()
    with pytest.raises(ProfileError):
        store.consume(old.id)
    assert store.consume(new.id) == b"new"


def _android_config(tmp_path):
    from wyrm.config import Config

    cfg = Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(tmp_path / "spool"),
    )
    cfg.vpn.provider = "strongswan"
    cfg.vpn.enabled = True
    cfg.vpn.endpoint_name = "wyrm.local"
    cfg.vpn.strongswan.config_dir = str(tmp_path / "swanctl")
    return cfg


def test_android_psk_sheet_uses_lan_ip_and_profile_identity(tmp_path, monkeypatch):
    from wyrm_vpn import ike_peers
    from wyrm_vpn import vpn as vpn_mod

    monkeypatch.setattr(vpn_mod, "lan_ip", lambda: "192.168.1.215")
    cfg = _android_config(tmp_path)
    payload, endpoint = profiles.build_configured_profile(
        cfg, "tablet", "ikev2-psk-android"
    )
    text = payload.decode()
    assert endpoint == "192.168.1.215"
    assert "Server: 192.168.1.215" in text
    assert "IPsec identifier: tablet" in text
    assert "wyrm.local" not in text
    peer = ike_peers.load(cfg)["tablet"]
    assert f"PSK: {peer['secret']}" in text
    assert len(ike_peers.load(cfg)) == 1


def test_android_psk_reuses_existing_tablet_secret_without_rotation(
    tmp_path, monkeypatch
):
    from wyrm_vpn import ike_peers
    from wyrm_vpn import vpn as vpn_mod

    monkeypatch.setattr(vpn_mod, "lan_ip", lambda: "192.168.1.215")
    cfg = _android_config(tmp_path)
    for name, secret in (("tablet", "a" * 32), ("other", "b" * 32)):
        ike_peers.upsert(cfg, name, secret)
    first, _ = profiles.build_configured_profile(cfg, "tablet", "ikev2-psk-android")
    second, _ = profiles.build_configured_profile(cfg, "tablet", "ikev2-psk-android")
    peers = ike_peers.load(cfg)
    assert peers["tablet"]["secret"] == "a" * 32
    assert peers["other"]["secret"] == "b" * 32
    assert first == second
    assert b"PSK: " + b"a" * 32 in first
    rotated, _ = profiles.build_configured_profile(
        cfg, "tablet", "ikev2-psk-android", rotate_secret=True
    )
    assert ike_peers.load(cfg)["tablet"]["secret"] != "a" * 32
    assert rotated != first


def test_android_psk_requires_a_lan_address(tmp_path, monkeypatch):
    from wyrm_vpn import vpn as vpn_mod

    monkeypatch.setattr(vpn_mod, "lan_ip", lambda: None)
    cfg = _android_config(tmp_path)
    with pytest.raises(ProfileError, match="no LAN IPv4"):
        profiles.build_configured_profile(cfg, "tablet", "ikev2-psk-android")


def test_android_psk_is_text_and_not_an_apple_profile():
    from wyrm_ids import control

    assert control.CONTENT_TYPES["ikev2-psk-android"] == "text/plain; charset=utf-8"
    assert control.EXTENSIONS["ikev2-psk-android"] == ".txt"


def test_android_psk_uses_configured_endpoint_override(tmp_path, monkeypatch):
    from wyrm_vpn import vpn as vpn_mod

    monkeypatch.setattr(vpn_mod, "lan_ip", lambda: "192.168.1.215")
    cfg = _android_config(tmp_path)
    cfg.vpn.android_endpoint = "192.168.1.50"
    payload, endpoint = profiles.build_configured_profile(
        cfg, "tablet", "ikev2-psk-android"
    )
    assert endpoint == "192.168.1.50"
    assert "Server: 192.168.1.50" in payload.decode()


def test_android_psk_refuses_dot_local_endpoint(tmp_path, monkeypatch):
    from wyrm_vpn import vpn as vpn_mod

    monkeypatch.setattr(vpn_mod, "lan_ip", lambda: "192.168.1.215")
    cfg = _android_config(tmp_path)
    cfg.vpn.android_endpoint = "wyrm.local"
    with pytest.raises(ProfileError, match="cannot resolve"):
        profiles.build_configured_profile(cfg, "tablet", "ikev2-psk-android")
