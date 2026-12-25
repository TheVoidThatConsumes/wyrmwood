from __future__ import annotations

import json
import os
import socket
import stat
import subprocess

import pytest

import wyrm_ids.health as health
from wyrm_ids.cli import main
from wyrm.config import Config
from wyrm.contracts import strongswan_event
from wyrm_ids.doctor import _check_strongswan
from wyrm_vpn.vpn import StrongSwanProvider, VpnError, collect_vpn_health, get_provider


import wyrm_vpn.vpn as _vpn_module

_REAL_CHARON_READY = _vpn_module.StrongSwanProvider._charon_ready


@pytest.fixture(autouse=True)
def _charon_ok(monkeypatch):
    """Most tests exercise config rendering, not the daemon pre-check."""
    from wyrm_vpn import vpn as vpn_module

    monkeypatch.setattr(
        vpn_module.StrongSwanProvider, "_charon_ready", lambda self: True
    )


import wyrm_vpn.vpn as _vpn_module

_REAL_CHARON_READY = _vpn_module.StrongSwanProvider._charon_ready


@pytest.fixture(autouse=True)
def _charon_ok(monkeypatch):
    """Most tests exercise config rendering, not the daemon pre-check."""
    from wyrm_vpn import vpn as vpn_module

    monkeypatch.setattr(
        vpn_module.StrongSwanProvider, "_charon_ready", lambda self: True
    )



def make_strongswan(tmp_path, *, enabled=True, key_mode=0o600):
    key = tmp_path / "swan.key"
    key.write_text("PRIVATE-SECRET-CONTENT", encoding="ascii")
    os.chmod(key, key_mode)
    cfg = Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(tmp_path / "spool"),
    )
    cfg.vpn.enabled = enabled
    cfg.vpn.provider = "strongswan"
    cfg.vpn.endpoint_name = "sensor.test"
    cfg.vpn.strongswan.remote_gateway = "192.0.2.10"
    cfg.vpn.strongswan.local_ts = ["10.10.0.0/24"]
    cfg.vpn.strongswan.remote_ts = ["10.20.0.0/24"]
    cfg.vpn.strongswan.private_key_file = str(key)
    return cfg, key


def test_provider_selection_and_default():
    cfg = Config()
    assert cfg.vpn.provider == "wireguard"
    assert isinstance(get_provider(cfg), type(get_provider(Config())))

    cfg.vpn.provider = "strongswan"
    assert isinstance(get_provider(cfg), StrongSwanProvider)


def test_strongswan_status_makes_no_network_calls(tmp_path, monkeypatch):
    cfg, _ = make_strongswan(tmp_path)
    cfg.vpn.strongswan.config_dir = str(tmp_path / "swanctl" / "conf.d")

    def forbidden(*args, **kwargs):
        raise AssertionError("strongSwan status must not execute processes or open sockets")

    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)

    status = StrongSwanProvider(cfg).status()
    assert status["provider"] == "strongswan"
    assert status["state"] == "configured"
    assert status["listening"] is False
    assert status["applied"] is False
    assert status["apply_supported"] is True
    assert status["private_key_present"] is True
    assert status["private_key_secure"] is True
    assert "PRIVATE-SECRET-CONTENT" not in json.dumps(status)
    assert str(tmp_path) not in json.dumps(status)


def test_strongswan_peer_operations_fail_closed(tmp_path):
    cfg, _ = make_strongswan(tmp_path)
    cfg.vpn.peer_dir = str(tmp_path / "peers")
    provider = StrongSwanProvider(cfg)
    with pytest.raises(VpnError, match="public-key"):
        provider.add_peer("x")  # IPsec peers require a client-supplied key
    assert provider.list_peers() == []
    assert provider.revoke_peer("x") == (None, False)


def test_strongswan_apply_gating_without_root_or_tools(tmp_path):
    cfg, _ = make_strongswan(tmp_path)
    provider = StrongSwanProvider(cfg)
    with pytest.raises(VpnError, match="root"):
        provider.apply()
    with pytest.raises(VpnError, match="root"):
        provider.down()


def test_strongswan_config_validation(tmp_path):
    cfg, _ = make_strongswan(tmp_path)
    cfg.validate()

    cfg.vpn.provider = "openvpn"
    with pytest.raises(ValueError, match="vpn.provider"):
        cfg.validate()

    cfg, _ = make_strongswan(tmp_path)
    cfg.vpn.strongswan.remote_gateway = None
    with pytest.raises(ValueError, match="remote_gateway"):
        cfg.validate()

    cfg, _ = make_strongswan(tmp_path)
    cfg.vpn.strongswan.local_ts = []
    with pytest.raises(ValueError, match="local_ts"):
        cfg.validate()


def test_strongswan_secret_permissions_and_paths(tmp_path):
    cfg, _ = make_strongswan(tmp_path, key_mode=0o644)
    with pytest.raises(ValueError, match="group/world"):
        cfg.validate()

    cfg, key = make_strongswan(tmp_path)
    link = tmp_path / "link.key"
    link.symlink_to(key)
    cfg.vpn.strongswan.private_key_file = str(link)
    with pytest.raises(ValueError, match="symlink"):
        cfg.validate()

    cfg, _ = make_strongswan(tmp_path)
    cfg.vpn.strongswan.private_key_file = str(tmp_path / ".." / "swan.key")
    with pytest.raises(ValueError, match="must not contain"):
        cfg.validate()


def test_inline_strongswan_secret_is_rejected():
    with pytest.raises(ValueError, match="inline"):
        Config.from_dict(
            {
                "vpn": {
                    "provider": "strongswan",
                    "strongswan": {"psk": "must-not-be-inline"},
                }
            }
        )


def test_strongswan_render_is_deterministic_and_redacted(tmp_path):
    cfg, key = make_strongswan(tmp_path)
    cfg.vpn.strongswan.config_dir = str(tmp_path / "swanctl")
    provider = StrongSwanProvider(cfg)
    first = provider.render_config()
    second = provider.render_config()
    assert first == second
    assert first.startswith("# managed-by: wyrm")
    assert "policies = no" in first
    assert "remote_addrs = 192.0.2.10" in first
    assert str(key) not in first
    assert "PRIVATE-SECRET-CONTENT" not in first
    assert "private_key_file" not in first


def test_strongswan_apply_idempotent_and_down(tmp_path, monkeypatch):
    cfg, _ = make_strongswan(tmp_path)
    config_dir = tmp_path / "swanctl"
    config_dir.mkdir()
    cfg.vpn.strongswan.config_dir = str(config_dir)
    cfg.state_dir = str(tmp_path / "state")
    provider = StrongSwanProvider(cfg)
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr("wyrm_vpn.vpn.os.geteuid", lambda: 0)
    monkeypatch.setattr("wyrm.config._allowed_secret_owner", lambda uid: True)
    monkeypatch.setattr(
        "wyrm_vpn.vpn.shutil.which",
        lambda name: "/fake/swanctl" if name == "swanctl" else None,
    )
    monkeypatch.setattr("wyrm_vpn.vpn.subprocess.run", fake_run)

    first = provider.apply()
    assert first["status"] == "applied"
    path = config_dir / "wyrm.conf"
    assert path.exists()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert path.read_text(encoding="utf-8").startswith("# managed-by: wyrm")
    assert any("--load-all" in cmd for cmd in calls)

    assert provider.apply()["status"] == "applied"
    assert provider.down()["status"] == "down"
    assert not path.exists()
    assert any("--terminate" in cmd for cmd in calls)
    assert provider.down()["status"] == "absent"


def test_strongswan_apply_restores_on_failure(tmp_path, monkeypatch):
    cfg, _ = make_strongswan(tmp_path)
    config_dir = tmp_path / "swanctl"
    config_dir.mkdir()
    cfg.vpn.strongswan.config_dir = str(config_dir)
    cfg.state_dir = str(tmp_path / "state")
    path = config_dir / "wyrm.conf"
    path.write_text("# managed-by: wyrm\nold\n", encoding="utf-8")
    os.chmod(path, 0o600)
    provider = StrongSwanProvider(cfg)

    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 1, "swanctl failed", "")

    monkeypatch.setattr("wyrm_vpn.vpn.os.geteuid", lambda: 0)
    monkeypatch.setattr("wyrm.config._allowed_secret_owner", lambda uid: True)
    monkeypatch.setattr(
        "wyrm_vpn.vpn.shutil.which",
        lambda name: "/fake/swanctl" if name == "swanctl" else None,
    )
    monkeypatch.setattr("wyrm_vpn.vpn.subprocess.run", fake_run)

    with pytest.raises(VpnError, match="exit 1"):
        provider.apply()
    assert path.read_text(encoding="utf-8") == "# managed-by: wyrm\nold\n"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_strongswan_apply_missing_tools_fails_closed(tmp_path, monkeypatch):
    cfg, _ = make_strongswan(tmp_path)
    cfg.vpn.strongswan.config_dir = str(tmp_path / "swanctl")
    (tmp_path / "swanctl").mkdir()
    provider = StrongSwanProvider(cfg)
    monkeypatch.setattr("wyrm_vpn.vpn.os.geteuid", lambda: 0)
    monkeypatch.setattr("wyrm.config._allowed_secret_owner", lambda uid: True)
    monkeypatch.setattr("wyrm_vpn.vpn.shutil.which", lambda name: None)
    with pytest.raises(VpnError, match="not installed"):
        provider.apply()
    assert not (tmp_path / "swanctl" / "wyrm.conf").exists()


def test_strongswan_feature_off_has_no_actions(tmp_path, monkeypatch):
    cfg, key = make_strongswan(tmp_path, enabled=False)
    config_dir = tmp_path / "swanctl"
    config_dir.mkdir()
    cfg.vpn.strongswan.config_dir = str(config_dir)
    provider = StrongSwanProvider(cfg)

    def forbidden(*args, **kwargs):
        raise AssertionError("feature-off must not execute or open sockets")

    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    assert provider.status()["state"] == "disabled"
    with pytest.raises(VpnError, match="requires vpn.enabled=true"):
        provider.apply()
    assert not (config_dir / "wyrm.conf").exists()
    assert str(key) not in json.dumps(provider.status())


def test_strongswan_apply_does_not_pass_secrets_in_argv(tmp_path, monkeypatch):
    cfg, key = make_strongswan(tmp_path)
    config_dir = tmp_path / "swanctl"
    config_dir.mkdir()
    cfg.vpn.strongswan.config_dir = str(config_dir)
    cfg.state_dir = str(tmp_path / "state")
    provider = StrongSwanProvider(cfg)
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr("wyrm_vpn.vpn.os.geteuid", lambda: 0)
    monkeypatch.setattr("wyrm.config._allowed_secret_owner", lambda uid: True)
    monkeypatch.setattr(
        "wyrm_vpn.vpn.shutil.which",
        lambda name: "/fake/swanctl" if name == "swanctl" else None,
    )
    monkeypatch.setattr("wyrm_vpn.vpn.subprocess.run", fake_run)

    provider.apply()
    joined = " ".join(" ".join(cmd) for cmd in calls)
    assert str(key) not in joined
    assert "PRIVATE-SECRET-CONTENT" not in joined


def test_strongswan_refuses_non_wyrm_config(tmp_path, monkeypatch):
    cfg, _ = make_strongswan(tmp_path)
    config_dir = tmp_path / "swanctl"
    config_dir.mkdir()
    cfg.vpn.strongswan.config_dir = str(config_dir)
    (config_dir / "wyrm.conf").write_text("other config\n", encoding="utf-8")
    provider = StrongSwanProvider(cfg)
    monkeypatch.setattr("wyrm_vpn.vpn.os.geteuid", lambda: 0)
    monkeypatch.setattr("wyrm.config._allowed_secret_owner", lambda uid: True)
    monkeypatch.setattr(
        "wyrm_vpn.vpn.shutil.which",
        lambda name: "/fake/swanctl" if name == "swanctl" else None,
    )
    with pytest.raises(VpnError, match="non-Wyrm"):
        provider.apply()
    assert (config_dir / "wyrm.conf").read_text(encoding="utf-8") == "other config\n"


def test_strongswan_contract_mapping():
    cases = {
        "ike_sa_established": ("auth_success", "info"),
        "ike_auth_failure": ("auth_failure", "high"),
        "child_sa_up": ("peer_connected", "info"),
        "child_sa_down": ("peer_disconnected", "low"),
        "key_added": ("key_added", "info"),
        "key_revoked": ("key_revoked", "low"),
    }
    for outcome, (event_type, severity) in cases.items():
        event = strongswan_event(
            host="sensor-1",
            timestamp="2026-12-02T22:00:00Z",
            outcome=outcome,
            connection="wyrm",
            remote_gateway="192.0.2.10",
            ike_sa="ike-1",
            child_sa="child-1",
            initiator=True,
            reason="real IKE event",
        )
        assert event["source"] == "wyrm-vpn"
        assert event["event_type"] == "alert"
        assert event["data"]["vpn"]["provider"] == "strongswan"
        assert event["data"]["vpn"]["event"] == event_type
        assert event["severity"] == severity
        assert event["data"]["vpn"]["connection"] == "wyrm"
        assert event["data"]["vpn"]["ike_sa"] == "ike-1"
        assert event["data"]["vpn"]["child_sa"] == "child-1"
        assert event["data"]["vpn"]["remote_gateway"] == "192.0.2.10"
        assert event["data"]["vpn"]["initiator"] is True
        assert "PRIVATE-SECRET-CONTENT" not in json.dumps(event)


def test_strongswan_health_and_doctor(tmp_path, monkeypatch):
    cfg, _ = make_strongswan(tmp_path)
    state = collect_vpn_health(cfg)
    assert state["provider"] == "strongswan"
    assert state["state"] == "configured"

    monkeypatch.setattr("wyrm_ids.doctor._unit_enabled", lambda unit: "disabled")
    monkeypatch.setattr("wyrm_ids.doctor._service_state", lambda unit: ("FAIL", "inactive"))
    monkeypatch.setattr(
        "wyrm_ids.doctor.which",
        lambda name: "/fake/swanctl" if name == "swanctl" else None,
    )
    checks = _check_strongswan(cfg)
    assert any(c.name == "vpn secrets" and c.status == "PASS" for c in checks)
    # With the apply unit disabled, the doctor must flag the missing service
    # (the old code did the inverse and failed an active, healthy service).
    assert any(c.name == "vpn service" and c.status == "FAIL" for c in checks)
    assert all(c.status != "FAIL" for c in checks if c.name != "vpn service")

    cfg, _ = make_strongswan(tmp_path, key_mode=0o644)
    checks = _check_strongswan(cfg)
    assert any(c.name == "vpn secrets" and c.status == "FAIL" for c in checks)


def test_cli_strongswan_status_and_fail_closed(tmp_path, capsys):
    cfg, _ = make_strongswan(tmp_path)
    path = cfg.save(tmp_path / "config.json")

    assert main(["--config", str(path), "vpn", "status", "--json"]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["provider"] == "strongswan"
    assert status["state"] == "configured"

    assert main(["--config", str(path), "vpn", "add-peer", "--name", "x"]) == 2
    assert "public-key" in capsys.readouterr().err
    assert main(["--config", str(path), "vpn", "apply"]) == 2
    assert "root" in capsys.readouterr().err
    assert main(["--config", str(path), "vpn", "watch", "--once", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    # strongSwan now tails the charon log; the default path is absent in the
    # test env, so a single poll yields no events and exits cleanly.
    assert result["status"] == "ok"
    assert result["events"] == 0


def test_health_includes_provider_and_state(monkeypatch, tmp_path):
    cfg, _ = make_strongswan(tmp_path)
    monkeypatch.setattr(health, "_service_state", lambda unit: "active")
    monkeypatch.setattr(health, "_monitor_state", lambda config: (True, 6))
    monkeypatch.setattr(
        health,
        "_spool_state",
        lambda config: {
            "pcap_age_s": 0,
            "backlog_pcaps": 0,
            "last_processed_age_s": 0,
            "spool_bytes": 0,
        },
    )
    monkeypatch.setattr(health, "collect_honeypot_health", lambda config: None)
    result = health.collect_health(cfg)
    assert result["health"]["vpn"]["provider"] == "strongswan"
    assert result["health"]["vpn"]["state"] == "configured"
    assert "vpn down" not in result["health"]["reasons"]


def test_strongswan_peer_store_requires_client_key(tmp_path):
    from wyrm_vpn.vpn import StrongSwanPeerStore, VpnError

    store = StrongSwanPeerStore(str(tmp_path / "peers"), "10.8.0.1/24")
    with pytest.raises(VpnError, match="public-key"):
        store.add_peer("peer1")
    valid = "nRzcXE5HQbgTQgLId5+vmTopr0S/ETwhdbJjwpffVnY="
    peer, created = store.add_peer("peer1", public_key=valid)
    assert created is True
    assert peer.public_key == valid
    assert not (tmp_path / "peers" / "peer1.key").exists()


def test_strongswan_render_includes_peer_connections(tmp_path):
    from wyrm_vpn.vpn import StrongSwanProvider

    cfg, _ = make_strongswan(tmp_path)
    cfg.vpn.peer_dir = str(tmp_path / "peers")
    provider = StrongSwanProvider(cfg)
    provider.add_peer(
        "phone",
        ["10.9.0.0/24"],
        public_key="nRzcXE5HQbgTQgLId5+vmTopr0S/ETwhdbJjwpffVnY=",
    )
    rendered = provider.render_config()
    assert "wyrm-phone {" in rendered
    assert "remote_ts = 10.9.0.0/24" in rendered
    assert "auth = pubkey" in rendered
    # Revoked peers disappear from the render.
    provider.revoke_peer("phone")
    assert "wyrm-phone {" not in provider.render_config()


def test_eap_road_warrior_render_and_secrets(tmp_path):
    from wyrm_vpn.vpn import StrongSwanProvider

    cfg, _ = make_strongswan(tmp_path)
    cert = tmp_path / "server-cert.pem"
    cert.write_text("CERT", encoding="ascii")
    cfg.vpn.strongswan.certificate_file = str(cert)
    eap_pass = tmp_path / "eap-pass"
    eap_pass.write_text("hunter2", encoding="ascii")
    os.chmod(eap_pass, 0o600)
    cfg.vpn.strongswan.eap_username = "phone"
    cfg.vpn.strongswan.eap_password_file = str(eap_pass)
    cfg.vpn.strongswan.remote_gateway = None

    provider = StrongSwanProvider(cfg)
    rendered = provider.render_config()
    assert "auth = eap-mschapv2" in rendered
    assert "id = phone" in rendered
    assert "remote_addrs = %any" in rendered
    assert "mobike = yes" in rendered
    assert "pools {" in rendered
    assert "wyrm-road-warriors" in rendered

    secrets = provider.render_secrets("hunter2")
    assert 'secret = "hunter2"' in secrets
    assert "id = phone" in secrets
    assert "managed-by: wyrm" in secrets


def test_eap_validation_requires_certificate_and_password(tmp_path):
    cfg, _ = make_strongswan(tmp_path)
    eap_pass = tmp_path / "eap-pass"
    eap_pass.write_text("x", encoding="ascii")
    os.chmod(eap_pass, 0o600)
    cfg.vpn.strongswan.eap_username = "phone"
    cfg.vpn.strongswan.eap_password_file = str(eap_pass)
    with pytest.raises(ValueError, match="certificate_file"):
        cfg.validate()


def test_psk_road_warrior_render_and_secrets(tmp_path):
    from wyrm_vpn.vpn import StrongSwanProvider

    cfg, _ = make_strongswan(tmp_path)
    psk = tmp_path / "wyrm.psk"
    psk.write_text("shared-secret", encoding="ascii")
    os.chmod(psk, 0o600)
    cfg.vpn.strongswan.psk_file = str(psk)
    cfg.vpn.strongswan.private_key_file = None
    cfg.vpn.strongswan.certificate_file = None
    cfg.vpn.strongswan.remote_gateway = None
    cfg.vpn.strongswan.local_ts = []
    cfg.vpn.strongswan.remote_ts = []

    provider = StrongSwanProvider(cfg)
    rendered = provider.render_config()
    assert "auth = psk" in rendered
    assert "remote_addrs = %any" in rendered
    assert "mobike = yes" in rendered
    assert "pools = wyrm-road-warriors" in rendered
    assert "pools {" in rendered

    secrets = provider.render_secrets("shared-secret")
    assert "id = %any" not in secrets  # canonical wildcard: no id matches any identity
    assert 'secret = "shared-secret"' in secrets


def test_psk_road_warrior_validates_without_cert_or_ts(tmp_path):
    cfg, _ = make_strongswan(tmp_path)
    psk = tmp_path / "wyrm.psk"
    psk.write_text("x", encoding="ascii")
    os.chmod(psk, 0o600)
    cfg.vpn.strongswan.psk_file = str(psk)
    cfg.vpn.strongswan.private_key_file = None
    cfg.vpn.strongswan.remote_gateway = None
    cfg.vpn.strongswan.local_ts = []
    cfg.vpn.strongswan.remote_ts = []
    cfg.validate()  # must not raise


def test_charon_ready_false_when_daemon_down(monkeypatch, tmp_path):
    import subprocess

    from wyrm_vpn import vpn as vpn_module
    from wyrm_vpn.vpn import StrongSwanProvider

    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.vpn.provider = "strongswan"
    # Restore the real method (the autouse fixture stubs it for other tests).
    monkeypatch.setattr(
        vpn_module.StrongSwanProvider, "_charon_ready", _REAL_CHARON_READY
    )
    monkeypatch.setattr(vpn_module.Path, "exists", lambda self: False)
    monkeypatch.setattr(
        vpn_module.subprocess,
        "run",
        lambda *a, **k: subprocess.CompletedProcess(a, 0, "inactive\n", ""),
    )
    assert StrongSwanProvider(cfg)._charon_ready() is False


def test_charon_ready_true_when_socket_present(monkeypatch, tmp_path):
    from wyrm_vpn import vpn as vpn_module
    from wyrm_vpn.vpn import StrongSwanProvider

    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.vpn.provider = "strongswan"
    monkeypatch.setattr(
        vpn_module.StrongSwanProvider, "_charon_ready", _REAL_CHARON_READY
    )
    monkeypatch.setattr(vpn_module.Path, "exists", lambda self: True)
    assert StrongSwanProvider(cfg)._charon_ready() is True




def test_road_warrior_xfrmi_render(tmp_path):
    from wyrm_vpn.vpn import StrongSwanProvider

    cfg, _ = make_strongswan(tmp_path)
    psk = tmp_path / "wyrm.psk"
    psk.write_text("x", encoding="ascii")
    os.chmod(psk, 0o600)
    cfg.vpn.strongswan.psk_file = str(psk)
    cfg.vpn.strongswan.private_key_file = None
    cfg.vpn.strongswan.remote_gateway = None
    cfg.vpn.strongswan.local_ts = []
    cfg.vpn.strongswan.remote_ts = []
    cfg.vpn.strongswan.xfrm_if_id = 42

    rendered = StrongSwanProvider(cfg).render_config()
    assert "if_id_in = 42" in rendered
    assert "if_id_out = 42" in rendered
    # XFRM interfaces do not replace XFRM policies; keep the default.
    assert "policies = no" not in rendered


def test_road_warrior_policy_mode_has_no_xfrmi(tmp_path):
    from wyrm_vpn.vpn import StrongSwanProvider

    cfg, _ = make_strongswan(tmp_path)
    psk = tmp_path / "wyrm.psk"
    psk.write_text("x", encoding="ascii")
    os.chmod(psk, 0o600)
    cfg.vpn.strongswan.psk_file = str(psk)
    cfg.vpn.strongswan.private_key_file = None
    cfg.vpn.strongswan.remote_gateway = None
    cfg.vpn.strongswan.local_ts = []
    cfg.vpn.strongswan.remote_ts = []

    rendered = StrongSwanProvider(cfg).render_config()
    assert "if_id" not in rendered
    assert "policies = no" not in rendered


def test_ensure_xfrmi_uses_xfrm_link_kind(monkeypatch, tmp_path):
    from types import SimpleNamespace

    from wyrm_vpn import vpn as vpn_module
    from wyrm_vpn.vpn import StrongSwanProvider

    cfg, _ = make_strongswan(tmp_path)
    cfg.vpn.strongswan.xfrm_if_id = 42
    calls = []

    monkeypatch.setattr(vpn_module.shutil, "which", lambda name: "/usr/sbin/ip")

    def fake_run(cmd, *args, **kwargs):
        calls.append(list(cmd))
        absent = len(cmd) > 3 and cmd[1:3] == ["link", "show"]
        return SimpleNamespace(returncode=1 if absent else 0, stdout="", stderr="")

    monkeypatch.setattr(vpn_module.subprocess, "run", fake_run)

    name = StrongSwanProvider(cfg)._ensure_xfrmi()
    assert name == "xfrmi42"

    add = next(c for c in calls if c[1:3] == ["link", "add"])
    assert add[3] == "xfrmi42"
    assert add[4:6] == ["type", "xfrm"]  # iproute2 rejects "type xfrmi"
    assert "if_id" in add and "42" in add
    assert any(c[1:4] == ["link", "set", "xfrmi42"] and "1360" in c for c in calls)
    assert any(c[1:3] == ["route", "replace"] and "10.10.0.0/24" in c for c in calls)


def test_strongswan_status_listening_when_connection_applied(tmp_path):
    from wyrm_vpn.vpn import StrongSwanProvider

    cfg, _ = make_strongswan(tmp_path)
    cfg.vpn.strongswan.config_dir = str(tmp_path / "swanctl" / "conf.d")
    provider = StrongSwanProvider(cfg)
    path = provider._config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(provider.marker + "\n", encoding="utf-8")

    status = provider.status()
    assert status["applied"] is True
    assert status["listening"] is True
