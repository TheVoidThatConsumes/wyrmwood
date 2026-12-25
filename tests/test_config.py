from __future__ import annotations

import json
import os

import pytest

from wyrm.config import Config, DetectionConfig, HoneypotListenerConfig
from wyrm.util import parse_duration


def test_save_and_load(tmp_path):
    path = tmp_path / "config.json"
    cfg = Config(interface="wlan9", channel=11)
    cfg.detection.deauth_threshold = 4
    cfg.save(path)

    loaded = Config.load(path)
    assert loaded.interface == "wlan9"
    assert loaded.channel == 11
    assert loaded.detection.deauth_threshold == 4


def test_load_missing_config_raises_file_not_found(tmp_path):
    with pytest.raises(FileNotFoundError):
        Config.load(tmp_path / "missing.json")


@pytest.mark.skipif(
    os.geteuid() == 0, reason="root ignores directory permissions"
)
def test_load_unreadable_config_never_falls_back_to_defaults(tmp_path):
    locked = tmp_path / "locked"
    locked.mkdir()
    path = locked / "config.json"
    path.write_text("{}", encoding="utf-8")
    locked.chmod(0o000)
    try:
        with pytest.raises(PermissionError):
            Config.load(path)
    finally:
        locked.chmod(0o700)


def test_interface_name_validation_matches_ifnamsiz():
    from wyrm.iface import IFACE_PATTERN, valid_interface_name

    assert IFACE_PATTERN == r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}$"
    assert valid_interface_name("wlan0")
    assert valid_interface_name("wlan0.mon-1")
    assert valid_interface_name("a" * 15)  # IFNAMSIZ 16 includes the NUL
    assert not valid_interface_name("a" * 16)
    assert not valid_interface_name("-wlan0")
    assert not valid_interface_name(".wlan0")
    assert not valid_interface_name("wlan0/../x")
    assert not valid_interface_name("wlan 0")
    assert not valid_interface_name("")
    assert not valid_interface_name(None)
    with pytest.raises(ValueError, match="interface must match"):
        cfg = Config(interface="a" * 16)
        cfg.validate()


def test_from_dict_rejects_unknown_keys():
    """Audit W-4: a typo'd key must fail loudly, not silently use defaults."""
    with pytest.raises(ValueError, match="unknown config key"):
        Config.from_dict(
            {
                "interface": "wlan0",
                "unknown": "ignored",
                "detection": {"deauth_threshold": 7, "nope": 1},
            }
        )
    with pytest.raises(ValueError, match="detction"):
        Config.from_dict({"detction": {"deauth_threshold": 3}})
    with pytest.raises(ValueError, match="honeypot.listeners"):
        Config.from_dict(
            {
                "honeypot": {
                    "listeners": [{"name": "x", "port": 1, "typo": True}],
                }
            }
        )


def test_rogue_evil_twin_enable_flags_roundtrip(tmp_path):
    path = tmp_path / "config.json"
    cfg = Config()
    cfg.detection.rogue_ap_allowlist = ["aa:bb:cc:dd:ee:ff"]
    cfg.detection.rogue_ssid_allowlist = ["HomeNet"]
    cfg.detection.detect_rogue_ap = False
    cfg.detection.detect_evil_twin = True
    cfg.save(path)

    loaded = Config.load(path)
    assert loaded.detection.rogue_ap_allowlist == ["aa:bb:cc:dd:ee:ff"]
    assert loaded.detection.rogue_ssid_allowlist == ["HomeNet"]
    assert loaded.detection.detect_rogue_ap is False
    assert loaded.detection.detect_evil_twin is True


def test_defaults_are_sane():
    cfg = Config()
    assert isinstance(cfg.detection, DetectionConfig)
    assert cfg.detection.window_seconds == 10
    assert cfg.detection.cross_radio_dedupe_seconds == 2.0
    assert cfg.capture.rotate_seconds == 300


def test_cross_radio_dedupe_seconds_roundtrip_and_validation(tmp_path):
    path = tmp_path / "config.json"
    cfg = Config()
    cfg.detection.cross_radio_dedupe_seconds = 0.0
    cfg.save(path)
    assert Config.load(path).detection.cross_radio_dedupe_seconds == 0.0

    cfg.detection.cross_radio_dedupe_seconds = 61
    with pytest.raises(ValueError, match="cross_radio_dedupe_seconds"):
        cfg.validate()
    cfg.detection.cross_radio_dedupe_seconds = -1
    with pytest.raises(ValueError, match="cross_radio_dedupe_seconds"):
        cfg.validate()


def test_outputs_and_capture_options_parse():
    cfg = Config.from_dict(
        {
            "capture": {"interfaces": ["wlan1", "wlan2"], "hop_channels": [1, 6, 11]},
            "outputs": {
                "oculi_url": "https://127.0.0.1:8443",
                "oculi_token": "x",
                "oculi_verify_tls": False,
            },
        }
    )
    assert cfg.capture.interfaces == ["wlan1", "wlan2"]
    assert cfg.capture.hop_channels == [1, 6, 11]
    assert cfg.outputs.oculi_url == "https://127.0.0.1:8443"
    assert cfg.outputs.oculi_verify_tls is False


def test_parse_duration():
    assert parse_duration("30s") == 30
    assert parse_duration("5m") == 300
    assert parse_duration("24h") == 86400
    assert parse_duration("7d") == 604800
    assert parse_duration(12) == 12


def test_invalid_threshold_is_rejected(tmp_path):
    cfg = Config()
    cfg.detection.deauth_threshold = 0
    with pytest.raises(ValueError, match="deauth_threshold"):
        cfg.save(tmp_path / "config.json")


def test_invalid_interface_is_rejected(tmp_path):
    cfg = Config(interface="wlan1;rm -rf /")
    with pytest.raises(ValueError, match="interface"):
        cfg.save(tmp_path / "config.json")


def test_invalid_sink_url_is_rejected(tmp_path):
    cfg = Config()
    cfg.outputs.webhook_url = "file:///etc/passwd"
    with pytest.raises(ValueError, match="webhook_url"):
        cfg.save(tmp_path / "config.json")


def test_honeypot_defaults_and_parsing():
    cfg = Config()
    assert cfg.honeypot.enabled is False
    assert cfg.honeypot.listeners == []

    cfg = Config.from_dict(
        {
            "honeypot": {
                "enabled": True,
                "deployment_profile": "netns",
                "allowed_bind_addresses": ["127.0.0.1", "::1"],
                "allowed_ports": [2222, 2323],
                "listeners": [
                    {
                        "name": "ssh-test",
                        "service": "ssh",
                        "bind": "127.0.0.1",
                        "port": 2222,
                        "protocol": "tcp",
                    },
                    {
                        "name": "generic-test",
                        "service": "generic-tcp",
                        "bind": "::1",
                        "port": 2323,
                        "protocol": "tcp",
                    },
                ],
            }
        }
    )
    assert cfg.honeypot.enabled is True
    assert cfg.honeypot.deployment_profile == "netns"
    assert [item.name for item in cfg.honeypot.listeners] == ["ssh-test", "generic-test"]
    cfg.validate()


def test_honeypot_requires_explicit_safe_listeners():
    cfg = Config()
    cfg.honeypot.enabled = True
    cfg.honeypot.deployment_profile = "netns"
    cfg.honeypot.allowed_bind_addresses = ["127.0.0.1"]
    cfg.honeypot.allowed_ports = [2222]
    with pytest.raises(ValueError, match="at least one listener"):
        cfg.validate()

    cfg = Config.from_dict(
        {
            "honeypot": {
                "enabled": True,
                "deployment_profile": "netns",
                "allowed_bind_addresses": ["127.0.0.1"],
                "allowed_ports": [2222],
                "listeners": [
                    {
                        "name": "bad",
                        "service": "ssh",
                        "bind": "0.0.0.0",
                        "port": 2222,
                        "protocol": "tcp",
                    }
                ],
            }
        }
    )
    with pytest.raises(ValueError, match="concrete unicast"):
        cfg.validate()

    cfg = Config.from_dict(
        {
            "honeypot": {
                "enabled": True,
                "deployment_profile": "netns",
                "allowed_bind_addresses": ["127.0.0.1"],
                "allowed_ports": [80],
                "listeners": [
                    {
                        "name": "bad",
                        "service": "http",
                        "bind": "127.0.0.1",
                        "port": 80,
                        "protocol": "udp",
                    }
                ],
            }
        }
    )
    with pytest.raises(ValueError, match="service must be"):
        cfg.validate()


def test_honeypot_host_profile_requires_confirmation_and_allowlists():
    cfg = Config()
    cfg.honeypot.enabled = True
    cfg.honeypot.deployment_profile = "host"
    cfg.honeypot.allowed_bind_addresses = ["127.0.0.1"]
    cfg.honeypot.allowed_ports = [2222]
    cfg.honeypot.listeners = [
        HoneypotListenerConfig(
            name="ssh",
            service="ssh",
            bind="127.0.0.1",
            port=2222,
            protocol="tcp",
        )
    ]
    with pytest.raises(ValueError, match="host_deployment_confirmed"):
        cfg.validate()

    cfg.honeypot.host_deployment_confirmed = True
    cfg.honeypot.allowed_bind_addresses = []
    with pytest.raises(ValueError, match="allowed_bind_addresses"):
        cfg.validate()


def test_honeypot_listener_must_stay_inside_allowlist():
    cfg = Config()
    cfg.honeypot.enabled = True
    cfg.honeypot.deployment_profile = "netns"
    cfg.honeypot.allowed_bind_addresses = ["127.0.0.1"]
    cfg.honeypot.allowed_ports = [2222]
    cfg.honeypot.listeners = [
        HoneypotListenerConfig(
            name="ssh",
            service="ssh",
            bind="127.0.0.2",
            port=2323,
            protocol="tcp",
        )
    ]
    with pytest.raises(ValueError, match="allowed_bind_addresses"):
        cfg.validate()
    with pytest.raises(ValueError, match="allowed_ports"):
        cfg.validate()


def test_strongswan_config_round_trip(tmp_path):
    cfg = Config.from_dict(
        {
            "vpn": {
                "enabled": False,
                "provider": "strongswan",
                "strongswan": {
                    "connection": "site-a",
                    "remote_gateway": "192.0.2.10",
                    "local_ts": ["10.0.0.0/24"],
                    "remote_ts": ["10.1.0.0/24"],
                    "ike_proposal": "aes256-sha256-modp2048",
                    "esp_proposal": "aes256-sha256-modp2048",
                },
            }
        }
    )
    assert cfg.vpn.provider == "strongswan"
    assert cfg.vpn.strongswan.connection == "site-a"
    assert cfg.vpn.strongswan.remote_gateway == "192.0.2.10"
    path = tmp_path / "config.json"
    cfg.save(path)
    assert Config.load(path).vpn.strongswan.connection == "site-a"


def test_retention_caps_are_validated(tmp_path):
    cfg = Config()
    cfg.retention.outbox_max_rows = 0
    with pytest.raises(ValueError, match="outbox_max_rows"):
        cfg.save(tmp_path / "config.json")

    cfg = Config()
    cfg.retention.watcher_state_days = 0
    with pytest.raises(ValueError, match="watcher_state_days"):
        cfg.save(tmp_path / "config.json")


def test_vpn_suricata_interface_validation():
    cfg = Config.from_dict({"vpn": {"suricata_interface": "wg0"}})
    assert cfg.vpn.suricata_interface == "wg0"
    cfg.validate()

    cfg = Config.from_dict({"vpn": {"suricata_interface": "bad iface!"}})
    with pytest.raises(ValueError, match="suricata_interface"):
        cfg.validate()


def test_per_device_psk_strongswan_config_is_valid():
    cfg = Config()
    cfg.vpn.enabled = True
    cfg.vpn.provider = "strongswan"
    cfg.vpn.strongswan.per_device_psk = True
    cfg.validate()


def test_per_device_psk_rejects_global_secret():
    import pytest as _pytest

    cfg = Config()
    cfg.vpn.enabled = True
    cfg.vpn.provider = "strongswan"
    cfg.vpn.strongswan.per_device_psk = True
    cfg.vpn.strongswan.psk_file = "/etc/swanctl/wyrm.psk"
    with _pytest.raises(ValueError):
        cfg.validate()


def test_old_schema_is_rejected_with_an_action():
    import pytest

    from wyrm.config import Config

    with pytest.raises(ValueError, match="no longer supported.*config-migrate"):
        Config.from_dict({"schema_version": 1})


def test_packaged_example_config_loads_at_the_current_schema():
    from pathlib import Path

    from wyrm.config import CONFIG_SCHEMA_VERSION, Config

    root = Path(__file__).resolve().parents[1]
    cfg = Config.load(root / "packaging" / "config.example.json")
    assert cfg.schema_version == CONFIG_SCHEMA_VERSION


def test_non_loopback_control_requires_tls():
    import pytest

    cfg = Config()
    cfg.control.bind = "192.168.1.50"
    cfg.control.token = "t" * 32
    with pytest.raises(ValueError, match="TLS cert/key"):
        cfg.validate()
    cfg.control.tls_cert = "/etc/wyrm/control.crt"
    cfg.control.tls_key = "/etc/wyrm/control.key"
    cfg.validate()


def test_control_tls_key_rejects_a_symlink(tmp_path):
    import os

    import pytest

    victim = tmp_path / "victim.key"
    victim.write_text("not a key")
    link = tmp_path / "control.key"
    link.symlink_to(victim)

    cfg = Config()
    cfg.control.bind = "127.0.0.1"
    cfg.control.token = "t" * 32
    cfg.control.tls_cert = str(tmp_path / "control.crt")
    cfg.control.tls_key = str(link)
    with pytest.raises(ValueError, match="control.tls_key"):
        cfg.validate()


def test_control_tls_key_rejects_group_readable_file(tmp_path):
    import pytest

    key = tmp_path / "control.key"
    key.write_text("not a key")
    key.chmod(0o640)

    cfg = Config()
    cfg.control.bind = "127.0.0.1"
    cfg.control.token = "t" * 32
    cfg.control.tls_cert = str(tmp_path / "control.crt")
    cfg.control.tls_key = str(key)
    with pytest.raises(ValueError, match="control.tls_key"):
        cfg.validate()
