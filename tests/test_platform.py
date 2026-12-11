from __future__ import annotations

from types import SimpleNamespace

from wyrm.platform import macos, windows, linux
from wyrm.platform import paths as platform_paths


def test_parse_iw_scan():
    text = """BSS 00:11:22:33:44:55(on wlan0)
        DS Parameter set: channel 6
        signal: -45.00 dBm
        SSID: TestNet
BSS 66:77:88:99:AA:BB(on wlan0)
        DS Parameter set: channel 11
        signal: -70.00 dBm
        SSID: Other
"""
    observations = linux.parse_iw_scan(text)
    assert [(o.bssid, o.ssid, o.channel, o.rssi) for o in observations] == [
        ("00:11:22:33:44:55", "TestNet", 6, -45),
        ("66:77:88:99:aa:bb", "Other", 11, -70),
    ]


def test_parse_netsh_networks():
    text = """SSID 1 : TestNet
    BSSID 1                 : 00:11:22:33:44:55
         Signal             : 80%
         Channel            : 6
SSID 2 : Other
    BSSID 1                 : 66:77:88:99:AA:BB
         Signal             : 40%
         Channel            : 11
"""
    observations = windows.parse_netsh_networks(text)
    assert [(o.bssid, o.ssid, o.channel, o.rssi) for o in observations] == [
        ("00:11:22:33:44:55", "TestNet", 6, -60),
        ("66:77:88:99:aa:bb", "Other", 11, -80),
    ]


def test_parse_airport_scan():
    text = """                            SSID BSSID             RSSI CHANNEL HT CC SECURITY (auth/unicast/group)
                          TestNet 00:11:22:33:44:55 -45  6       Y  US WPA2(PSK/AES/AES)
                           Other  66:77:88:99:AA:BB -70  11      Y  US WPA2(PSK/AES/AES)
"""
    observations = macos.parse_airport_scan(text)
    assert [(o.bssid, o.ssid, o.channel, o.rssi) for o in observations] == [
        ("00:11:22:33:44:55", "TestNet", 6, -45),
        ("66:77:88:99:aa:bb", "Other", 11, -70),
    ]


def test_linux_probe_monitor(monkeypatch):
    monkeypatch.setattr(
        linux.shutil, "which", lambda name: "/usr/bin/iw" if name == "iw" else None
    )
    monkeypatch.setattr(
        linux.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            stdout="Interface wlan1\n\ttype monitor\n\tchannel 1\n", returncode=0
        ),
    )
    capability = linux.probe()
    assert capability.os_name == "linux"
    assert capability.adapter == "wlan1"
    assert capability.monitor_mode is True
    assert capability.tier == "full"


def test_platform_paths_are_absolute():
    assert platform_paths.config_path().is_absolute()
    assert platform_paths.data_dir().is_absolute()


def test_wyrm_home_override_is_shared_by_config_data_and_logs(tmp_path, monkeypatch):
    from wyrm.platform import paths as platform_paths

    root = tmp_path / "shared"
    monkeypatch.setenv("WYRM_HOME", str(root))
    assert platform_paths.config_path() == root / "config.json"
    assert platform_paths.data_dir() == root
    assert platform_paths.log_dir() == root / "logs"
