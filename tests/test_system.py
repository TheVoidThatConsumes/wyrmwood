from __future__ import annotations

from wyrm.config import Config
from wyrm.system import capture_cmd, capture_interfaces


def test_capture_interfaces_defaults_to_primary():
    cfg = Config(interface="wlan1")
    assert capture_interfaces(cfg) == ["wlan1"]


def test_capture_interfaces_deduplicates():
    cfg = Config(interface="wlan1")
    cfg.capture.interfaces = ["wlan1", "wlan2", "wlan1"]
    assert capture_interfaces(cfg) == ["wlan1", "wlan2"]


def test_capture_cmd_contains_radiotap_and_rotation():
    cfg = Config(interface="wlan1")
    cmd = capture_cmd(cfg, "wlan2")
    text = " ".join(cmd)
    assert "-i wlan2" in text
    assert "IEEE802_11_RADIO" in text
    assert "-G 300" in text
    assert "wlan2-live-%Y%m%d-%H%M%S.pcap" in text
