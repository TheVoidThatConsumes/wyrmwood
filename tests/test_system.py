from __future__ import annotations
import pytest

import stat

from wyrm.config import Config
import wyrm_ids.system as system
from wyrm_ids.system import _parse_tcpdump_stats, _record_capture_stats, capture_cmd, capture_interfaces, expected_monitor_channel, hop_plan_for, uplink_interface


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
    assert "-C 128" in text
    assert "-B 131072" in text
    assert "wlan2-live-%Y%m%d-%H%M%S.pcap" in text


def test_uplink_interface_parses_route(monkeypatch):
    class Proc:
        returncode = 0
        stdout = "default via 192.168.1.1 dev wlan0 src 192.168.1.77\n"
        stderr = ""

    monkeypatch.setattr(system, "run", lambda *args, **kwargs: Proc())
    assert uplink_interface() == "wlan0"


def test_uplink_interface_ignores_tunnel_route_get(monkeypatch):
    calls = []

    class Proc:
        returncode = 0
        stderr = ""

        def __init__(self, stdout):
            self.stdout = stdout

    def fake_run(cmd, *args, **kwargs):
        calls.append(cmd)
        if "main" in cmd:
            return Proc("default via 192.168.1.1 dev wlan0 proto dhcp\n")
        return Proc("1.1.1.1 dev wyrmup0 table 51820 src 172.16.0.2 uid 0\n")

    monkeypatch.setattr(system, "run", fake_run)
    assert uplink_interface() == "wlan0"
    assert all("main" in c for c in calls)


def test_expected_monitor_channel_follows_uplink(monkeypatch):
    cfg = Config(interface="wlan1", channel=6)
    cfg.capture.follow_uplink = True
    monkeypatch.setattr(system, "uplink_interface", lambda: "wlan0")
    monkeypatch.setattr(
        system,
        "_iw_info",
        lambda iface: "channel 1 (2412 MHz)\n" if iface == "wlan0" else "",
    )
    assert expected_monitor_channel(cfg) == 1


def test_expected_monitor_channel_follows_5ghz(monkeypatch):
    cfg = Config(interface="wlan1", channel=6)
    cfg.capture.follow_uplink = True
    monkeypatch.setattr(system, "uplink_interface", lambda: "wlan0")
    monkeypatch.setattr(
        system,
        "_iw_info",
        lambda iface: "channel 36 (5180 MHz)\n" if iface == "wlan0" else "",
    )
    assert expected_monitor_channel(cfg) == 36


def test_hop_plan_for_global_plan():
    cfg = Config(interface="wlan1")
    cfg.capture.hop_channels = [1, 6, 11]
    assert hop_plan_for(cfg, "wlan1") == [1, 6, 11]


def test_hop_plan_for_per_interface_override():
    cfg = Config(interface="wlan1")
    cfg.capture.hop_channels = [1, 6, 11]
    cfg.capture.channel_plans = {"wlan1": [1, 11], "wlan2": [6]}
    assert hop_plan_for(cfg, "wlan1") == [1, 11]
    assert hop_plan_for(cfg, "wlan2") == [6]
    assert hop_plan_for(cfg, "wlan3") == [1, 6, 11]


def test_hop_plan_for_sentinel_empty_plan():
    """An explicit empty plan is a fixed-channel sentinel."""
    cfg = Config(interface="wlan1")
    cfg.capture.hop_channels = [1, 6, 11]
    cfg.capture.channel_plans = {"wlan1": []}
    assert hop_plan_for(cfg, "wlan1") == []


def test_parse_tcpdump_stats():
    text = (
        "listening on wlan1, link-type IEEE802_11_RADIO (802.11 plus radiotap header)\n"
        "1000 packets captured\n"
        "1200 packets received by filter\n"
        "5 packets dropped by kernel\n"
        "3 packets dropped by interface\n"
    )
    parsed = _parse_tcpdump_stats(text)
    assert parsed["received"] == 1000
    assert parsed["drops_kernel"] == 5
    assert parsed["drops_interface"] == 3


def test_parse_tcpdump_stats_empty():
    assert _parse_tcpdump_stats("") == {
        "received": None,
        "drops_kernel": None,
        "drops_interface": None,
    }


def test_record_capture_stats_accumulates_and_is_private(tmp_path):
    cfg = Config(state_dir=str(tmp_path))
    _record_capture_stats(
        cfg, "wlan1", 0, {"received": 10, "drops_kernel": 2, "drops_interface": 1},
        restarted=False,
    )
    _record_capture_stats(
        cfg, "wlan1", -15, {"received": 20, "drops_kernel": 3, "drops_interface": 0},
        restarted=True,
    )
    _record_capture_stats(
        cfg, "wlan2", 0, {"received": 5, "drops_kernel": 0, "drops_interface": 0},
        restarted=True,
    )
    import json

    data = json.loads((tmp_path / "capture-stats.json").read_text())
    wlan1 = data["wlan1"]
    assert wlan1["received_total"] == 30
    assert wlan1["drops_kernel_total"] == 5
    assert wlan1["drops_interface_total"] == 1
    assert wlan1["restarts"] == 1
    assert wlan1["last_exit_code"] == -15
    assert data["wlan2"]["restarts"] == 1
    mode = stat.S_IMODE((tmp_path / "capture-stats.json").stat().st_mode)
    assert mode & 0o077 == 0


def test_record_capture_channel_counts_successful_hops(tmp_path):
    cfg = Config(state_dir=str(tmp_path))
    _record_capture_stats(
        cfg, "wlan1", 0, {"received": 10, "drops_kernel": 0, "drops_interface": 0},
        restarted=False,
    )
    system._record_capture_channel(cfg, "wlan1", 6)
    system._record_capture_channel(cfg, "wlan1", 11, hop=True)
    system._record_capture_channel(cfg, "wlan1", 1, hop=True)

    import json

    data = json.loads((tmp_path / "capture-stats.json").read_text())
    wlan1 = data["wlan1"]
    assert wlan1["last_channel"] == 1
    assert wlan1["hops_total"] == 2
    assert wlan1["last_hop_at"]
    assert wlan1["received_total"] == 10


def test_mirror_capture_cmd():
    cfg = Config(interface="wlan1")
    cfg.mirror.enabled = True
    cfg.mirror.interface = "eth1"
    from wyrm_ids.system import mirror_capture_cmd

    cmd = mirror_capture_cmd(cfg)
    text = " ".join(cmd)
    assert "-i eth1" in text
    assert "-G 300" in text
    assert "-C 128" in text
    assert "mirror-eth1-%Y%m%d-%H%M%S.pcap" in text
    assert "IEEE802_11_RADIO" not in text


def test_mirror_status_disabled():
    cfg = Config()
    from wyrm_ids.system import mirror_status

    data = mirror_status(cfg)
    assert data["enabled"] is False


def test_mirror_config_requires_interface_when_enabled():
    cfg = Config()
    cfg.mirror.enabled = True
    with pytest.raises(ValueError, match="mirror.enabled requires mirror.interface"):
        cfg.validate()


def test_mirror_interface_must_not_be_radio_interface():
    cfg = Config(interface="wlan1")
    cfg.mirror.enabled = True
    cfg.mirror.interface = "wlan1"
    with pytest.raises(ValueError, match="radio capture interface"):
        cfg.validate()


def test_default_hop_plan_is_regulatory(monkeypatch):
    from wyrm_ids import system

    monkeypatch.setattr(system, "_regulatory_country", lambda: "US")
    assert system.default_hop_channels() == [1, 6, 11]
    monkeypatch.setattr(system, "_regulatory_country", lambda: "GB")
    assert system.default_hop_channels() == [1, 5, 9, 13]
    monkeypatch.setattr(system, "_regulatory_country", lambda: None)
    assert system.default_hop_channels() == [1, 6, 11]


def test_follow_uplink_only_replaces_the_default_hop_plan(tmp_path):
    cfg = Config(state_dir=str(tmp_path))
    cfg.capture.follow_uplink = True
    # The installer enables follow_uplink; it must not fight the default
    # hop list, nor an explicit plan.
    assert system.capture_hop_plan(cfg, "wlan1") == []
    cfg.capture.hop_channels = [1, 6, 11]
    assert system.capture_hop_plan(cfg, "wlan1") == [1, 6, 11]
    cfg.capture.channel_plans = {"wlan1": []}
    assert system.capture_hop_plan(cfg, "wlan1") == []
    cfg.capture.follow_uplink = False
    assert system.capture_hop_plan(cfg, "wlan1") == []


def test_record_capture_stats_does_not_count_deliberate_retunes(tmp_path):
    import json

    cfg = Config(state_dir=str(tmp_path))
    _record_capture_stats(
        cfg, "wlan1", -15, {"received": 1, "drops_kernel": 0, "drops_interface": 0},
        restarted=True,
    )
    path = tmp_path / "capture-stats.json"
    assert json.loads(path.read_text())["wlan1"]["restarts"] == 1
    _record_capture_stats(
        cfg, "wlan1", 0, {"received": 1, "drops_kernel": 0, "drops_interface": 0},
        restarted=True, retune=True,
    )
    assert json.loads(path.read_text())["wlan1"]["restarts"] == 0
