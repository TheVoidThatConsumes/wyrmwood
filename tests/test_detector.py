from __future__ import annotations

from scapy.all import Dot11, Dot11Beacon, Dot11Deauth, Dot11Disas, Dot11Elt, Ether, IP, RadioTap

from wyrm.config import DetectionConfig
from wyrm.detector import detect_packets

AP = "bb:bb:bb:bb:bb:bb"
STA = "aa:aa:aa:aa:aa:aa"
DST = "cc:cc:cc:cc:cc:cc"


def deauth(src: str = STA, bssid: str = AP, dst: str = DST, ts: float = 1000.0):
    pkt = (
        RadioTap()
        / Dot11(type=0, subtype=12, addr1=dst, addr2=src, addr3=bssid)
        / Dot11Deauth(reason=7)
    )
    pkt.time = ts
    return pkt


def disassoc(src: str = STA, bssid: str = AP, dst: str = DST, ts: float = 1000.0):
    pkt = (
        RadioTap()
        / Dot11(type=0, subtype=10, addr1=dst, addr2=src, addr3=bssid)
        / Dot11Disas(reason=8)
    )
    pkt.time = ts
    return pkt


def beacon(ssid: str, src: str = AP, bssid: str | None = None, ts: float = 1000.0):
    bssid = bssid or src
    pkt = (
        RadioTap()
        / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=src, addr3=bssid)
        / Dot11Beacon()
        / Dot11Elt(ID=0, info=ssid.encode())
    )
    pkt.time = ts
    return pkt


def test_deauth_flood_fires_once():
    cfg = DetectionConfig(window_seconds=10, deauth_threshold=3)
    packets = [deauth(ts=1000 + i * 0.2) for i in range(3)]
    alerts = detect_packets(packets, cfg)
    floods = [a for a in alerts if a.type == "DEAUTH_FLOOD"]
    assert len(floods) == 1
    assert floods[0].count == 3
    assert floods[0].severity == "high"
    assert floods[0].src_mac == STA
    assert floods[0].bssid == AP


def test_deauth_flood_randomized_sources_is_detected():
    """CRIT-1 regression: per-source windows miss floods with randomised MACs."""
    cfg = DetectionConfig(window_seconds=10, deauth_threshold=3)
    sources = [f"66:00:00:00:00:{i:02x}" for i in range(5)]
    packets = [
        deauth(src=sources[i], bssid=AP, ts=1000 + i * 0.2) for i in range(5)
    ]
    alerts = detect_packets(packets, cfg)
    floods = [a for a in alerts if a.type == "DEAUTH_FLOOD"]
    assert len(floods) == 1
    assert floods[0].bssid == AP
    assert floods[0].src_mac is None  # aggregate: no single source
    assert floods[0].count == 3  # fires at threshold crossing
    assert floods[0].severity == "high"


def test_randomized_sources_below_threshold_is_quiet():
    cfg = DetectionConfig(window_seconds=10, deauth_threshold=3)
    packets = [
        deauth(src=f"66:00:00:00:00:{i:02x}", ts=1000 + i) for i in range(2)
    ]
    assert detect_packets(packets, cfg) == []


def test_single_source_flood_is_not_double_reported():
    cfg = DetectionConfig(window_seconds=10, deauth_threshold=3)
    packets = [deauth(ts=1000 + i * 0.2) for i in range(4)]
    floods = [a for a in detect_packets(packets, cfg) if a.type == "DEAUTH_FLOOD"]
    assert len(floods) == 1
    assert floods[0].src_mac == STA


def test_disassoc_flood_randomized_sources_is_detected():
    cfg = DetectionConfig(window_seconds=10, disassoc_threshold=3)
    packets = [
        disassoc(src=f"66:00:00:00:00:{i:02x}", ts=1000 + i) for i in range(4)
    ]
    alerts = detect_packets(packets, cfg)
    floods = [a for a in alerts if a.type == "DISASSOC_FLOOD"]
    assert len(floods) == 1
    assert floods[0].bssid == AP
    assert floods[0].src_mac is None


def test_mixed_sources_fire_aggregate_only():
    """Two frames from one MAC + three spoofed MACs: only the aggregate fires."""
    cfg = DetectionConfig(window_seconds=10, deauth_threshold=4)
    packets = [
        deauth(src=STA, ts=1000 + i * 0.2) for i in range(2)
    ] + [
        deauth(src=f"66:00:00:00:00:{i:02x}", ts=1000.4 + i * 0.2) for i in range(3)
    ]
    floods = [a for a in detect_packets(packets, cfg) if a.type == "DEAUTH_FLOOD"]
    assert len(floods) == 1
    assert floods[0].src_mac is None
    assert floods[0].count == 4  # fires at threshold crossing


def test_deauth_below_threshold_is_quiet():
    cfg = DetectionConfig(window_seconds=10, deauth_threshold=3, emit_single=False)
    packets = [deauth(ts=1000 + i) for i in range(2)]
    assert detect_packets(packets, cfg) == []


def test_deauth_outside_window_does_not_fire():
    cfg = DetectionConfig(window_seconds=10, deauth_threshold=3)
    packets = [deauth(ts=1000), deauth(ts=1020), deauth(ts=1040)]
    assert detect_packets(packets, cfg) == []


def test_emit_single_reports_one_deauth():
    cfg = DetectionConfig(window_seconds=10, deauth_threshold=10, emit_single=True)
    alerts = detect_packets([deauth(ts=1000)], cfg)
    assert len(alerts) == 1
    assert alerts[0].type == "DEAUTH"
    assert alerts[0].severity == "low"


def test_disassoc_flood():
    cfg = DetectionConfig(window_seconds=10, disassoc_threshold=3)
    packets = [disassoc(ts=1000 + i) for i in range(3)]
    alerts = detect_packets(packets, cfg)
    assert any(a.type == "DISASSOC_FLOOD" for a in alerts)


def test_beacon_flood_counts_unique_ssids():
    cfg = DetectionConfig(window_seconds=10, beacon_threshold=3)
    packets = [
        beacon("one", ts=1000),
        beacon("two", ts=1001),
        beacon("three", ts=1002),
    ]
    alerts = detect_packets(packets, cfg)
    floods = [a for a in alerts if a.type == "BEACON_FLOOD"]
    assert len(floods) == 1
    assert floods[0].count == 3


def test_rogue_ap_allowlist():
    cfg = DetectionConfig(rogue_ap_allowlist=[AP])
    packets = [beacon("evil", src="cc:cc:cc:cc:cc:cc", bssid="cc:cc:cc:cc:cc:cc", ts=1000)]
    alerts = detect_packets(packets, cfg)
    assert any(a.type == "ROGUE_AP" and a.bssid == "cc:cc:cc:cc:cc:cc" for a in alerts)


def test_non_80211_packets_are_ignored():
    cfg = DetectionConfig(deauth_threshold=1)
    pkt = Ether() / IP(dst="192.0.2.1")
    pkt.time = 1000
    assert detect_packets([pkt], cfg) == []


def mgmt(subtype: int, ts: float = 1000.0, protected: bool = False):
    pkt = RadioTap() / Dot11(
        type=0,
        subtype=subtype,
        addr1="ff:ff:ff:ff:ff:ff",
        addr2=STA,
        addr3=AP,
    )
    pkt.FCfield.protected = 1 if protected else 0
    pkt.time = ts
    return pkt


def test_assoc_flood():
    cfg = DetectionConfig(window_seconds=10, assoc_threshold=3)
    packets = [mgmt(0, ts=1000 + i) for i in range(3)]
    alerts = detect_packets(packets, cfg)
    assert any(a.type == "ASSOC_FLOOD" for a in alerts)


def test_auth_flood():
    cfg = DetectionConfig(window_seconds=10, auth_threshold=3)
    packets = [mgmt(11, ts=1000 + i) for i in range(3)]
    alerts = detect_packets(packets, cfg)
    assert any(a.type == "AUTH_FLOOD" for a in alerts)


def test_probe_flood():
    cfg = DetectionConfig(window_seconds=10, probe_threshold=3)
    packets = [mgmt(4, ts=1000 + i) for i in range(3)]
    alerts = detect_packets(packets, cfg)
    assert any(a.type == "PROBE_FLOOD" for a in alerts)


def test_pmf_unprotected_deauth():
    cfg = DetectionConfig(window_seconds=10, require_pmf=True)
    alerts = detect_packets([mgmt(12, ts=1000, protected=False)], cfg)
    assert any(a.type == "DEAUTH_UNPROTECTED" for a in alerts)


def test_pmf_protected_deauth_is_quiet():
    cfg = DetectionConfig(window_seconds=10, require_pmf=True)
    alerts = detect_packets([mgmt(12, ts=1000, protected=True)], cfg)
    assert not any(a.type == "DEAUTH_UNPROTECTED" for a in alerts)
