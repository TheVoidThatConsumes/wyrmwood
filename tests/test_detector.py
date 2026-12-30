from __future__ import annotations

import json

import pytest
from scapy.all import Dot11, Dot11AssoReq, Dot11Auth, Dot11Beacon, Dot11Deauth, Dot11Disas, Dot11Elt, Dot11ProbeReq, Dot11ProbeResp, Ether, IP, RadioTap

from wyrm.config import DetectionConfig
from wyrm_ids.detector import detect_packets

AP = "bb:bb:bb:bb:bb:bb"
STA = "aa:aa:aa:aa:aa:aa"
DST = "cc:cc:cc:cc:cc:cc"
EVIL = "dd:dd:dd:dd:dd:dd"


def deauth(
    src: str = STA,
    bssid: str = AP,
    dst: str = DST,
    ts: float = 1000.0,
    seq: int | None = None,
):
    fields = dict(type=0, subtype=12, addr1=dst, addr2=src, addr3=bssid)
    if seq is not None:
        fields["SC"] = seq << 4
    pkt = RadioTap() / Dot11(**fields) / Dot11Deauth(reason=7)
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


def beacon(
    ssid: str,
    src: str = AP,
    bssid: str | None = None,
    ts: float = 1000.0,
    seq: int | None = None,
):
    bssid = bssid or src
    fields = dict(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=src, addr3=bssid)
    if seq is not None:
        fields["SC"] = seq << 4
    pkt = (
        RadioTap()
        / Dot11(**fields)
        / Dot11Beacon()
        / Dot11Elt(ID=0, info=ssid.encode())
    )
    pkt.time = ts
    return pkt


def forged_deauths(packets, cfg) -> list:
    return [a for a in detect_packets(packets, cfg) if a.type == "FORGED_DEAUTH"]


def test_forged_deauth_sequence_is_detected():
    cfg = DetectionConfig(detect_forged_deauth=True)
    packets = [
        beacon(ssid="home", ts=1000.0, seq=500),
        deauth(src=AP, bssid=AP, ts=1000.5, seq=120),
    ]
    forged = forged_deauths(packets, cfg)
    assert len(forged) == 1
    assert forged[0].bssid == AP
    assert forged[0].severity == "medium"


def test_real_deauth_sequence_is_not_flagged():
    cfg = DetectionConfig(detect_forged_deauth=True)
    packets = [
        beacon(ssid="home", ts=1000.0, seq=500),
        deauth(src=AP, bssid=AP, ts=1000.5, seq=501),
    ]
    assert forged_deauths(packets, cfg) == []


def test_forged_deauth_retransmission_is_not_flagged():
    cfg = DetectionConfig(detect_forged_deauth=True)
    packets = [
        beacon(ssid="home", ts=1000.0, seq=500),
        deauth(src=AP, bssid=AP, ts=1000.5, seq=500),
        deauth(src=AP, bssid=AP, ts=1000.6, seq=500),
    ]
    assert forged_deauths(packets, cfg) == []


def test_forged_deauth_sequence_wrap_is_not_flagged():
    cfg = DetectionConfig(detect_forged_deauth=True)
    packets = [
        beacon(ssid="home", ts=1000.0, seq=4090),
        deauth(src=AP, bssid=AP, ts=1000.5, seq=8),
    ]
    assert forged_deauths(packets, cfg) == []


def test_forged_deauth_is_opt_in():
    packets = [
        beacon(ssid="home", ts=1000.0, seq=500),
        deauth(src=AP, bssid=AP, ts=1000.5, seq=120),
    ]
    assert forged_deauths(packets, DetectionConfig()) == []


def cts(dst: str = DST, ts: float = 1000.0, duration: int = 1000):
    pkt = RadioTap() / Dot11(type=1, subtype=12, addr1=dst, ID=duration)
    pkt.time = ts
    return pkt


def rts(src: str = AP, dst: str = DST, ts: float = 1000.0, duration: int = 32767):
    pkt = RadioTap() / Dot11(type=1, subtype=11, addr1=dst, addr2=src, ID=duration)
    pkt.time = ts
    return pkt


def rf_dos_alerts(packets, cfg) -> list:
    return [a for a in detect_packets(packets, cfg) if a.type == "RF_DOS"]


def test_rf_dos_cts_flood_fires():
    cfg = DetectionConfig(detect_rf_dos=True, rf_dos_threshold=5)
    alerts = rf_dos_alerts([cts(ts=1000 + i * 0.1) for i in range(5)], cfg)
    assert len(alerts) == 1
    assert "CTS flood" in alerts[0].evidence


def test_rf_dos_is_opt_in():
    packets = [cts(ts=1000 + i * 0.1) for i in range(50)]
    assert rf_dos_alerts(packets, DetectionConfig()) == []


def test_rf_dos_nav_abuse_fires():
    cfg = DetectionConfig(
        detect_rf_dos=True, rf_dos_threshold=10_000, nav_abuse_threshold=3
    )
    alerts = rf_dos_alerts([rts(ts=1000 + i * 0.1) for i in range(3)], cfg)
    assert len(alerts) == 1
    assert "NAV abuse" in alerts[0].evidence


def test_evil_twin_adjacent_allowlisted_bssid_is_suppressed():
    # A dual-band router: allowlist holds one band, the other band is the
    # adjacent BSSID (same NIC, last octet off by one).
    cfg = DetectionConfig(
        rogue_ssid_allowlist=["home"],
        rogue_ap_allowlist=["bb:bb:bb:bb:bb:b0"],
    )
    alerts = detect_packets([beacon(ssid="home", src="bb:bb:bb:bb:bb:b1")], cfg)
    assert not [a for a in alerts if a.type == "EVIL_TWIN"]


def test_evil_twin_non_adjacent_bssid_still_alerts():
    cfg = DetectionConfig(
        rogue_ssid_allowlist=["home"],
        rogue_ap_allowlist=["bb:bb:bb:bb:bb:b0"],
    )
    alerts = detect_packets([beacon(ssid="home", src=EVIL)], cfg)
    assert [a for a in alerts if a.type == "EVIL_TWIN"]


def test_evil_twin_adjacency_span_zero_disables_suppression():
    cfg = DetectionConfig(
        rogue_ssid_allowlist=["home"],
        rogue_ap_allowlist=["bb:bb:bb:bb:bb:b0"],
        evil_twin_adjacent_octet_span=0,
    )
    alerts = detect_packets([beacon(ssid="home", src="bb:bb:bb:bb:bb:b1")], cfg)
    assert [a for a in alerts if a.type == "EVIL_TWIN"]


def test_learn_authorized_aps_collects_beaconed_pairs(tmp_path):
    from scapy.all import wrpcap

    from wyrm_ids.detector import learn_authorized_aps

    path = tmp_path / "train.pcap"
    wrpcap(
        str(path),
        [
            beacon(ssid="home", src=AP, ts=1.0),
            beacon(ssid="guest", src=EVIL, ts=2.0),
            beacon(ssid="", src=AP, ts=3.0),  # hidden SSID: no allowlist value
            deauth(ts=4.0),  # not a beacon
        ],
    )
    learned = learn_authorized_aps(str(path))
    assert learned["rogue_ssid_allowlist"] == ["guest", "home"]
    assert learned["rogue_ap_allowlist"] == sorted([AP, EVIL])


def test_client_deauth_does_not_update_the_ap_sequence():
    cfg = DetectionConfig(detect_forged_deauth=True)
    packets = [
        beacon(ssid="home", ts=1000.0, seq=500),
        # A client-sent deauth carries the client's counter, not the AP's; it
        # must neither alert nor disturb the AP's tracked sequence.
        deauth(src=STA, bssid=AP, ts=1000.5, seq=7),
        deauth(src=AP, bssid=AP, ts=1000.6, seq=501),
    ]
    assert forged_deauths(packets, cfg) == []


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
    assert floods[0].count == 5  # whole burst in the window, not just threshold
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
    assert floods[0].count == 5  # total across the burst window


def test_deauth_flood_reports_total_and_duration():
    cfg = DetectionConfig(window_seconds=10, deauth_threshold=5)
    packets = [deauth(ts=1000 + i * 0.1) for i in range(15)]  # 1.4 s burst
    floods = [a for a in detect_packets(packets, cfg) if a.type == "DEAUTH_FLOOD"]
    assert len(floods) == 1
    assert floods[0].count == 15
    assert floods[0].first_seen != floods[0].last_seen
    from datetime import datetime

    first = datetime.fromisoformat(floods[0].first_seen.replace("Z", "+00:00"))
    last = datetime.fromisoformat(floods[0].last_seen.replace("Z", "+00:00"))
    assert (last - first).total_seconds() == pytest.approx(1.4, abs=1e-3)


def test_deauth_flood_window_closes_during_streaming():
    from wyrm_ids.detector import Detector

    cfg = DetectionConfig(window_seconds=10, deauth_threshold=3)
    detector = Detector(cfg)
    alerts = []
    for i in range(4):
        alerts.extend(detector.feed(deauth(ts=1000 + i * 0.1), i + 1))
    assert not any(a.type == "DEAUTH_FLOOD" for a in alerts)
    # A later frame closes the window and releases the full burst summary.
    alerts.extend(detector.feed(beacon("late", ts=1015), 5))
    floods = [a for a in alerts if a.type == "DEAUTH_FLOOD"]
    assert len(floods) == 1
    assert floods[0].count == 4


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


def test_emit_single_is_rate_limited_per_window():
    """Audit W-10: a sub-threshold burst must not emit one alert per frame."""
    cfg = DetectionConfig(
        window_seconds=10,
        deauth_threshold=10,
        deauth_slow_threshold=100,
        emit_single=True,
    )
    packets = [deauth(ts=1000 + i) for i in range(5)]
    singles = [a for a in detect_packets(packets, cfg) if a.type == "DEAUTH"]
    assert len(singles) == 1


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


def test_rogue_aps_collapse_to_one_alert_per_window():
    import json

    cfg = DetectionConfig(window_seconds=10, rogue_ap_allowlist=[AP])
    packets = []
    for idx, bssid in enumerate(
        ("cc:00:00:00:00:01", "cc:00:00:00:00:02", "cc:00:00:00:00:03")
    ):
        for beacon_idx in range(3):
            packets.append(
                beacon(
                    f"Rogue{idx}",
                    src=bssid,
                    bssid=bssid,
                    ts=1000 + idx * 0.1 + beacon_idx * 0.01,
                )
            )
    alerts = [a for a in detect_packets(packets, cfg) if a.type == "ROGUE_AP"]
    assert len(alerts) == 1
    assert alerts[0].bssid is None
    assert alerts[0].count == 9
    evidence = json.loads(alerts[0].evidence)
    assert evidence["distinct_bssids"] == 3
    assert {row["bssid"] for row in evidence["rogue_bssids"]} == {
        "cc:00:00:00:00:01",
        "cc:00:00:00:00:02",
        "cc:00:00:00:00:03",
    }


def test_rogue_ap_emits_new_window_after_deadline():
    cfg = DetectionConfig(window_seconds=10, rogue_ap_allowlist=[AP])
    packets = [
        beacon("Rogue", src="cc:00:00:00:00:01", bssid="cc:00:00:00:00:01", ts=1000),
        beacon("Rogue", src="cc:00:00:00:00:01", bssid="cc:00:00:00:00:01", ts=1020),
    ]
    alerts = [a for a in detect_packets(packets, cfg) if a.type == "ROGUE_AP"]
    assert len(alerts) == 2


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
    pkt.FCfield = 0x40 if protected else 0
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


def _rsn_info(mfpc: bool = True) -> bytes:
    return (
        bytes([1, 0])  # version
        + bytes([0, 0x0F, 0xAC, 4])  # group cipher: CCMP
        + bytes([1, 0])  # pairwise count
        + bytes([0, 0x0F, 0xAC, 4])  # pairwise cipher: CCMP
        + bytes([1, 0])  # AKM count
        + bytes([0, 0x0F, 0xAC, 2])  # AKM: PSK
        + bytes([0x80 if mfpc else 0x00, 0])  # RSN capabilities
    )


def beacon_ext(
    ssid,
    *,
    src=AP,
    bssid=None,
    ts=1000.0,
    rsn=None,
    freq=None,
):
    bssid = bssid or src
    layers = [
        Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=src, addr3=bssid),
        Dot11Beacon(),
        Dot11Elt(ID=0, info=ssid.encode()),
    ]
    if rsn is not None:
        layers.append(Dot11Elt(ID=48, info=rsn))
    pkt = RadioTap(present="Channel") if freq else RadioTap()
    for layer in layers:
        pkt = pkt / layer
    if freq is not None:
        pkt[RadioTap].ChannelFrequency = freq
    pkt.time = ts
    return pkt


def probe_response(ssid, *, src=AP, bssid=None, ts=1000.0):
    bssid = bssid or src
    pkt = (
        RadioTap()
        / Dot11(
            type=0, subtype=5, addr1=STA, addr2=src, addr3=bssid
        )
        / Dot11ProbeResp()
        / Dot11Elt(ID=0, info=ssid.encode())
    )
    pkt.time = ts
    return pkt


def test_evil_twin_detected():
    cfg = DetectionConfig(
        rogue_ap_allowlist=[AP], rogue_ssid_allowlist=["HomeNet"]
    )
    alerts = detect_packets(
        [beacon_ext("HomeNet", src=EVIL, ts=1000)], cfg
    )
    evil = [a for a in alerts if a.type == "EVIL_TWIN"]
    assert len(evil) == 1
    assert evil[0].ssid == "HomeNet"
    assert evil[0].bssid == EVIL
    assert evil[0].severity == "high"


def test_evil_twin_detects_lookalike_ssid():
    cfg = DetectionConfig(
        rogue_ap_allowlist=[AP], rogue_ssid_allowlist=["HomeNet"]
    )
    alerts = detect_packets(
        [beacon_ext("  hOMENET ", src=EVIL, ts=1000)], cfg
    )
    evil = [a for a in alerts if a.type == "EVIL_TWIN"]
    assert len(evil) == 1
    assert evil[0].ssid == "  hOMENET "
    assert evil[0].bssid == EVIL


def test_evil_twin_detects_near_clone_ssid():
    cfg = DetectionConfig(
        rogue_ap_allowlist=[AP], rogue_ssid_allowlist=["Karim"]
    )
    alerts = detect_packets([beacon_ext(" KARIMM", src=EVIL, ts=1000)], cfg)
    evil = [a for a in alerts if a.type == "EVIL_TWIN"]
    assert len(evil) == 1
    assert evil[0].ssid == " KARIMM"
    assert "lookalike" in (evil[0].evidence or "")


def test_evil_twin_lookalike_can_be_disabled():
    cfg = DetectionConfig(
        rogue_ap_allowlist=[AP],
        rogue_ssid_allowlist=["Karim"],
        evil_twin_lookalike_distance=0,
    )
    alerts = detect_packets([beacon_ext(" KARIMM", src=EVIL, ts=1000)], cfg)
    assert not any(a.type == "EVIL_TWIN" for a in alerts)


def test_evil_twin_quiet_for_unrelated_ssid():
    cfg = DetectionConfig(
        rogue_ap_allowlist=[AP], rogue_ssid_allowlist=["Karim"]
    )
    alerts = detect_packets([beacon_ext("OfficeNet", src=EVIL, ts=1000)], cfg)
    assert not any(a.type == "EVIL_TWIN" for a in alerts)


def test_evil_twin_quiet_for_allowed_bssid():
    cfg = DetectionConfig(
        rogue_ap_allowlist=[AP], rogue_ssid_allowlist=["HomeNet"]
    )
    alerts = detect_packets([beacon_ext("HomeNet", src=AP, ts=1000)], cfg)
    assert not any(a.type == "EVIL_TWIN" for a in alerts)


def test_evil_twin_inactive_without_ssid_allowlist():
    cfg = DetectionConfig()
    alerts = detect_packets([beacon_ext("HomeNet", src=EVIL, ts=1000)], cfg)
    assert not any(a.type == "EVIL_TWIN" for a in alerts)


def test_rogue_ap_can_be_disabled():
    cfg = DetectionConfig(rogue_ap_allowlist=[AP], detect_rogue_ap=False)
    alerts = detect_packets(
        [beacon("evil", src=EVIL, bssid=EVIL, ts=1000)], cfg
    )
    assert not any(a.type == "ROGUE_AP" for a in alerts)


def test_evil_twin_can_be_disabled():
    cfg = DetectionConfig(
        rogue_ap_allowlist=[AP],
        rogue_ssid_allowlist=["HomeNet"],
        detect_evil_twin=False,
    )
    alerts = detect_packets([beacon_ext("HomeNet", src=EVIL, ts=1000)], cfg)
    assert not any(a.type == "EVIL_TWIN" for a in alerts)
    assert any(a.type == "ROGUE_AP" for a in alerts)


def test_evil_twin_works_with_rogue_ap_disabled():
    cfg = DetectionConfig(
        rogue_ap_allowlist=[AP],
        rogue_ssid_allowlist=["HomeNet"],
        detect_rogue_ap=False,
    )
    alerts = detect_packets([beacon_ext("HomeNet", src=EVIL, ts=1000)], cfg)
    assert any(a.type == "EVIL_TWIN" for a in alerts)
    assert not any(a.type == "ROGUE_AP" for a in alerts)


def test_pmf_downgrade():
    cfg = DetectionConfig(detect_pmf_downgrade=True)
    packets = [
        beacon_ext("HomeNet", rsn=_rsn_info(True), ts=1000),
        beacon_ext("HomeNet", rsn=_rsn_info(False), ts=1001),
    ]
    alerts = detect_packets(packets, cfg)
    downgrades = [a for a in alerts if a.type == "PMF_DOWNGRADE"]
    assert len(downgrades) == 1
    assert downgrades[0].bssid == AP
    assert downgrades[0].ssid == "HomeNet"


def test_pmf_consistent_is_quiet():
    cfg = DetectionConfig(detect_pmf_downgrade=True)
    packets = [
        beacon_ext("HomeNet", rsn=_rsn_info(True), ts=1000 + i) for i in range(2)
    ]
    alerts = detect_packets(packets, cfg)
    assert not any(a.type == "PMF_DOWNGRADE" for a in alerts)


def test_pmf_downgrade_inactive_by_default():
    cfg = DetectionConfig()
    packets = [
        beacon_ext("HomeNet", rsn=_rsn_info(True), ts=1000),
        beacon_ext("HomeNet", rsn=_rsn_info(False), ts=1001),
    ]
    alerts = detect_packets(packets, cfg)
    assert not any(a.type == "PMF_DOWNGRADE" for a in alerts)


def test_karma_probe_response_for_unbeaconed_ssid():
    cfg = DetectionConfig(detect_karma=True)
    alerts = detect_packets([probe_response("FreeWifi", ts=1000)], cfg)
    karma = [a for a in alerts if a.type == "KARMA_ACTIVITY"]
    assert len(karma) == 1
    assert karma[0].ssid == "FreeWifi"


def test_karma_quiet_after_beacon():
    cfg = DetectionConfig(detect_karma=True)
    packets = [
        beacon_ext("FreeWifi", src=AP, ts=1000),
        probe_response("FreeWifi", src=AP, ts=1001),
    ]
    alerts = detect_packets(packets, cfg)
    assert not any(a.type == "KARMA_ACTIVITY" for a in alerts)


def test_karma_inactive_by_default():
    cfg = DetectionConfig()
    alerts = detect_packets([probe_response("FreeWifi", ts=1000)], cfg)
    assert not any(a.type == "KARMA_ACTIVITY" for a in alerts)


def test_malformed_long_ssid():
    cfg = DetectionConfig(detect_malformed_ie=True)
    alerts = detect_packets([beacon_ext("x" * 33, ts=1000)], cfg)
    malformed = [a for a in alerts if a.type == "MALFORMED_IE"]
    assert len(malformed) == 1
    assert malformed[0].bssid == AP


def test_multichannel_bssid():
    cfg = DetectionConfig(detect_multichannel=True)
    packets = [
        beacon_ext("HomeNet", freq=2412, ts=1000),  # channel 1
        beacon_ext("HomeNet", freq=2437, ts=1001),  # channel 6
    ]
    alerts = detect_packets(packets, cfg)
    multi = [a for a in alerts if a.type == "MULTICHANNEL_BSSID"]
    assert len(multi) == 1
    assert multi[0].bssid == AP


def test_multichannel_quiet_on_single_channel():
    cfg = DetectionConfig(detect_multichannel=True)
    packets = [
        beacon_ext("HomeNet", freq=2412, ts=1000 + i) for i in range(2)
    ]
    alerts = detect_packets(packets, cfg)
    assert not any(a.type == "MULTICHANNEL_BSSID" for a in alerts)


def test_multichannel_inactive_by_default():
    cfg = DetectionConfig()
    packets = [
        beacon_ext("HomeNet", freq=2412, ts=1000),
        beacon_ext("HomeNet", freq=2437, ts=1001),
    ]
    alerts = detect_packets(packets, cfg)
    assert not any(a.type == "MULTICHANNEL_BSSID" for a in alerts)


def probe_multi(src, ssids, ts=1000.0, wps=False):
    layers = [
        Dot11(type=0, subtype=4, addr1="ff:ff:ff:ff:ff:ff", addr2=src, addr3="00:00:00:00:00:00"),
    ]
    for ssid in ssids:
        layers.append(Dot11Elt(ID=0, info=ssid.encode()))
    if wps:
        layers.append(Dot11Elt(ID=221, info=b"\x00\x50\xf2\x04\x10\x10\x00\x01\x10"))
    pkt = RadioTap()
    for layer in layers:
        pkt = pkt / layer
    pkt.time = ts
    return pkt


def assoc_wps(src=STA, bssid=AP, ts=1000.0, wps=True):
    layers = [
        Dot11(type=0, subtype=0, addr1=bssid, addr2=src, addr3=bssid),
        Dot11AssoReq(cap=0x431, listen_interval=1),
        Dot11Elt(ID=0, info=b"HomeNet"),
    ]
    if wps:
        layers.append(Dot11Elt(ID=221, info=b"\x00\x50\xf2\x04\x10\x10\x00\x01\x10"))
    pkt = RadioTap()
    for layer in layers:
        pkt = pkt / layer
    pkt.time = ts
    return pkt


def csa_beacon(ssid="HomeNet", src=AP, ts=1000.0):
    pkt = (
        RadioTap()
        / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=src, addr3=src)
        / Dot11Beacon()
        / Dot11Elt(ID=0, info=ssid.encode())
        / Dot11Elt(ID=37, info=b"\x01\x0b\x00")
    )
    pkt.time = ts
    return pkt


def test_wps_brute_from_assoc_storm():
    cfg = DetectionConfig(window_seconds=10, detect_wps=True, wps_threshold=3)
    packets = [assoc_wps(ts=1000 + i * 0.2) for i in range(3)]
    alerts = detect_packets(packets, cfg)
    wps = [a for a in alerts if a.type == "WPS_BRUTE"]
    assert len(wps) == 1
    assert wps[0].src_mac == STA


def test_wps_inactive_by_default():
    cfg = DetectionConfig(window_seconds=10)
    packets = [assoc_wps(ts=1000 + i * 0.2) for i in range(3)]
    alerts = detect_packets(packets, cfg)
    assert not any(a.type == "WPS_BRUTE" for a in alerts)


def test_wps_brute_from_probe_storm():
    cfg = DetectionConfig(window_seconds=10, detect_wps=True, wps_threshold=3)
    packets = [probe_multi(STA, ["X"], ts=1000 + i * 0.2, wps=True) for i in range(3)]
    alerts = detect_packets(packets, cfg)
    assert any(a.type == "WPS_BRUTE" for a in alerts)


def test_wps_auth_storm_reports_wps_with_source_not_just_auth_flood():
    def auth_wps(src=STA, bssid=AP, ts=1000.0):
        pkt = (
            RadioTap()
            / Dot11(type=0, subtype=11, addr1=bssid, addr2=src, addr3=bssid)
            / Dot11Auth(algo=0, seqnum=1, status=0)
            / Dot11Elt(ID=221, info=b"\x00\x50\xf2\x04\x10\x10\x00\x01\x10")
        )
        pkt.time = ts
        return pkt

    cfg = DetectionConfig(
        window_seconds=10, detect_wps=True, wps_threshold=3, auth_threshold=100
    )
    packets = [auth_wps(ts=1000 + i * 0.2) for i in range(3)]
    alerts = detect_packets(packets, cfg)
    wps = [a for a in alerts if a.type == "WPS_BRUTE"]
    assert len(wps) == 1
    assert wps[0].src_mac == STA
    assert not any(a.type == "AUTH_FLOOD" for a in alerts)


def test_csa_alert():
    cfg = DetectionConfig(detect_csa=True)
    alerts = detect_packets([csa_beacon(ts=1000)], cfg)
    csa = [a for a in alerts if a.type == "CHANNEL_SWITCH_ANNOUNCEMENT"]
    assert len(csa) == 1
    assert csa[0].bssid == AP


def test_csa_inactive_by_default():
    cfg = DetectionConfig()
    alerts = detect_packets([csa_beacon(ts=1000)], cfg)
    assert not any(a.type == "CHANNEL_SWITCH_ANNOUNCEMENT" for a in alerts)


def test_mac_rotation_grouped_by_multi_ssid_probe():
    cfg = DetectionConfig(
        window_seconds=10, detect_mac_rotation=True, mac_rotation_threshold=3
    )
    ssids = ["HomeNet", "FreeWifi"]
    packets = [
        probe_multi(f"66:00:00:00:00:{i:02x}", ssids, ts=1000 + i) for i in range(3)
    ]
    alerts = detect_packets(packets, cfg)
    rotation = [a for a in alerts if a.type == "MAC_ROTATION"]
    assert len(rotation) == 1
    assert rotation[0].count == 3
    assert rotation[0].ssid == "FreeWifi,HomeNet"


def test_mac_rotation_single_ssid_probe_is_quiet():
    cfg = DetectionConfig(
        window_seconds=10, detect_mac_rotation=True, mac_rotation_threshold=3
    )
    packets = [
        probe_multi(f"66:00:00:00:00:{i:02x}", ["Popular"], ts=1000 + i)
        for i in range(3)
    ]
    alerts = detect_packets(packets, cfg)
    assert not any(a.type == "MAC_ROTATION" for a in alerts)


def test_mac_rotation_inactive_by_default():
    cfg = DetectionConfig(window_seconds=10)
    packets = [
        probe_multi(f"66:00:00:00:00:{i:02x}", ["A", "B"], ts=1000 + i) for i in range(3)
    ]
    alerts = detect_packets(packets, cfg)
    assert not any(a.type == "MAC_ROTATION" for a in alerts)


def beacon_sig(ssid="HomeNet", src=AP, ts=1000.0, signal=None, rsn=None):
    layers = [
        Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=src, addr3=src),
        Dot11Beacon(),
        Dot11Elt(ID=0, info=ssid.encode()),
    ]
    if rsn is not None:
        layers.append(Dot11Elt(ID=48, info=rsn))
    pkt = RadioTap(present="dBm_AntSignal") if signal is not None else RadioTap()
    for layer in layers:
        pkt = pkt / layer
    if signal is not None:
        pkt[RadioTap].dBm_AntSignal = signal
    pkt.time = ts
    return pkt


def _feed(cfg, packets, known=None):
    from wyrm_ids.detector import Detector

    detector = Detector(cfg, known_devices=known)
    alerts = []
    for frame_no, pkt in enumerate(packets, 1):
        alerts.extend(detector.feed(pkt, frame_no))
    return alerts


def test_fingerprint_change_with_known_device():
    cfg = DetectionConfig(detect_fingerprint_change=True)
    known = {AP: {"beacon_fingerprint": "v2:previous-fingerprint"}}
    alerts = _feed(cfg, [beacon_sig(rsn=_rsn_info(True), ts=1000)], known=known)
    changes = [a for a in alerts if a.type == "FINGERPRINT_CHANGE"]
    assert len(changes) == 1
    assert changes[0].bssid == AP


def test_fingerprint_unchanged_is_quiet():
    from wyrm_ids.detector import _beacon_fingerprint

    cfg = DetectionConfig(detect_fingerprint_change=True)
    pkt = beacon_sig(rsn=_rsn_info(True), ts=1000)
    known = {AP: {"beacon_fingerprint": _beacon_fingerprint(pkt, cfg.fingerprint_ie_ids)}}
    alerts = _feed(cfg, [pkt], known=known)
    assert not any(a.type == "FINGERPRINT_CHANGE" for a in alerts)


def test_fingerprint_scheme_upgrade_is_quiet():
    """Old-scheme stored fingerprints rebuild state without alerting."""
    cfg = DetectionConfig(detect_fingerprint_change=True)
    known = {AP: {"beacon_fingerprint": "deadbeef"}}  # no v2: prefix
    alerts = _feed(cfg, [beacon_sig(rsn=_rsn_info(True), ts=1000)], known=known)
    assert not any(a.type == "FINGERPRINT_CHANGE" for a in alerts)


def test_fingerprint_covers_full_ie_values():
    from wyrm_ids.detector import _beacon_fingerprint

    cfg = DetectionConfig(fingerprint_ie_ids=[221])

    def pkt_with_vendor_ie(tail: bytes):
        info = b"\x00\x50\xf2\x04" + b"\x00" * 60 + tail
        return beacon_sig(ts=1000) / Dot11Elt(ID=221, info=info)

    a = _beacon_fingerprint(pkt_with_vendor_ie(b"\x01"), cfg.fingerprint_ie_ids)
    b = _beacon_fingerprint(pkt_with_vendor_ie(b"\x02"), cfg.fingerprint_ie_ids)
    assert a != b


def test_vendor_mismatch_detected(monkeypatch):
    from wyrm_ids import oui as oui_module
    monkeypatch.setattr(oui_module, "DEFAULT_OUI_PATHS", ())
    cfg = DetectionConfig(
        rogue_ssid_allowlist=["HomeNet"],
        rogue_ap_allowlist=[],
        detect_vendor_mismatch=True,
        allowed_vendors=["Cisco"],
    )
    # OUI 00:13:37 = Hak5
    alerts = detect_packets(
        [beacon_ext("HomeNet", src="00:13:37:00:00:01", ts=1000)], cfg
    )
    mismatch = [a for a in alerts if a.type == "VENDOR_MISMATCH"]
    assert len(mismatch) == 1
    assert mismatch[0].vendor == "Hak5"
    assert mismatch[0].ssid == "HomeNet"


def test_vendor_mismatch_quiet_when_allowed(monkeypatch):
    from wyrm_ids import oui as oui_module
    monkeypatch.setattr(oui_module, "DEFAULT_OUI_PATHS", ())
    cfg = DetectionConfig(
        rogue_ssid_allowlist=["HomeNet"],
        detect_vendor_mismatch=True,
        allowed_vendors=["Hak5"],
    )
    alerts = detect_packets(
        [beacon_ext("HomeNet", src="00:13:37:00:00:01", ts=1000)], cfg
    )
    assert not any(a.type == "VENDOR_MISMATCH" for a in alerts)


def test_vendor_mismatch_inactive_by_default():
    cfg = DetectionConfig(rogue_ssid_allowlist=["HomeNet"])
    alerts = detect_packets(
        [beacon_ext("HomeNet", src="00:13:37:00:00:01", ts=1000)], cfg
    )
    assert not any(a.type == "VENDOR_MISMATCH" for a in alerts)


def test_security_downgrade_rsn_to_open():
    cfg = DetectionConfig(detect_security_downgrade=True)
    known = {AP: {"rsn_digest": "previous-rsn-digest"}}
    alerts = _feed(cfg, [beacon_sig(ts=1000)], known=known)  # no RSN IE
    downgrades = [a for a in alerts if a.type == "SECURITY_DOWNGRADE"]
    assert len(downgrades) == 1
    assert downgrades[0].bssid == AP


def test_security_rsn_present_is_quiet():
    cfg = DetectionConfig(detect_security_downgrade=True)
    known = {AP: {"rsn_digest": "previous-rsn-digest"}}
    alerts = _feed(cfg, [beacon_sig(rsn=_rsn_info(True), ts=1000)], known=known)
    assert not any(a.type == "SECURITY_DOWNGRADE" for a in alerts)


def test_signal_deviation_alert():
    cfg = DetectionConfig(
        detect_signal_deviation=True, signal_deviation_db=20
    )
    packets = [
        beacon_sig(signal=-40, ts=1000 + i) for i in range(3)
    ] + [beacon_sig(signal=-85, ts=1003)]
    alerts = _feed(cfg, packets)
    deviations = [a for a in alerts if a.type == "SIGNAL_DEVIATION"]
    assert len(deviations) == 1
    assert deviations[0].bssid == AP


def test_signal_stable_is_quiet():
    cfg = DetectionConfig(
        detect_signal_deviation=True, signal_deviation_db=20
    )
    packets = [beacon_sig(signal=-40, ts=1000 + i) for i in range(4)]
    alerts = _feed(cfg, packets)
    assert not any(a.type == "SIGNAL_DEVIATION" for a in alerts)


def test_layer4_detections_inactive_by_default():
    cfg = DetectionConfig()
    known = {AP: {"beacon_fingerprint": "x", "rsn_digest": "y"}}
    packets = [beacon_sig(signal=-85, ts=1000)]
    alerts = _feed(cfg, packets, known=known)
    assert not any(
        a.type in {"FINGERPRINT_CHANGE", "SIGNAL_DEVIATION", "SECURITY_DOWNGRADE"}
        for a in alerts
    )


def test_kick_loop_detected():
    cfg = DetectionConfig(
        window_seconds=10, detect_kick_loop=True, kick_loop_threshold=3
    )
    packets = []
    ts = 1000.0
    for i in range(3):
        # client associates with AP, then gets deauthed; repeat
        packets.append(
            Dot11(type=0, subtype=0, addr1=AP, addr2=STA, addr3=AP)
        )
        packets[-1].time = ts + i * 1.0
        packets.append(
            Dot11(type=0, subtype=12, addr1=STA, addr2=AP, addr3=AP)
        )
        packets[-1].time = ts + i * 1.0 + 0.2
    alerts = detect_packets(packets, cfg)
    loops = [a for a in alerts if a.type == "CLIENT_KICK_LOOP"]
    assert len(loops) == 1
    assert loops[0].src_mac == STA
    assert loops[0].severity == "high"


def test_kick_loop_below_threshold_quiet():
    cfg = DetectionConfig(
        window_seconds=10, detect_kick_loop=True, kick_loop_threshold=3
    )
    packets = [
        Dot11(type=0, subtype=0, addr1=AP, addr2=STA, addr3=AP),
        Dot11(type=0, subtype=12, addr1=STA, addr2=AP, addr3=AP),
    ]
    for pkt, ts in zip(packets, (1000.0, 1000.2)):
        pkt.time = ts
    alerts = detect_packets(packets, cfg)
    assert not any(a.type == "CLIENT_KICK_LOOP" for a in alerts)


def test_kick_loop_inactive_by_default():
    cfg = DetectionConfig(window_seconds=10)
    packets = []
    ts = 1000.0
    for i in range(3):
        packets.append(Dot11(type=0, subtype=0, addr1=AP, addr2=STA, addr3=AP))
        packets[-1].time = ts + i
        packets.append(Dot11(type=0, subtype=12, addr1=STA, addr2=AP, addr3=AP))
        packets[-1].time = ts + i + 0.2
    alerts = detect_packets(packets, cfg)
    assert not any(a.type == "CLIENT_KICK_LOOP" for a in alerts)


def test_device_summary_enriches_client_only_vendor(tmp_path):
    from wyrm_ids.detector import Detector
    from wyrm.config import DetectionConfig

    oui = tmp_path / "oui.txt"
    oui.write_text("00-0C-E7   (hex)\t\tMediaTek Inc\n")
    detector = Detector(DetectionConfig(oui_file=str(oui)))
    mac = "00:0c:e7:72:17:e5"
    detector._dev_counters[mac]["frames"] = 1
    entry = detector.device_summary()[mac]
    assert entry["kind"] == "device"
    assert entry["vendor"] == "MediaTek Inc"


def test_slow_deauth_is_surfaced_at_low_severity():
    cfg = DetectionConfig(
        window_seconds=10,
        deauth_threshold=100,
        deauth_slow_threshold=5,
        emit_single=False,
    )
    packets = [deauth(ts=1000 + i * 10) for i in range(5)]
    alerts = [a for a in detect_packets(packets, cfg) if a.type == "DEAUTH"]
    assert alerts
    assert alerts[0].severity == "low"
    assert alerts[0].bssid == AP


def test_random_bssid_beacon_flood_is_detected():
    cfg = DetectionConfig(
        window_seconds=10,
        beacon_threshold=1000,
        beacon_bssid_threshold=20,
    )
    packets = []
    for i in range(20):
        src = f"66:00:00:00:01:{i:02x}"
        packets.append(
            beacon(f"fake-{i}", src=src, bssid=src, ts=1000 + i * 0.1)
        )
    alerts = [a for a in detect_packets(packets, cfg) if a.type == "BEACON_FLOOD"]
    assert alerts
    assert alerts[0].bssid is None
    assert alerts[0].count >= 20


def test_random_source_auth_flood_is_aggregated():
    cfg = DetectionConfig(window_seconds=10, auth_threshold=20)
    packets = []
    for i in range(30):
        src = f"66:00:00:00:02:{i:02x}"
        pkt = (
            RadioTap()
            / Dot11(type=0, subtype=11, addr1=AP, addr2=src, addr3=AP)
            / Dot11Auth()
        )
        pkt.time = 1000 + i * 0.1
        packets.append(pkt)
    alerts = [a for a in detect_packets(packets, cfg) if a.type == "AUTH_FLOOD"]
    assert alerts
    assert alerts[0].src_mac is None
    assert alerts[0].bssid == AP


def test_weird_detection_is_opt_in_and_throttled():
    from wyrm_ids.detector import detect_packets

    pkt = (
        RadioTap()
        / Dot11(type=0, subtype=8, addr1=AP, addr2=AP, addr3=AP)
        / Dot11Beacon()
        / Dot11Elt(ID=0, info=b"A" * 40)
    )
    assert not any(a.type == "WEIRD" for a in detect_packets([pkt], DetectionConfig(window_seconds=10)))
    cfg = DetectionConfig(window_seconds=10, detect_weird=True)
    first = detect_packets([pkt], cfg)
    assert [a.type for a in first].count("WEIRD") == 1
    assert "ssid-too-long" in first[0].evidence
    both = detect_packets([pkt, pkt], cfg)
    assert [a.type for a in both].count("WEIRD") == 1


def test_security_change_is_always_on_and_throttled():
    rsn_a = bytes.fromhex("0100000fac040100000fac040100000fac020000")
    rsn_b = bytes.fromhex("0100000fac040100000fac040100000fac028000")
    packets = [
        beacon_ext("Corp", bssid=AP, ts=1000, rsn=rsn_a),
        beacon_ext("Corp", bssid=AP, ts=1001, rsn=rsn_b),
        beacon_ext("Corp", bssid=AP, ts=1002, rsn=rsn_b),
    ]
    alerts = [
        a for a in detect_packets(packets, DetectionConfig(window_seconds=10))
        if a.type == "SECURITY_CHANGE"
    ]
    assert len(alerts) == 1
    assert alerts[0].bssid == AP
    assert alerts[0].ssid == "Corp"
    evidence = json.loads(alerts[0].evidence)
    assert "previous_rsn" in evidence
    assert "observed_rsn" in evidence
    assert "mfpc" in evidence["changed"]
    assert evidence["previous"]["mfpc"] is False
    assert evidence["observed"]["mfpc"] is True


def test_security_change_rebaselines_after_a_change():
    # A one-time RSN change must alert once and then adopt the new digest as
    # the baseline, not re-alert on every subsequent beacon (which is what the
    # pre-debounce baseline did and flooded the queue).
    rsn_a = bytes.fromhex("0100000fac040100000fac040100000fac020000")
    rsn_b = bytes.fromhex("0100000fac040100000fac040100000fac028000")
    packets = [beacon_ext("Corp", bssid=AP, ts=1000, rsn=rsn_a)]
    for i in range(1, 20):
        packets.append(
            beacon_ext("Corp", bssid=AP, ts=1000 + i * 20, rsn=rsn_b)
        )
    alerts = [
        a for a in detect_packets(packets, DetectionConfig(window_seconds=10))
        if a.type == "SECURITY_CHANGE"
    ]
    assert len(alerts) == 1


def test_process_pcap_keeps_alerts_before_a_truncated_record(monkeypatch):
    from wyrmtap import WirelessError
    from wyrm_ids import detector as detector_mod

    def fake_frames(path, **kwargs):
        yield object()
        raise WirelessError("truncated pcap record")

    class FakeDetector:
        evidence = ""

        def feed(self, frame, frame_no):
            return ["first"]

        def finish(self):
            return ["final"]

        def save_state(self):
            pass

        def device_summary(self):
            return {}

        def bssid_activity(self):
            return {}

    monkeypatch.setattr(detector_mod, "iter_frames", fake_frames)
    result = detector_mod.process_pcap_full(
        "capture.pcap",
        detector_mod.DetectionConfig(),
        detector=FakeDetector(),
        persist_state=False,
    )
    assert result["alerts"] == ["first", "final"]
    assert result["frames"] == 1
    assert "truncated" in result["truncated"]


def test_process_pcap_still_rejects_an_unsupported_capture(monkeypatch):
    import pytest
    from wyrmtap import WirelessError
    from wyrm_ids import detector as detector_mod

    def fake_frames(path, **kwargs):
        raise WirelessError("unsupported capture format: x")
        yield  # pragma: no cover

    monkeypatch.setattr(detector_mod, "iter_frames", fake_frames)
    class FakeDetector:
        evidence = ""

    with pytest.raises(WirelessError, match="unsupported"):
        detector_mod.process_pcap_full(
            "capture.pcap",
            detector_mod.DetectionConfig(),
            detector=FakeDetector(),
            persist_state=False,
        )


def test_process_pcap_full_reports_skipped_records(monkeypatch):
    from wyrm_ids import detector as detector_mod

    def fake_frames(path, *, stats=None):
        stats["skipped"] = 2
        if False:  # pragma: no cover - generator with no frames
            yield

    class FakeDetector:
        evidence = ""

        def feed(self, frame, frame_no):
            return []

        def finish(self):
            return []

        def save_state(self):
            pass

        def device_summary(self):
            return {}

        def bssid_activity(self):
            return {}

    monkeypatch.setattr(detector_mod, "iter_frames", fake_frames)
    result = detector_mod.process_pcap_full(
        "capture.pcap",
        detector_mod.DetectionConfig(),
        detector=FakeDetector(),
        persist_state=False,
    )
    assert result["skipped"] == 2
    assert result["frames"] == 0


def test_security_change_ignores_raw_padding_only():
    rsn_a = bytes.fromhex("0100000fac040100000fac040100000fac020000")
    rsn_padded = rsn_a + b"\x00\x00"
    packets = [
        beacon_ext("Corp", bssid=AP, ts=1000, rsn=rsn_a),
        beacon_ext("Corp", bssid=AP, ts=1001, rsn=rsn_padded),
        beacon_ext("Corp", bssid=AP, ts=1002, rsn=rsn_padded),
    ]
    alerts = [
        a for a in detect_packets(packets, DetectionConfig(window_seconds=10))
        if a.type == "SECURITY_CHANGE"
    ]
    assert alerts == []
