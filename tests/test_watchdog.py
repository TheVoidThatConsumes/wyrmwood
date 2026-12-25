from __future__ import annotations

import json
import os
import time
from pathlib import Path

from scapy.all import Dot11, Dot11Deauth, RadioTap, wrpcap

from wyrm.config import Config
from wyrm_ids.watchdog import pcap_interface, process_once, reset_cross_radio_dedupe

AP = "bb:bb:bb:bb:bb:bb"
STA = "aa:aa:aa:aa:aa:aa"
OTHER_STA = "dd:dd:dd:dd:dd:dd"


def make_pcap(path):
    packets = []
    for i in range(3):
        pkt = (
            RadioTap()
            / Dot11(type=0, subtype=12, addr1="cc:cc:cc:cc:cc:cc", addr2=STA, addr3=AP)
            / Dot11Deauth(reason=7)
        )
        pkt.time = 1000 + i
        packets.append(pkt)
    wrpcap(str(path), packets)


def make_pcap_at(path, times, *, src=STA, ap=AP):
    packets = []
    for packet_time in times:
        pkt = (
            RadioTap()
            / Dot11(type=0, subtype=12, addr1="cc:cc:cc:cc:cc:cc", addr2=src, addr3=ap)
            / Dot11Deauth(reason=7)
        )
        pkt.time = packet_time
        packets.append(pkt)
    wrpcap(str(path), packets)


def _stamp(path, age_seconds):
    stamp = time.time() - age_seconds
    os.utime(path, (stamp, stamp))


def radio_config(tmp_path, interfaces):
    cfg = Config(
        spool_dir=str(tmp_path / "spool"),
        alert_file=str(tmp_path / "alerts.jsonl"),
        state_dir=str(tmp_path / "state"),
    )
    cfg.capture.interfaces = interfaces
    cfg.detection.deauth_threshold = 3
    cfg.detection.window_seconds = 10
    return cfg


def read_alerts(path):
    return [
        json.loads(line)
        for line in Path(path).read_text().splitlines()
        if line.strip()
    ]


def test_process_once_writes_alerts_and_marker(tmp_path):
    spool = tmp_path / "spool"
    spool.mkdir()
    pcap = spool / "live-1.pcap"
    make_pcap(pcap)

    cfg = Config(
        spool_dir=str(spool),
        alert_file=str(tmp_path / "alerts.jsonl"),
    )
    cfg.detection.deauth_threshold = 3
    cfg.detection.window_seconds = 10

    processed, alerts = process_once(cfg, force=True)
    assert processed == 1
    assert alerts == 1
    done_path = spool / "live-1.pcap.done"
    assert done_path.exists()
    done = json.loads(done_path.read_text())
    assert done["frames"] == 3

    rows = [
        json.loads(line)
        for line in (tmp_path / "alerts.jsonl").read_text().splitlines()
        if line.strip()
    ]
    assert len(rows) == 1
    assert rows[0]["type"] == "DEAUTH_FLOOD"

    # A second pass must not duplicate the alert.
    processed, alerts = process_once(cfg, force=True)
    assert processed == 0
    assert alerts == 0


def test_non_force_skips_newest_active_pcap(tmp_path):
    spool = tmp_path / "spool"
    spool.mkdir()
    old = spool / "old.pcap"
    new = spool / "new.pcap"
    make_pcap(old)
    make_pcap(new)
    now = time.time()
    os.utime(old, (now - 100, now - 100))
    os.utime(new, (now, now))

    cfg = Config(
        spool_dir=str(spool),
        alert_file=str(tmp_path / "alerts.jsonl"),
    )
    cfg.detection.deauth_threshold = 3
    cfg.capture.settle_seconds = 0

    processed, alerts = process_once(cfg, force=False)
    assert processed == 1
    assert alerts == 1
    assert (spool / "old.pcap.done").exists()
    assert not (spool / "new.pcap.done").exists()


def test_corrupt_pcap_is_quarantined_after_retries(tmp_path):
    spool = tmp_path / "spool"
    spool.mkdir()
    corrupt = spool / "broken.pcap"
    corrupt.write_bytes(b"\x00" * 512)

    cfg = Config(
        spool_dir=str(spool),
        alert_file=str(tmp_path / "alerts.jsonl"),
    )

    for _ in range(3):
        processed, alerts = process_once(cfg, force=True)
        assert processed == 0
        assert alerts == 0

    assert not corrupt.exists()
    assert (spool / "broken.pcap.bad").exists()

    # A subsequent pass must not keep hammering the quarantined file.
    processed, alerts = process_once(cfg, force=True)
    assert processed == 0


def test_pcap_interface_follows_capture_naming(tmp_path):
    cfg = Config(interface="wlan9")
    cfg.capture.interfaces = ["wlan1", "wlan2"]

    assert pcap_interface(cfg, Path("wlan2-live-20261207-120000.pcap")) == "wlan2"
    assert pcap_interface(cfg, Path("wlan7-live-20261207-120000.pcap")) == "wlan7"
    assert pcap_interface(cfg, Path("live-1.pcap")) == "wlan9"
    assert pcap_interface(cfg, Path("manual.cap")) == "wlan9"


def test_cross_radio_duplicate_suppressed_within_window(tmp_path):
    reset_cross_radio_dedupe()
    spool = tmp_path / "spool"
    spool.mkdir()
    first = spool / "wlan1-live-20261207-120000.pcap"
    second = spool / "wlan2-live-20261207-120000.pcap"
    make_pcap_at(first, [1000, 1001, 1002])
    make_pcap_at(second, [1001, 1002, 1003])
    _stamp(first, 20)
    _stamp(second, 10)

    cfg = radio_config(tmp_path, ["wlan1", "wlan2"])
    processed, alerts = process_once(cfg, force=True)

    assert (processed, alerts) == (2, 1)
    first_done = json.loads((first.with_name(first.name + ".done")).read_text())
    second_done = json.loads((second.with_name(second.name + ".done")).read_text())
    assert first_done["interface"] == "wlan1"
    assert first_done["cross_radio_deduped"] == 0
    assert second_done["interface"] == "wlan2"
    assert second_done["cross_radio_deduped"] == 1


def test_cross_radio_dedupe_survives_sequential_passes(tmp_path):
    reset_cross_radio_dedupe()
    spool = tmp_path / "spool"
    spool.mkdir()
    first = spool / "wlan1-live-20261207-120000.pcap"
    make_pcap_at(first, [1000, 1001, 1002])
    cfg = radio_config(tmp_path, ["wlan1", "wlan2"])

    assert process_once(cfg, force=True) == (1, 1)

    second = spool / "wlan2-live-20261207-120100.pcap"
    make_pcap_at(second, [1002, 1003, 1004])
    processed, alerts = process_once(cfg, force=True)

    assert (processed, alerts) == (1, 0)
    second_done = json.loads((second.with_name(second.name + ".done")).read_text())
    assert second_done["cross_radio_deduped"] == 1


def test_cross_radio_duplicate_outside_window_is_emitted(tmp_path):
    reset_cross_radio_dedupe()
    spool = tmp_path / "spool"
    spool.mkdir()
    first = spool / "wlan1-live-20261207-120000.pcap"
    second = spool / "wlan2-live-20261207-120000.pcap"
    make_pcap_at(first, [1000, 1001, 1002])
    make_pcap_at(second, [1006, 1007, 1008])
    _stamp(first, 20)
    _stamp(second, 10)

    cfg = radio_config(tmp_path, ["wlan1", "wlan2"])
    processed, alerts = process_once(cfg, force=True)

    assert processed == 2
    # The stateful detector may add a legitimate BSSID-aggregate alert when
    # the two radios' sources overlap; the cross-radio deduper must not drop
    # either file's distinct alert.
    assert alerts >= 2
    second_done = json.loads((second.with_name(second.name + ".done")).read_text())
    assert second_done["cross_radio_deduped"] == 0
    assert len(read_alerts(cfg.alert_file)) == 2


def test_same_interface_repeats_are_not_cross_radio_deduped(tmp_path):
    reset_cross_radio_dedupe()
    spool = tmp_path / "spool"
    spool.mkdir()
    first = spool / "wlan1-live-20261207-120000.pcap"
    second = spool / "wlan1-live-20261207-120100.pcap"
    make_pcap_at(first, [1000, 1001, 1002])
    make_pcap_at(second, [1001, 1002, 1003])
    _stamp(first, 20)
    _stamp(second, 10)

    cfg = radio_config(tmp_path, ["wlan1", "wlan2"])
    processed, alerts = process_once(cfg, force=True)

    assert (processed, alerts) == (2, 2)
    second_done = json.loads((second.with_name(second.name + ".done")).read_text())
    assert second_done["interface"] == "wlan1"
    assert second_done["cross_radio_deduped"] == 0


def test_cross_radio_distinct_alerts_are_not_deduped(tmp_path):
    reset_cross_radio_dedupe()
    spool = tmp_path / "spool"
    spool.mkdir()
    first = spool / "wlan1-live-20261207-120000.pcap"
    second = spool / "wlan2-live-20261207-120000.pcap"
    make_pcap_at(first, [1000, 1001, 1002])
    make_pcap_at(second, [1001, 1002, 1003], src=OTHER_STA)
    _stamp(first, 20)
    _stamp(second, 10)

    cfg = radio_config(tmp_path, ["wlan1", "wlan2"])
    processed, alerts = process_once(cfg, force=True)

    assert processed == 2
    # The stateful detector may add a legitimate BSSID-aggregate alert when
    # the two radios' sources overlap; the cross-radio deduper must not drop
    # either file's distinct alert.
    assert alerts >= 2
    second_done = json.loads((second.with_name(second.name + ".done")).read_text())
    assert second_done["cross_radio_deduped"] == 0


def test_cross_radio_dedupe_disabled_emits_every_copy(tmp_path):
    reset_cross_radio_dedupe()
    spool = tmp_path / "spool"
    spool.mkdir()
    first = spool / "wlan1-live-20261207-120000.pcap"
    second = spool / "wlan2-live-20261207-120000.pcap"
    make_pcap_at(first, [1000, 1001, 1002])
    make_pcap_at(second, [1001, 1002, 1003])
    _stamp(first, 20)
    _stamp(second, 10)

    cfg = radio_config(tmp_path, ["wlan1", "wlan2"])
    cfg.detection.cross_radio_dedupe_seconds = 0.0
    processed, alerts = process_once(cfg, force=True)

    assert processed == 2
    # The stateful detector may add a legitimate BSSID-aggregate alert when
    # the two radios' sources overlap; the cross-radio deduper must not drop
    # either file's distinct alert.
    assert alerts >= 2
    second_done = json.loads((second.with_name(second.name + ".done")).read_text())
    assert second_done["cross_radio_deduped"] == 0


def test_detector_state_spans_pcaps_in_one_watchdog_run(tmp_path):
    from wyrm_ids.detector import Detector

    cfg = radio_config(tmp_path, ["wlan1"])
    cfg.detection.deauth_threshold = 3
    cfg.detection.window_seconds = 10
    spool = tmp_path / "spool"
    spool.mkdir()
    # Two frames below threshold in each file; together they cross it.
    make_pcap_at(spool / "wlan1-a.pcap", [1000, 1001])
    make_pcap_at(spool / "wlan1-b.pcap", [1002, 1003])
    detector = Detector(cfg.detection, default_channel=cfg.channel)
    processed, alerts = process_once(cfg, force=True, detector=detector)
    assert processed == 2
    assert alerts >= 1


def test_process_once_reuses_a_passed_throttle(tmp_path):
    from wyrm.alerts import Alert
    from wyrm_ids.throttle import TypeThrottle

    cfg = radio_config(tmp_path, ["wlan1"])
    cfg.detection.deauth_threshold = 3
    cfg.detection.window_seconds = 10
    spool = tmp_path / "spool"
    spool.mkdir()
    make_pcap_at(spool / "wlan1-a.pcap", [1000, 1001, 1002])

    def flood(bssid):
        return Alert(
            timestamp="2026-12-02T14:00:00Z",
            type="DEAUTH_FLOOD",
            severity="high",
            src_mac="aa:aa:aa:aa:aa:aa",
            dst_mac=None,
            bssid=bssid,
            ssid=None,
            channel=6,
            count=3,
            window_seconds=10,
            first_seen="2026-12-02T13:59:50Z",
            last_seen="2026-12-02T14:00:00Z",
        )

    # Frozen clock and a DEAUTH_FLOOD burst already exhausted for the AP's
    # BSSID: a fresh per-pcap throttle would re-admit the alert, but the passed
    # (persistent) throttle must drop it.
    throttle = TypeThrottle(clock=lambda: 1000.0)
    assert throttle.allow(flood("bb:bb:bb:bb:bb:bb")) is True
    assert throttle.allow(flood("bb:bb:bb:bb:bb:bb")) is True
    assert throttle.allow(flood("bb:bb:bb:bb:bb:bb")) is False

    processed, alerts = process_once(cfg, force=True, throttle=throttle)
    assert processed == 1
    assert alerts == 0
