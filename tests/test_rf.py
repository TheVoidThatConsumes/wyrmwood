from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest
from scapy.all import Dot11, Dot11Beacon

from wyrm.config import Config, RFConfig
from wyrm.contracts import RF_FORBIDDEN_FIELDS, rf_event
from wyrm_ids.rf import RFWindow, aggregate_pcap, evaluate_window, process_pcap


def _radiotap(channel: int, signal: int, noise: int) -> bytes:
    frequency = 2437
    return struct.pack(
        "<BBHIHHbb",
        0,
        0,
        14,
        0x68,  # Channel + dBm signal + dBm noise
        frequency,
        0,
        signal,
        noise,
    )


def _frame() -> bytes:
    return bytes(
        Dot11(
            type=0,
            subtype=8,
            addr1="ff:ff:ff:ff:ff:ff",
            addr2="aa:aa:aa:aa:aa:aa",
            addr3="bb:bb:bb:bb:bb:bb",
        )
        / Dot11Beacon()
    )


def write_radiotap_pcap(path: Path, windows: list[tuple[int, int, int, int, int]]) -> None:
    """Write (start, frames, signal, noise, channel) windows as linktype 127."""
    frame = _frame()
    with path.open("wb") as fh:
        fh.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127))
        for start, count, signal, noise, channel in windows:
            payload = _radiotap(channel, signal, noise) + frame
            for index in range(count):
                timestamp = start + index * 0.01
                sec = int(timestamp)
                usec = int(round((timestamp - sec) * 1_000_000))
                fh.write(struct.pack("<IIII", sec, usec, len(payload), len(payload)))
                fh.write(payload)


def test_rf_event_contract_and_stable_id():
    kwargs = dict(
        host="sensor-1",
        timestamp="2026-12-03T12:01:00Z",
        event="frame_visibility_drop",
        interface="wlan1",
        channel=6,
        band="2.4",
        window_seconds=60,
        window_start="2026-12-03T12:00:00Z",
        frame_count=10,
        baseline_frame_count=100,
        drop_pct=90,
        signal_dbm=-60,
        noise_dbm=-90,
        reason="management frame visibility below baseline",
    )
    event = rf_event(**kwargs)
    assert event["source"] == "wyrm-rf"
    assert event["event_type"] == "alert"
    assert event["data"]["alert"]["category"] == "rf"
    assert event["data"]["alert"]["signature_id"] == 913003
    assert event["data"]["alert"]["severity"] == 3
    assert event["data"]["rf"]["event"] == "frame_visibility_drop"
    assert event["data"]["rf"]["drop_pct"] == 90
    assert event["id"].startswith("wyrm-rf:")
    assert rf_event(**kwargs)["id"] == event["id"]
    changed = dict(kwargs, window_start="2026-12-03T12:01:00Z")
    assert rf_event(**changed)["id"] != event["id"]
    assert all(value is None for value in event["entities"].values())
    for forbidden in RF_FORBIDDEN_FIELDS:
        assert forbidden not in event["data"]["rf"]


def test_rf_event_rejects_invalid_contract_values():
    with pytest.raises(ValueError, match="unknown RF event"):
        rf_event(
            host="h",
            timestamp="t",
            event="nope",
            interface="wlan1",
            channel=6,
            band="2.4",
            window_seconds=60,
            window_start="w",
            frame_count=1,
            baseline_frame_count=1,
            drop_pct=0,
        )
    with pytest.raises(ValueError, match="channel"):
        rf_event(
            host="h",
            timestamp="t",
            event="noise_anomaly",
            interface="wlan1",
            channel=0,
            band="2.4",
            window_seconds=60,
            window_start="w",
            frame_count=1,
            baseline_frame_count=1,
            drop_pct=0,
        )


def test_evaluate_window_classifies_and_skips_cold_baseline():
    cfg = RFConfig(
        baseline_windows=3,
        min_baseline_frames=10,
        visibility_drop_pct=80,
        noise_delta_db=15,
        congestion_frames=100,
    )
    baseline = [
        RFWindow(channel=6, start=start, frames=100, signal_dbm=-50, noise_dbm=-95)
        for start in (800, 860, 920)
    ]
    assert (
        evaluate_window(
            RFWindow(channel=6, start=980, frames=100, signal_dbm=-50, noise_dbm=-95),
            baseline[:2],
            cfg,
        )
        is None
    )
    assert (
        evaluate_window(
            RFWindow(channel=6, start=980, frames=10, signal_dbm=-60, noise_dbm=-95),
            baseline,
            cfg,
        )["event"]
        == "frame_visibility_drop"
    )
    assert (
        evaluate_window(
            RFWindow(channel=6, start=980, frames=100, signal_dbm=-50, noise_dbm=-70),
            baseline,
            cfg,
        )["event"]
        == "noise_anomaly"
    )
    assert (
        evaluate_window(
            RFWindow(channel=6, start=980, frames=200, signal_dbm=-50, noise_dbm=-95),
            baseline,
            cfg,
        )["event"]
        == "channel_congestion"
    )
    assert (
        evaluate_window(
            RFWindow(channel=6, start=980, frames=10, signal_dbm=-60, noise_dbm=-70),
            baseline,
            cfg,
        )["event"]
        == "jamming_suspected"
    )


def test_aggregate_radiotap_pcap(tmp_path):
    path = tmp_path / "rf.pcap"
    write_radiotap_pcap(
        path,
        [
            (1020, 12, -50, -95, 6),
            (1080, 5, -60, -80, 6),
            (1140, 1, -50, -95, 6),
        ],
    )
    windows = aggregate_pcap(path, 60)
    complete = [window for window in windows if window.complete]
    assert [window.channel for window in complete] == [6, 6]
    assert [window.frames for window in complete] == [12, 5]
    assert complete[0].noise_dbm == -95
    assert complete[1].noise_dbm == -80
    assert windows[-1].complete is False


def test_process_pcap_emits_and_persists_baseline(tmp_path):
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.rf = RFConfig(
        enabled=True,
        window_seconds=60,
        baseline_windows=3,
        min_baseline_frames=10,
        visibility_drop_pct=80,
        noise_delta_db=15,
        congestion_frames=1000,
        rate_limit_seconds=60,
    )
    state_path = tmp_path / "state" / "rf-state.json"
    state_path.parent.mkdir()
    baseline = [
        {
            "channel": 6,
            "start": start,
            "frames": 100,
            "signal_dbm": -50,
            "noise_dbm": -95,
        }
        for start in (800, 860, 920)
    ]
    state_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "channels": {"wlan1:6": baseline},
                "last_events": {},
            }
        ),
        encoding="utf-8",
    )
    path = tmp_path / "rf.pcap"
    write_radiotap_pcap(path, [(1020, 5, -60, -70, 6), (1140, 1, -50, -95, 6)])

    events = process_pcap(path, cfg, interface="wlan1")
    assert len(events) == 1
    event = events[0]
    assert event["source"] == "wyrm-rf"
    assert event["data"]["rf"]["event"] == "jamming_suspected"
    assert event["data"]["rf"]["drop_pct"] == 95
    assert event["data"]["rf"]["baseline_frame_count"] == 100
    assert state_path.stat().st_mode & 0o777 == 0o600
    state = json.loads(state_path.read_text())
    assert len(state["channels"]["wlan1:6"]) == 3
    assert state["last_events"]["wlan1:6:jamming_suspected"] == 1020

    assert process_pcap(path, cfg, interface="wlan1") == []


def test_process_pcap_is_noop_when_disabled(tmp_path):
    cfg = Config(state_dir=str(tmp_path / "state"))
    path = tmp_path / "rf.pcap"
    write_radiotap_pcap(path, [(1020, 5, -60, -70, 6), (1140, 1, -50, -95, 6)])
    assert process_pcap(path, cfg, interface="wlan1") == []
    assert not (tmp_path / "state" / "rf-state.json").exists()


def test_rf_config_is_disabled_by_default_and_validated():
    cfg = Config()
    assert cfg.rf.enabled is False
    assert cfg.to_dict()["rf"]["enabled"] is False
    cfg.rf.window_seconds = 0
    with pytest.raises(ValueError, match="rf.window_seconds"):
        cfg.validate()


def test_watchdog_enqueues_rf_event_when_enabled(tmp_path):
    import sqlite3

    from wyrm_ids.outbox import Outbox
    from wyrm_ids.watchdog import process_once

    spool = tmp_path / "spool"
    spool.mkdir()
    cfg = Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(spool),
        alert_file=str(tmp_path / "alerts.jsonl"),
    )
    cfg.rf = RFConfig(
        enabled=True,
        window_seconds=60,
        baseline_windows=3,
        min_baseline_frames=10,
        visibility_drop_pct=80,
        noise_delta_db=15,
        congestion_frames=1000,
        rate_limit_seconds=60,
    )
    cfg.outputs.ocelli_url = "https://127.0.0.1:8443"
    state_path = tmp_path / "state" / "rf-state.json"
    state_path.parent.mkdir()
    state_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "channels": {
                    "wlan1:6": [
                        {
                            "channel": 6,
                            "start": start,
                            "frames": 100,
                            "signal_dbm": -50,
                            "noise_dbm": -95,
                        }
                        for start in (800, 860, 920)
                    ]
                },
                "last_events": {},
            }
        ),
        encoding="utf-8",
    )
    pcap = spool / "live-rf.pcap"
    write_radiotap_pcap(pcap, [(1020, 5, -60, -70, 6), (1140, 1, -50, -95, 6)])

    processed, alerts = process_once(cfg, force=True)
    assert processed == 1
    assert alerts == 0
    done = json.loads((spool / "live-rf.pcap.done").read_text())
    assert done["rf_events"] == 1
    assert done["rf_queued"] == 1
    assert done["devices_queued"] >= 0

    outbox = Outbox.from_config(cfg)
    try:
        assert outbox.stats()["pending"] == 1 + done["devices_queued"]
    finally:
        outbox.close()
    conn = sqlite3.connect(str(tmp_path / "state" / "outbox.db"))
    try:
        payloads = [
            json.loads(row[0])
            for row in conn.execute("SELECT payload FROM outbox").fetchall()
        ]
    finally:
        conn.close()
    assert any(p["source"] == "wyrm-rf" for p in payloads)
