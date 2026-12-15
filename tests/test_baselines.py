from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest
from scapy.all import Dot11, Dot11Beacon, Dot11Elt, Dot11ProbeReq, RadioTap, wrpcap

from wyrm_ids.baselines import Baselines
from wyrm.config import Config, DetectionConfig
from wyrm_ids.detector import process_pcap_full

AP = "bb:bb:bb:bb:bb:bb"
STA = "aa:aa:aa:aa:aa:aa"
BASE = 1765000000.0


def _cfg(tmp_path: Path, **overrides) -> Config:
    detection = DetectionConfig(detect_behavioral_baselines=True)
    for key, value in overrides.items():
        setattr(detection, key, value)
    return Config(state_dir=str(tmp_path / "state"), detection=detection)


def _counters(*, beacons=0, probes=0, assocs=0, deauths=0, disassocs=0) -> dict:
    return {
        "frames": beacons + probes + assocs + deauths + disassocs,
        "probes": probes,
        "assocs": assocs,
        "beacons": beacons,
        "deauths_tx": deauths,
        "deauths_rx": 0,
        "disassocs_tx": disassocs,
        "disassocs_rx": 0,
    }


def _result(beacons: int = 50, probes: int = 5, *, alerts=None) -> dict:
    return {
        "alerts": alerts or [],
        "devices": {
            AP: {
                "kind": "ap",
                "ssids": ["Home"],
                "channels": {6},
                "counters": _counters(beacons=beacons),
            },
            STA: {
                "kind": "device",
                "ssids": set(),
                "channels": {6},
                "counters": _counters(probes=probes),
            },
        },
    }


def _deauth_alert(count: int) -> dict:
    return {
        "type": "DEAUTH_FLOOD",
        "bssid": AP,
        "src_mac": STA,
        "dst_mac": AP,
        "count": count,
    }


def _make_pcap(path: Path, *, beacons: int, probes: int) -> None:
    packets = []
    for index in range(beacons):
        packet = (
            RadioTap()
            / Dot11(
                type=0,
                subtype=8,
                addr1="ff:ff:ff:ff:ff:ff",
                addr2=AP,
                addr3=AP,
            )
            / Dot11Beacon()
            / Dot11Elt(ID=0, info=b"Home")
        )
        packet.time = 1000.0 + index * 0.01
        packets.append(packet)
    for index in range(probes):
        packet = (
            RadioTap()
            / Dot11(
                type=0,
                subtype=4,
                addr1="ff:ff:ff:ff:ff:ff",
                addr2=STA,
                addr3="00:00:00:00:00:00",
            )
            / Dot11ProbeReq()
            / Dot11Elt(ID=0, info=b"Home")
        )
        packet.time = 1001.0 + index * 0.01
        packets.append(packet)
    wrpcap(str(path), packets)


def test_steady_stream_is_quiet_and_beacon_spike_alerts(tmp_path):
    cfg = _cfg(tmp_path, baseline_min_observations=5)
    baselines = Baselines(cfg)

    for index, count in enumerate((50, 51, 49, 52, 50, 51)):
        assert baselines.observe_pcap(_result(beacons=count), now=BASE + index) == []
    assert baselines.observe_pcap(_result(beacons=50), now=BASE + 10) == []

    anomalies = baselines.observe_pcap(_result(beacons=500), now=BASE + 11)
    beacon = [item for item in anomalies if item["metric"] == "beacons"]
    assert len(beacon) == 1
    anomaly = beacon[0]
    assert anomaly["type"] == "BEACON_RATE_ANOMALY"
    assert anomaly["key"] == f"bssid:{AP}"
    assert anomaly["bssid"] == AP
    assert anomaly["count"] == 500
    assert anomaly["samples"] >= 5
    assert anomaly["z"] >= cfg.detection.baseline_threshold_z


def test_probe_total_spike_alerts_for_source_mac(tmp_path):
    cfg = _cfg(tmp_path, baseline_min_observations=5)
    baselines = Baselines(cfg)
    for index, probes in enumerate((5, 4, 6, 5, 4, 6)):
        baselines.observe_pcap(_result(probes=probes), now=BASE + index)

    anomalies = baselines.observe_pcap(_result(probes=90), now=BASE + 10)
    probe = [item for item in anomalies if item["metric"] == "probe_total"]
    assert len(probe) == 1
    anomaly = probe[0]
    assert anomaly["type"] == "PROBE_BEHAVIOR_ANOMALY"
    assert anomaly["key"] == f"mac:{STA}"
    assert anomaly["src_mac"] == STA
    assert anomaly["bssid"] is None
    assert anomaly["count"] == 90
    assert anomaly["z"] >= cfg.detection.baseline_threshold_z


def test_cold_start_requires_min_observations(tmp_path):
    cfg = _cfg(tmp_path, baseline_min_observations=5)
    baselines = Baselines(cfg)
    key = f"bssid:{AP}"
    bucket = baselines.bucket_for(BASE)

    for index, count in enumerate((50, 51, 49, 52)):
        assert baselines.observe_pcap(_result(beacons=count), now=BASE + index) == []
    assert baselines.cold_start(key, "beacons", bucket) is True

    baselines.observe_pcap(_result(beacons=50), now=BASE + 10)
    assert baselines.cold_start(key, "beacons", bucket) is False

    anomalies = baselines.observe_pcap(_result(beacons=500), now=BASE + 11)
    assert any(item["metric"] == "beacons" for item in anomalies)


def test_disabled_feature_writes_no_state_and_adds_no_anomaly(tmp_path):
    cfg = Config(state_dir=str(tmp_path / "state"))
    assert cfg.detection.detect_behavioral_baselines is False
    fixture = Path(__file__).parent / "fixtures" / "deauth-flood.pcap"

    result = process_pcap_full(
        str(fixture),
        cfg.detection,
        state_dir=cfg.state_dir,
    )
    assert not (Path(cfg.state_dir) / "baselines.json").exists()
    assert not any(alert.type.endswith("_ANOMALY") for alert in result["alerts"])

    # A full Config is accepted too; still no state while the feature is off.
    full_result = process_pcap_full(str(fixture), cfg)
    assert not (Path(cfg.state_dir) / "baselines.json").exists()
    assert not any(alert.type.endswith("_ANOMALY") for alert in full_result["alerts"])

    # Even an explicit in-memory observation must not persist while disabled.
    baselines = Baselines(cfg)
    baselines.observe_pcap(_result(beacons=500, probes=90), now=BASE)
    baselines.save()
    assert not (Path(cfg.state_dir) / "baselines.json").exists()


def test_persistence_roundtrip_and_mode(tmp_path):
    cfg = _cfg(tmp_path, baseline_min_observations=5)
    baselines = Baselines(cfg)
    for index, count in enumerate((50, 51, 49, 52, 50, 51)):
        baselines.observe_pcap(_result(beacons=count), now=BASE + index)
    baselines.save()

    state_path = Path(cfg.state_dir) / "baselines.json"
    assert state_path.exists()
    assert stat.S_IMODE(state_path.stat().st_mode) == 0o600
    raw = json.loads(state_path.read_text(encoding="utf-8"))
    assert raw["schema_version"] == 1
    assert f"bssid:{AP}" in raw["entries"]
    assert f"mac:{STA}" in raw["entries"]

    reloaded = Baselines(cfg)
    key = f"bssid:{AP}"
    bucket = str(reloaded.bucket_for(BASE))
    before = reloaded.entries[key]["buckets"][bucket]["metrics"]["beacons"]
    assert before["n"] == 6
    assert reloaded.observe_pcap(_result(beacons=51), now=BASE + 10) == []
    after = reloaded.entries[key]["buckets"][bucket]["metrics"]["beacons"]
    assert after["n"] == 7


def test_corrupt_state_loads_as_empty(tmp_path):
    cfg = _cfg(tmp_path, baseline_min_observations=5)
    state_path = Path(cfg.state_dir) / "baselines.json"
    state_path.parent.mkdir(parents=True)
    state_path.write_text("{not json", encoding="utf-8")

    baselines = Baselines(cfg)
    assert baselines.entries == {}
    baselines.observe_pcap(_result(beacons=50), now=BASE)
    baselines.save()
    saved = json.loads(state_path.read_text(encoding="utf-8"))
    assert saved["schema_version"] == 1

    state_path.write_text(
        json.dumps({"schema_version": 999, "entries": {"bssid:x": {}}}),
        encoding="utf-8",
    )
    assert Baselines(cfg).entries == {}


def test_pruning_caps_entries_and_drops_stale_buckets(tmp_path):
    cfg = _cfg(tmp_path, baseline_max_entries=2)
    baselines = Baselines(cfg)
    activity = {
        f"bb:bb:bb:bb:bb:{index:02x}": {
            "beacons": 10 + index,
            "deauth_disassoc": 0,
            "probes": 0,
            "assoc_auth": 0,
            "unique_clients": 0,
            "last_seen": BASE,
        }
        for index in range(3)
    }
    baselines.observe_pcap(
        {"devices": {}, "alerts": [], "bssid_activity": activity},
        now=BASE,
    )
    assert len(baselines.entries) <= 2

    stale_key = "bssid:cc:cc:cc:cc:cc:cc"
    baselines.entries[stale_key] = {
        "kind": "bssid",
        "mac": "cc:cc:cc:cc:cc:cc",
        "first_seen": BASE - 40 * 86400,
        "last_seen": BASE - 40 * 86400,
        "buckets": {
            "0": {
                "last_seen": BASE - 40 * 86400,
                "metrics": {"beacons": {"mean": 1.0, "var": 0.0, "n": 31}},
            }
        },
    }
    removed = baselines.prune(now=BASE)
    assert removed >= 1
    assert stale_key not in baselines.entries


def test_alert_summary_fallback_fires_deauth_rate_anomaly(tmp_path):
    cfg = _cfg(tmp_path, baseline_min_observations=5)
    baselines = Baselines(cfg)
    for index, count in enumerate((10, 11, 9, 12, 10, 11)):
        result = {"devices": {}, "alerts": [_deauth_alert(count)]}
        assert baselines.observe_pcap(result, now=BASE + index) == []

    result = {
        "devices": {},
        "alerts": [
            _deauth_alert(100),
            {"type": "DEAUTH", "bssid": AP, "src_mac": STA, "dst_mac": AP, "count": 100},
        ],
    }
    anomalies = baselines.observe_pcap(result, now=BASE + 10)
    deauth = [item for item in anomalies if item["metric"] == "deauth_disassoc"]
    assert len(deauth) == 1
    assert deauth[0]["type"] == "DEAUTH_RATE_ANOMALY"
    assert deauth[0]["bssid"] == AP
    assert deauth[0]["count"] == 100


def test_detector_integration_uses_pcap_activity_and_saves_state(tmp_path):
    cfg = _cfg(tmp_path, baseline_min_observations=5)
    baselines = Baselines(cfg)
    for index, beacons in enumerate((20, 21, 19, 22, 20)):
        baselines.observe_pcap(
            _result(beacons=beacons, probes=5 + index % 2),
            now=BASE + index,
        )
    baselines.save()

    pcap = tmp_path / "spike.pcap"
    _make_pcap(pcap, beacons=200, probes=90)
    result = process_pcap_full(
        str(pcap),
        cfg.detection,
        default_channel=6,
        state_dir=cfg.state_dir,
        now=BASE + 10,
    )

    anomalies = {
        alert.type: alert
        for alert in result["alerts"]
        if alert.type.endswith("_ANOMALY")
    }
    assert "BEACON_RATE_ANOMALY" in anomalies
    assert "PROBE_BEHAVIOR_ANOMALY" in anomalies
    beacon = anomalies["BEACON_RATE_ANOMALY"]
    assert beacon.bssid == AP
    assert beacon.src_mac == AP
    assert beacon.count == 200
    assert beacon.severity == "medium"
    details = json.loads(beacon.evidence)
    assert details["metric"] == "beacons"
    assert details["z"] >= cfg.detection.baseline_threshold_z
    assert details["pcap"] == str(pcap)

    probe = anomalies["PROBE_BEHAVIOR_ANOMALY"]
    assert probe.src_mac == STA
    assert probe.bssid is None
    assert probe.count == 90
    assert json.loads(probe.evidence)["metric"] == "probe_total"

    assert result["bssid_activity"][AP]["beacons"] == 200
    state_path = Path(cfg.state_dir) / "baselines.json"
    assert state_path.exists()
    reloaded = Baselines(cfg)
    bucket = str(reloaded.bucket_for(BASE + 10))
    assert reloaded.entries[f"bssid:{AP}"]["buckets"][bucket]["metrics"]["beacons"]["n"] == 6


def test_metric_to_alert_type_mapping(tmp_path):
    cfg = _cfg(tmp_path, baseline_min_observations=5)
    baselines = Baselines(cfg)
    activity = {
        AP: {
            "beacons": 10,
            "deauth_disassoc": 1,
            "probes": 2,
            "assoc_auth": 1,
            "unique_clients": 1,
            "last_seen": BASE,
        }
    }
    for index in range(6):
        baselines.observe_pcap(
            {"devices": {}, "alerts": [], "bssid_activity": activity},
            now=BASE + index,
        )

    spike = {
        AP: {
            "beacons": 100,
            "deauth_disassoc": 50,
            "probes": 60,
            "assoc_auth": 50,
            "unique_clients": 20,
            "last_seen": BASE + 10,
        }
    }
    anomalies = baselines.observe_pcap(
        {"devices": {}, "alerts": [], "bssid_activity": spike},
        now=BASE + 10,
    )
    by_metric = {item["metric"]: item["type"] for item in anomalies}
    assert by_metric == {
        "beacons": "BEACON_RATE_ANOMALY",
        "deauth_disassoc": "DEAUTH_RATE_ANOMALY",
        "probes": "PROBE_BEHAVIOR_ANOMALY",
        "assoc_auth": "CLIENT_CHURN_ANOMALY",
        "unique_clients": "CLIENT_CHURN_ANOMALY",
    }


def test_config_defaults_and_validation():
    cfg = Config()
    assert cfg.detection.detect_behavioral_baselines is False
    assert cfg.detection.baseline_threshold_z == 4.0
    assert cfg.detection.baseline_min_observations == 30
    assert cfg.detection.baseline_buckets == 6
    assert cfg.detection.baseline_max_entries == 50000
    cfg.validate()

    loaded = Config.from_dict(
        {
            "detection": {
                "detect_behavioral_baselines": True,
                "baseline_threshold_z": 6.5,
                "baseline_min_observations": 10,
                "baseline_buckets": 12,
                "baseline_max_entries": 1000,
            }
        }
    )
    assert loaded.detection.detect_behavioral_baselines is True
    assert loaded.detection.baseline_threshold_z == 6.5
    assert loaded.detection.baseline_min_observations == 10
    assert loaded.detection.baseline_buckets == 12
    assert loaded.detection.baseline_max_entries == 1000
    loaded.validate()

    for field, value in (
        ("baseline_threshold_z", 0.5),
        ("baseline_threshold_z", 21),
        ("baseline_min_observations", 4),
        ("baseline_buckets", 0),
        ("baseline_buckets", 49),
        ("baseline_max_entries", 0),
    ):
        with pytest.raises(ValueError, match=field):
            Config.from_dict({"detection": {field: value}}).validate()

    loaded.detection.detect_behavioral_baselines = "yes"
    with pytest.raises(ValueError, match="detect_behavioral_baselines"):
        loaded.validate()
