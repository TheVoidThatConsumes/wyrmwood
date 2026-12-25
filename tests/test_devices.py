from __future__ import annotations

import json
import stat

from wyrm.config import Config
from wyrm_ids.devices import DeviceStore, device_store_path, prune_device_store

def test_device_store_merge_and_reload(tmp_path):
    path = tmp_path / "state" / "devices.json"
    store = DeviceStore(path)
    now = "2026-12-03T14:00:00Z"
    assert store.merge(
        {
            "00:11:22:33:44:55": {
                "ssids": {"HomeNet"},
                "channels": {6},
                "pmf": True,
                "kind": "ap",
            }
        },
        now,
    )
    assert not store.merge(
        {
            "00:11:22:33:44:55": {
                "ssids": {"HomeNet"},
                "channels": {6},
                "pmf": True,
                "kind": "ap",
            }
        },
        now,
    )
    store.save()
    assert stat.S_IMODE(path.stat().st_mode) & 0o077 == 0

    reloaded = DeviceStore(path)
    assert reloaded.devices["00:11:22:33:44:55"]["ssids"] == {"HomeNet"}
    assert reloaded.devices["00:11:22:33:44:55"]["channels"] == {6}
    assert reloaded.devices["00:11:22:33:44:55"]["pmf"] is True
    assert reloaded.stats()["devices"] == 1


def test_device_store_prune_by_age_and_cap(tmp_path):
    path = tmp_path / "state" / "devices.json"
    store = DeviceStore(path)
    old = "2020-01-01T00:00:00Z"
    fresh = "2026-12-03T14:00:00Z"
    store.merge({"aa:aa:aa:aa:aa:aa": {"ssids": {"A"}, "channels": {1}, "pmf": None, "kind": "ap"}}, old)
    store.merge({"00:11:22:33:44:55": {"ssids": {"B"}, "channels": {6}, "pmf": None, "kind": "ap"}}, fresh)
    removed = store.prune(max_age_days=30, max_devices=1000)
    assert removed == 1
    assert "aa:aa:aa:aa:aa:aa" not in store.devices
    assert "00:11:22:33:44:55" in store.devices


def test_prune_device_store_never_creates(tmp_path):
    cfg = Config(state_dir=str(tmp_path / "state"))
    result = prune_device_store(cfg, max_age_days=30, max_devices=1000)
    assert result["removed"] == 0
    assert not device_store_path(cfg).exists()


def test_device_store_merge_caps_device_count(tmp_path, monkeypatch):
    import wyrm_ids.devices as devices

    monkeypatch.setattr(devices, "MAX_DEVICES", 5)
    path = tmp_path / "state" / "devices.json"
    store = devices.DeviceStore(path)
    observations = {
        f"00:11:22:33:44:{index:02x}": {
            "ssids": {"Net"},
            "channels": {6},
            "pmf": None,
            "kind": "ap",
        }
        for index in range(10)
    }
    store.merge(observations, "2026-12-03T14:00:00Z")
    assert len(store.devices) <= 5


def test_eviction_prefers_randomized_macs(tmp_path, monkeypatch):
    import wyrm_ids.devices as devices

    monkeypatch.setattr(devices, "MAX_DEVICES", 2)
    store = devices.DeviceStore(tmp_path / "devices.json")
    # 00:... is a global (identified) MAC; 02:... / 0a:... are randomized.
    store.merge(
        {
            "00:11:22:33:44:55": {"ssids": {"A"}, "channels": {1}, "pmf": None, "kind": "ap"},
            "02:11:22:33:44:55": {"ssids": {"B"}, "channels": {1}, "pmf": None, "kind": "ap"},
            "0a:aa:bb:cc:dd:ee": {"ssids": {"C"}, "channels": {1}, "pmf": None, "kind": "ap"},
        },
        "2026-12-03T14:00:00Z",
    )
    assert len(store.devices) == 2
    assert "00:11:22:33:44:55" in store.devices


def test_device_store_roundtrips_layer4_fields(tmp_path):
    path = tmp_path / "state" / "devices.json"
    store = DeviceStore(path)
    store.merge(
        {
            "00:11:22:33:44:55": {
                "ssids": {"HomeNet"},
                "channels": {6},
                "pmf": True,
                "kind": "ap",
                "beacon_fingerprint": "fp-a",
                "rsn_digest": "rsn-a",
                "signal_mean_dbm": -42,
            }
        },
        "2026-12-03T14:00:00Z",
    )
    store.save()
    reloaded = DeviceStore(path)
    entry = reloaded.devices["00:11:22:33:44:55"]
    assert entry["beacon_fingerprint"] == "fp-a"
    assert entry["rsn_digest"] == "rsn-a"
    assert entry["signal_mean_dbm"] == -42


def test_device_store_merge_replaces_layer4_fields(tmp_path):
    path = tmp_path / "state" / "devices.json"
    store = DeviceStore(path)
    store.merge(
        {"aa:aa:aa:aa:aa:aa": {"ssids": {"A"}, "channels": {1}, "pmf": None, "kind": "ap", "beacon_fingerprint": "fp-1"}},
        "2026-12-03T14:00:00Z",
    )
    changed = store.merge(
        {"aa:aa:aa:aa:aa:aa": {"ssids": {"A"}, "channels": {1}, "pmf": None, "kind": "ap", "beacon_fingerprint": "fp-2"}},
        "2026-12-03T14:01:00Z",
    )
    assert changed
    assert store.devices["aa:aa:aa:aa:aa:aa"]["beacon_fingerprint"] == "fp-2"
    # rsn_digest=None is a meaningful value (RSN absent), not "unset".
    store.merge(
        {"aa:aa:aa:aa:aa:aa": {"ssids": {"A"}, "channels": {1}, "pmf": None, "kind": "ap", "rsn_digest": None}},
        "2026-12-03T14:02:00Z",
    )
    assert "rsn_digest" in store.devices["aa:aa:aa:aa:aa:aa"]
    assert store.devices["aa:aa:aa:aa:aa:aa"]["rsn_digest"] is None


def test_device_store_merges_counters(tmp_path):
    path = tmp_path / "state" / "devices.json"
    store = DeviceStore(path)
    store.merge(
        {
            "aa:aa:aa:aa:aa:aa": {
                "ssids": set(),
                "channels": set(),
                "pmf": None,
                "kind": "device",
                "counters": {"frames": 10, "assocs": 2, "deauths_rx": 1},
            }
        },
        "2026-12-03T14:00:00Z",
    )
    store.merge(
        {
            "aa:aa:aa:aa:aa:aa": {
                "ssids": set(),
                "channels": set(),
                "pmf": None,
                "kind": "device",
                "counters": {"frames": 5, "assocs": 1},
            }
        },
        "2026-12-03T14:01:00Z",
    )
    store.save()
    assert store.devices["aa:aa:aa:aa:aa:aa"]["counters"]["frames"] == 15
    assert store.devices["aa:aa:aa:aa:aa:aa"]["counters"]["assocs"] == 3
    reloaded = DeviceStore(path)
    counters = reloaded.devices["aa:aa:aa:aa:aa:aa"]["counters"]
    assert counters == {"frames": 15, "assocs": 3, "deauths_rx": 1}


def test_counters_are_not_a_material_change(tmp_path):
    path = tmp_path / "state" / "devices.json"
    store = DeviceStore(path)
    obs = {"ssids": set(), "channels": set(), "pmf": None, "kind": "device"}
    assert store.merge({"aa:aa:aa:aa:aa:aa": obs}, "2026-12-03T14:00:00Z")
    store.save()
    assert not store.dirty
    changed = store.merge(
        {
            "aa:aa:aa:aa:aa:aa": {
                **obs,
                "counters": {"frames": 3},
            }
        },
        "2026-12-03T14:01:00Z",
    )
    assert not changed  # telemetry only: no inventory event
    assert store.dirty  # but the store needs saving
    assert store.devices["aa:aa:aa:aa:aa:aa"]["counters"]["frames"] == 3


def test_signal_mean_is_not_a_material_change(tmp_path):
    path = tmp_path / "state" / "devices.json"
    store = DeviceStore(path)
    store.merge(
        {
            "aa:aa:aa:aa:aa:aa": {
                "ssids": {"A"},
                "channels": {1},
                "pmf": None,
                "kind": "ap",
                "signal_mean_dbm": -42,
            }
        },
        "2026-12-03T14:00:00Z",
    )
    store.save()
    changed = store.merge(
        {
            "aa:aa:aa:aa:aa:aa": {
                "ssids": {"A"},
                "channels": {1},
                "pmf": None,
                "kind": "ap",
                "signal_mean_dbm": -51,
            }
        },
        "2026-12-03T14:01:00Z",
    )
    assert not changed
    assert store.devices["aa:aa:aa:aa:aa:aa"]["signal_mean_dbm"] == -51


def test_pmf_and_kind_are_material_changes(tmp_path):
    path = tmp_path / "state" / "devices.json"
    store = DeviceStore(path)
    store.merge(
        {
            "aa:aa:aa:aa:aa:aa": {
                "ssids": {"A"},
                "channels": {1},
                "pmf": False,
                "kind": "ap",
            }
        },
        "2026-12-03T14:00:00Z",
    )
    store.save()
    assert store.merge(
        {
            "aa:aa:aa:aa:aa:aa": {
                "ssids": {"A"},
                "channels": {1},
                "pmf": True,
                "kind": "ap",
            }
        },
        "2026-12-03T14:01:00Z",
    )
    assert store.merge(
        {
            "aa:aa:aa:aa:aa:aa": {
                "ssids": {"A"},
                "channels": {1},
                "pmf": True,
                "kind": "device",
            }
        },
        "2026-12-03T14:02:00Z",
    )


def test_build_device_events_emits_changed_inventory(tmp_path):
    from wyrm_ids.devices import build_device_events

    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.outputs.oculi_host = "sensor-1"
    cfg.outputs.sensor_id = "sensor-wifi-01"
    store = DeviceStore(device_store_path(cfg))
    store.merge(
        {"00:11:22:33:44:55": {
            "ssids": {"HomeNet"}, "channels": {6}, "pmf": True,
            "kind": "ap", "vendor": "Example", "signal_mean_dbm": -42,
            "counters": {"frames": 10, "beacons": 8},
        }},
        "2026-12-03T14:00:00Z",
    )
    store.save()
    events = build_device_events(cfg, macs={"00:11:22:33:44:55"})
    assert len(events) == 1
    ev = events[0]
    assert ev["source"] == "wyrm-devices"
    assert ev["event_type"] == "inventory"
    assert ev["sensor_id"] == "sensor-wifi-01-wifi"
    assert ev["entities"]["mac"] == "00:11:22:33:44:55"
    assert ev["entities"]["bssid"] == "00:11:22:33:44:55"
    assert ev["data"]["device"]["ssid"] == "HomeNet"
    assert ev["id"].startswith("wyrm-devices:")
    assert build_device_events(cfg, macs={"00:66:55:44:33:22"}) == []


def test_build_device_events_skips_randomized_macs(tmp_path):
    from wyrm_ids.devices import build_device_events

    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.outputs.oculi_host = "sensor-1"
    cfg.outputs.sensor_id = "sensor-wifi-01"
    store = DeviceStore(device_store_path(cfg))
    for mac in ("fe:fb:24:44:51:8d", "02:00:00:00:00:01", "aa:bb:cc:dd:ee:ff"):
        store.merge({mac: {"ssids": {"X"}, "channels": {1}, "pmf": None, "kind": "device"}},
                    "2026-12-03T14:00:00Z")
    store.save()
    assert build_device_events(cfg, macs={"fe:fb:24:44:51:8d"}) == []
    assert build_device_events(cfg) == []  # full-store backfill also filters


def test_merge_returns_only_materially_changed_macs(tmp_path):
    path = tmp_path / "state" / "devices.json"
    store = DeviceStore(path)
    first = store.merge(
        {
            "aa:aa:aa:aa:aa:aa": {"ssids": {"A"}, "channels": {1}, "pmf": None, "kind": "ap"},
            "00:11:22:33:44:55": {"ssids": {"B"}, "channels": {6}, "pmf": None, "kind": "ap"},
        },
        "2026-12-03T14:00:00Z",
    )
    assert first == {"aa:aa:aa:aa:aa:aa", "00:11:22:33:44:55"}
    store.save()
    second = store.merge(
        {
            "aa:aa:aa:aa:aa:aa": {"ssids": {"A"}, "channels": {1}, "pmf": None, "kind": "ap",
                                  "counters": {"frames": 4}},
            "00:11:22:33:44:55": {"ssids": {"B"}, "channels": {6, 11}, "pmf": None, "kind": "ap"},
            "00:66:55:44:33:22": {"ssids": {"C"}, "channels": {1}, "pmf": None, "kind": "device"},
        },
        "2026-12-03T14:01:00Z",
    )
    assert second == {"00:11:22:33:44:55", "00:66:55:44:33:22"}


def test_device_store_treats_vendor_enrichment_as_material(tmp_path):
    path = tmp_path / "state" / "devices.json"
    store = DeviceStore(path)
    store.merge(
        {"aa:aa:aa:aa:aa:aa": {"ssids": {"A"}, "channels": {1},
                               "pmf": None, "kind": "ap"}},
        "2026-12-03T14:00:00Z",
    )
    changed = store.merge(
        {"aa:aa:aa:aa:aa:aa": {"ssids": {"A"}, "channels": {1},
                               "pmf": None, "kind": "ap",
                               "vendor": "Example Networks"}},
        "2026-12-03T14:01:00Z",
    )
    assert changed == {"aa:aa:aa:aa:aa:aa"}
    assert store.devices["aa:aa:aa:aa:aa:aa"]["vendor"] == "Example Networks"


def test_refresh_due_and_mark_emitted(tmp_path):
    path = tmp_path / "state" / "devices.json"
    store = DeviceStore(path)
    now = "2026-12-07T12:00:00Z"
    store.merge(
        {
            "00:11:22:33:44:55": {"ssids": {"A"}, "channels": {1}, "pmf": None, "kind": "ap"},
            "fe:aa:bb:cc:dd:ee": {"ssids": {"B"}, "channels": {6}, "pmf": None, "kind": "device"},
        },
        now,
    )
    # Never emitted -> due, but randomized MACs are never due.
    due = store.refresh_due({"00:11:22:33:44:55", "fe:aa:bb:cc:dd:ee"}, now)
    assert due == {"00:11:22:33:44:55"}
    store.mark_emitted({"00:11:22:33:44:55"}, now)
    assert store.refresh_due({"00:11:22:33:44:55"}, now) == set()
    assert store.refresh_due({"00:11:22:33:44:55"}, "2026-12-07T18:00:01Z") == {
        "00:11:22:33:44:55"
    }
    store.save()
    reloaded = DeviceStore(path)
    assert reloaded.devices["00:11:22:33:44:55"]["last_emitted_at"] == now


def test_stats_split_identified_and_randomized(tmp_path):
    path = tmp_path / "state" / "devices.json"
    store = DeviceStore(path)
    now = "2026-12-07T12:00:00Z"
    store.merge(
        {
            "00:11:22:33:44:55": {"ssids": {"A"}, "channels": {1}, "pmf": None, "kind": "ap"},
            "fe:aa:bb:cc:dd:ee": {"ssids": set(), "channels": {1}, "pmf": None, "kind": "device"},
            "02:00:00:00:00:01": {"ssids": set(), "channels": {1}, "pmf": None, "kind": "device"},
        },
        now,
    )
    stats = store.stats()
    assert stats["devices"] == 3
    assert stats["identified"] == 1
    assert stats["randomized"] == 2
