from __future__ import annotations

import json

from wyrm.config import Config
from wyrm.location import (
    export_location,
    rssi_to_distance,
    sensors_from_config,
    solve_locations,
)
from wyrm.devices import DeviceStore


def test_rssi_to_distance():
    assert rssi_to_distance(-40, p0=-40, n=2.5) == 1.0
    assert rssi_to_distance(-65, p0=-40, n=2.5) == 10.0  # 25 dB / (10*2.5) = 1 decade


def test_sensors_from_config():
    cfg = Config()
    cfg.location.sensors = [
        {"name": "north", "x": 0.0, "y": 10.0},
        {"name": "east", "x": 10.0, "y": 0.0},
        {"name": "west", "x": -10.0, "y": 0.0},
        {"name": "broken"},
    ]
    anchors = sensors_from_config(cfg)
    assert anchors == {"north": (0.0, 10.0), "east": (10.0, 0.0), "west": (-10.0, 0.0)}


def _rssi_at(sensor_xy, target_xy, p0=-40, n=2.5):
    import math

    dist = math.hypot(sensor_xy[0] - target_xy[0], sensor_xy[1] - target_xy[1])
    return p0 - 10 * n * math.log10(max(dist, 0.1))


def test_solve_recovers_position_from_three_anchors():
    anchors = {"north": (0.0, 20.0), "east": (20.0, 0.0), "south": (0.0, -20.0)}
    target = (3.0, -4.0)
    exports = [
        {
            "sensor": name,
            "observations": {
                "aa:bb:cc:dd:ee:ff": {
                    "signal_mean_dbm": _rssi_at(xy, target),
                    "ssids": ["HomeNet"],
                    "vendor": None,
                }
            },
        }
        for name, xy in anchors.items()
    ]
    results = solve_locations(exports, sensors=anchors, p0=-40, n=2.5)
    entry = results["aa:bb:cc:dd:ee:ff"]
    assert entry["located"] is True
    assert abs(entry["x"] - target[0]) < 0.5
    assert abs(entry["y"] - target[1]) < 0.5
    assert entry["anchors"] == 3


def test_solve_requires_three_anchors():
    anchors = {"a": (0.0, 0.0), "b": (10.0, 0.0)}
    exports = [
        {
            "sensor": name,
            "observations": {"aa:bb:cc:dd:ee:ff": {"signal_mean_dbm": -50, "ssids": [], "vendor": None}},
        }
        for name in anchors
    ]
    results = solve_locations(exports, sensors=anchors)
    assert results["aa:bb:cc:dd:ee:ff"]["located"] is False
    assert results["aa:bb:cc:dd:ee:ff"]["anchors"] == 2


def test_solve_ignores_unpositioned_sensors():
    exports = [
        {
            "sensor": "drone",
            "observations": {"aa:bb:cc:dd:ee:ff": {"signal_mean_dbm": -50, "ssids": [], "vendor": None}},
        }
    ]
    results = solve_locations(exports, sensors={})
    assert results == {}


def test_export_location_reads_device_store(tmp_path):
    cfg = Config(state_dir=str(tmp_path / "state"))
    store = DeviceStore(cfg.state_dir + "/devices.json")
    store.merge(
        {
            "00:13:37:00:00:01": {
                "ssids": {"HomeNet"},
                "channels": {6},
                "pmf": None,
                "kind": "ap",
                "signal_mean_dbm": -42,
                "vendor": "Hak5",
            }
        },
        "2026-12-03T14:00:00Z",
    )
    store.save()
    payload = export_location(cfg)
    assert payload["sensor"]
    obs = payload["observations"]["00:13:37:00:00:01"]
    assert obs["signal_mean_dbm"] == -42
    assert obs["vendor"] == "Hak5"
    assert obs["ssids"] == ["HomeNet"]
    path = cfg.state_dir + "/location-export.json"
    data = json.loads(open(path).read())
    assert data["observations"]["00:13:37:00:00:01"]["vendor"] == "Hak5"
import socket
import threading


def _fake_gpsd(fix: dict | None, port: int):
    ready = threading.Event()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(1)
    srv.settimeout(5)

    def serve():
        ready.set()
        try:
            conn, _ = srv.accept()
            with conn:
                conn.recv(4096)
                if fix is not None:
                    conn.sendall((json.dumps(fix) + "\n").encode())
        finally:
            srv.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    assert ready.wait(timeout=2), "fake gpsd server never started listening"
    return thread


def test_query_gpsd_returns_fix():
    from wyrm.location import query_gpsd

    free = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    free.bind(("127.0.0.1", 0))
    port = free.getsockname()[1]
    free.close()
    _fake_gpsd(
        {"class": "TPV", "mode": 3, "lat": 52.52, "lon": 13.405, "time": "2026-12-03T17:00:00Z"},
        port,
    )
    result = query_gpsd(host="127.0.0.1", port=port, timeout=3)
    assert result["class"] == "TPV"
    assert result["lat"] == 52.52
    assert result["lon"] == 13.405


def test_query_gpsd_unreachable():
    from wyrm.location import query_gpsd

    result = query_gpsd(host="127.0.0.1", port=1, timeout=1)
    assert result["class"] is None
    assert "error" in result


def test_export_includes_sensor_position(tmp_path):
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.outputs.ocelli_host = "sensor-north"
    cfg.location.sensors = [
        {"name": "sensor-north", "x": 0, "y": 20, "lat": 52.52, "lon": 13.405}
    ]
    payload = export_location(cfg)
    assert payload["position"] == {"lat": 52.52, "lon": 13.405}
    assert "position" in json.loads(open(cfg.state_dir + "/location-export.json").read())
