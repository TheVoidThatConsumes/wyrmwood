"""Multi-sensor trilateration (CLI-side; no network daemon).

Each sensor exports its per-BSSID signal observations from the device store
(``wyrm location export``). An operator collects the exports and runs
``wyrm location solve`` on one host, which converts RSSI to distances with
the log-distance path-loss model and solves for each target's position with
linearised least squares (3+ anchors; 2 anchors return the two circle
intersections). Sensor coordinates come from ``location.sensors``.
"""
from __future__ import annotations

import json
import os
import socket
import tempfile
from pathlib import Path
from typing import Iterable

from wyrm.config import Config
from .devices import DeviceStore, device_store_path

_DEFAULT_P0 = -40  # dBm at 1 m
_DEFAULT_N = 2.5  # log-distance path-loss exponent


def query_gpsd(host: str = "127.0.0.1", port: int = 2947, timeout: float = 3.0) -> dict:
    """One-shot gpsd JSON query; returns the first TPV fix with mode >= 2."""
    import socket as socket_module

    try:
        with socket_module.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b'?WATCH={"enable":true,"json":true}\n')
            with sock.makefile("r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        data = json.loads(line)
                    except ValueError:
                        continue
                    if data.get("class") == "TPV" and int(data.get("mode", 0)) >= 2:
                        return {
                            "class": "TPV",
                            "mode": int(data["mode"]),
                            "lat": data.get("lat"),
                            "lon": data.get("lon"),
                            "alt": data.get("alt"),
                            "time": data.get("time"),
                        }
            return {"class": None, "error": "no GPS fix from gpsd"}
    except OSError as exc:
        return {"class": None, "error": f"gpsd unreachable: {exc}"}


def _sensor_position(config: Config, sensor_name: str) -> dict | None:
    """lat/lon of a location.sensors entry matching the export's sensor name."""
    for sensor in config.location.sensors:
        if not isinstance(sensor, dict) or sensor.get("name") != sensor_name:
            continue
        lat, lon = sensor.get("lat"), sensor.get("lon")
        if isinstance(lat, (int, float)) and isinstance(lon, (int, float)):
            return {"lat": float(lat), "lon": float(lon)}
    return None


def export_location(config: Config, output: str | os.PathLike[str] | None = None) -> dict:
    """Export this sensor's per-BSSID signal observations to JSON."""
    store = DeviceStore(device_store_path(config))
    observations: dict[str, dict] = {}
    for mac, entry in sorted(store.devices.items()):
        signal = entry.get("signal_mean_dbm")
        if not isinstance(signal, (int, float)):
            continue
        observations[mac] = {
            "signal_mean_dbm": int(signal),
            "ssids": sorted(entry["ssids"]),
            "vendor": entry.get("vendor"),
        }
    sensor_name = config.outputs.ocelli_host or socket.gethostname()
    payload = {
        "schema_version": 1,
        "sensor": sensor_name,
        "exported_at": _now_iso(),
        "position": _sensor_position(config, sensor_name),
        "observations": observations,
    }
    if output is None:
        output = Path(config.state_dir) / "location-export.json"
    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=".location-export.", suffix=".tmp"
    )
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    return payload


def _now_iso() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def rssi_to_distance(rssi: float, *, p0: float = _DEFAULT_P0, n: float = _DEFAULT_N) -> float:
    """Log-distance path loss: distance in metres for one RSSI reading."""
    return float(10 ** ((p0 - rssi) / (10.0 * n)))


def _solve_2d(anchors: list[tuple[float, float, float]]) -> tuple[float, float] | None:
    """Linearised least squares for 3+ (x, y, d) anchors, refined with
    Gauss-Newton iterations so the estimate converges on the true minimum."""
    if len(anchors) < 3:
        return None
    x1, y1, d1 = anchors[0]
    a_rows: list[list[float]] = []
    b_rows: list[float] = []
    for x, y, d in anchors[1:]:
        a_rows.append([2 * (x - x1), 2 * (y - y1)])
        b_rows.append(
            (d1**2 - d**2) - (x1**2 + y1**2) + (x**2 + y**2)
        )
    # Normal equations: (AᵀA)⁻¹ Aᵀb
    a11 = sum(r[0] * r[0] for r in a_rows)
    a12 = sum(r[0] * r[1] for r in a_rows)
    a22 = sum(r[1] * r[1] for r in a_rows)
    b1 = sum(r[0] * b for r, b in zip(a_rows, b_rows))
    b2 = sum(r[1] * b for r, b in zip(a_rows, b_rows))
    det = a11 * a22 - a12 * a12
    if abs(det) < 1e-9:
        return None
    px = (a22 * b1 - a12 * b2) / det
    py = (a11 * b2 - a12 * b1) / det

    # Gauss-Newton refinement.
    for _ in range(10):
        j_rows: list[list[float]] = []
        r_rows: list[float] = []
        for x, y, d in anchors:
            est = ((px - x) ** 2 + (py - y) ** 2) ** 0.5
            if est < 1e-6:
                continue
            j_rows.append([(px - x) / est, (py - y) / est])
            r_rows.append(d - est)
        if len(j_rows) < 3:
            break
        j11 = sum(r[0] * r[0] for r in j_rows)
        j12 = sum(r[0] * r[1] for r in j_rows)
        j22 = sum(r[1] * r[1] for r in j_rows)
        k1 = sum(r[0] * res for r, res in zip(j_rows, r_rows))
        k2 = sum(r[1] * res for r, res in zip(j_rows, r_rows))
        jdet = j11 * j22 - j12 * j12
        if abs(jdet) < 1e-12:
            break
        step_x = (j22 * k1 - j12 * k2) / jdet
        step_y = (j11 * k2 - j12 * k1) / jdet
        if abs(step_x) + abs(step_y) < 1e-6:
            break
        px += step_x
        py += step_y
    return px, py


def solve_locations(
    exports: Iterable[dict],
    *,
    sensors: dict[str, tuple[float, float]],
    p0: float = _DEFAULT_P0,
    n: float = _DEFAULT_N,
) -> dict:
    """Trilaterate per-BSSID observations from several sensor exports.

    ``sensors`` maps export sensor names to (x, y) anchor coordinates.
    Targets observed by fewer than 3 positioned anchors are reported with
    ``located: false`` and the anchor count, never guessed at.
    """
    by_target: dict[str, dict[str, dict]] = {}
    for export in exports:
        if not isinstance(export, dict):
            continue
        sensor = str(export.get("sensor") or "unknown")
        if sensor not in sensors:
            continue
        observations = export.get("observations")
        if not isinstance(observations, dict):
            continue
        for mac, obs in observations.items():
            if not isinstance(mac, str) or not isinstance(obs, dict):
                continue
            rssi = obs.get("signal_mean_dbm")
            if not isinstance(rssi, (int, float)):
                continue
            by_target.setdefault(mac, {})[sensor] = {
                "rssi": int(rssi),
                "ssids": obs.get("ssids") or [],
                "vendor": obs.get("vendor"),
            }

    results: dict[str, dict] = {}
    for mac, readings in sorted(by_target.items()):
        anchors = [
            (sensors[name][0], sensors[name][1], rssi_to_distance(item["rssi"], p0=p0, n=n))
            for name, item in sorted(readings.items())
            if name in sensors
        ]
        entry: dict = {
            "bssid": mac,
            "ssids": sorted({s for item in readings.values() for s in item["ssids"]}),
            "vendor": next(
                (item["vendor"] for item in readings.values() if item.get("vendor")),
                None,
            ),
            "anchors": len(anchors),
            "readings": {name: readings[name]["rssi"] for name in sorted(readings)},
            "located": False,
            "x": None,
            "y": None,
        }
        position = _solve_2d(anchors) if len(anchors) >= 3 else None
        if position is not None:
            entry["located"] = True
            entry["x"] = round(position[0], 2)
            entry["y"] = round(position[1], 2)
            entry["residual"] = round(
                _residual(anchors, position), 2
            )
        results[mac] = entry
    return results


def _residual(anchors: list[tuple[float, float, float]], position: tuple[float, float]) -> float:
    total = 0.0
    for x, y, d in anchors:
        estimated = ((position[0] - x) ** 2 + (position[1] - y) ** 2) ** 0.5
        total += abs(estimated - d)
    return total / len(anchors)


def sensors_from_config(config: Config) -> dict[str, tuple[float, float]]:
    """Anchor map {name: (x, y)} from location.sensors entries."""
    anchors: dict[str, tuple[float, float]] = {}
    for sensor in config.location.sensors:
        if not isinstance(sensor, dict):
            continue
        name = sensor.get("name")
        x, y = sensor.get("x"), sensor.get("y")
        if isinstance(name, str) and isinstance(x, (int, float)) and isinstance(y, (int, float)):
            anchors[str(name)] = (float(x), float(y))
    return anchors
