"""Statistical behavioral baselines for management-frame rates.

One completed pcap pass is one sample. The baseline keeps an exponentially
weighted mean/variance per BSSID or source MAC, per metric, and per UTC
time-of-day bucket, so a sensor learns the normal rhythm of a site instead of
comparing every pass to one global average.

The state file is bounded (entry cap plus stale-bucket expiry) and is written
atomically with mode 0600. A corrupt or unsupported file loads as an empty
baseline rather than breaking detection.
"""
from __future__ import annotations

import json
import math
import os
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from wyrm.config import Config, DetectionConfig
from wyrm.util import mac_norm, ts_to_iso

BASELINES_FILENAME = "baselines.json"
BASELINES_SCHEMA_VERSION = 1
BASELINE_STALE_DAYS = 30
BASELINE_MIN_COUNT = 5

BSSID_METRICS = (
    "beacons",
    "deauth_disassoc",
    "probes",
    "assoc_auth",
    "unique_clients",
)
MAC_METRICS = ("probe_total",)

METRIC_ALERT_TYPES = {
    "beacons": "BEACON_RATE_ANOMALY",
    "deauth_disassoc": "DEAUTH_RATE_ANOMALY",
    "probes": "PROBE_BEHAVIOR_ANOMALY",
    "probe_total": "PROBE_BEHAVIOR_ANOMALY",
    "assoc_auth": "CLIENT_CHURN_ANOMALY",
    "unique_clients": "CLIENT_CHURN_ANOMALY",
}

# Alert types are a second, independent observation source. Taking the
# maximum of the device counters and the alert count means a threshold-
# crossing alert cannot double-count frames that were already counted from
# the per-pass device summary.
_ALERT_METRICS = {
    "BEACON_FLOOD": "beacons",
    "DEAUTH_FLOOD": "deauth_disassoc",
    "DISASSOC_FLOOD": "deauth_disassoc",
    "DEAUTH": "deauth_disassoc",
    "DISASSOC": "deauth_disassoc",
    "DEAUTH_UNPROTECTED": "deauth_disassoc",
    "DISASSOC_UNPROTECTED": "deauth_disassoc",
    "PROBE_FLOOD": "probes",
    "ASSOC_FLOOD": "assoc_auth",
    "AUTH_FLOOD": "assoc_auth",
    "WPS_BRUTE": "assoc_auth",
}

_EWMA_ALPHA = 0.2
_EPSILON = 1e-9
_BROADCAST_MACS = {
    "ff:ff:ff:ff:ff:ff",
    "00:00:00:00:00:00",
}


def _detection_config(config: Config | DetectionConfig) -> DetectionConfig:
    detection = getattr(config, "detection", None)
    return detection if isinstance(detection, DetectionConfig) else config


def _as_count(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return max(0, value)
    if isinstance(value, float) and value.is_integer():
        return max(0, int(value))
    return 0


def _as_float(value: Any, default: float = 0.0) -> float:
    if isinstance(value, bool):
        return default
    try:
        number = float(value)
    except (OverflowError, TypeError, ValueError):
        return default
    return number if math.isfinite(number) else default


def _normalize_mac(value: Any) -> str | None:
    mac = mac_norm(value if isinstance(value, str) else None)
    if not mac or mac in _BROADCAST_MACS:
        return None
    parts = mac.split(":")
    if len(parts) != 6 or any(len(part) != 2 for part in parts):
        return None
    try:
        int(mac.replace(":", ""), 16)
    except ValueError:
        return None
    if mac.count(":") != 5:
        return None
    return mac


def _alert_field(alert: Any, field: str) -> Any:
    if isinstance(alert, dict):
        return alert.get(field)
    return getattr(alert, field, None)


def _epoch(now: float | int | str | datetime | None) -> float:
    if now is None:
        return time.time()
    if isinstance(now, datetime):
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        return now.timestamp()
    if isinstance(now, str):
        try:
            return datetime.fromisoformat(now.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return time.time()
    try:
        return float(now)
    except (OverflowError, TypeError, ValueError):
        return time.time()


class Baselines:
    """Persistent per-BSSID / per-MAC management-frame rate baselines."""

    def __init__(
        self,
        config: Config | DetectionConfig,
        *,
        state_dir: str | os.PathLike[str] | None = None,
        path: str | os.PathLike[str] | None = None,
    ) -> None:
        detection = _detection_config(config)
        self.enabled = bool(detection.detect_behavioral_baselines)
        self.threshold_z = float(detection.baseline_threshold_z)
        self.min_observations = int(detection.baseline_min_observations)
        self.buckets = max(1, int(detection.baseline_buckets))
        self.max_entries = max(1, int(detection.baseline_max_entries))
        self.bucket_seconds = 86400.0 / self.buckets
        self.entries: dict[str, dict[str, Any]] = {}
        self._dirty = False
        if path is not None:
            self.path = Path(path)
        else:
            directory = state_dir
            if directory is None:
                directory = getattr(config, "state_dir", None)
            if not isinstance(directory, (str, os.PathLike)) or not str(directory):
                raise ValueError("Baselines requires config.state_dir, state_dir, or path")
            self.path = Path(directory) / BASELINES_FILENAME
        self._load()

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------
    def _load(self) -> None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if (
            not isinstance(data, dict)
            or data.get("schema_version") != BASELINES_SCHEMA_VERSION
            or not isinstance(data.get("entries"), dict)
        ):
            return
        entries: dict[str, dict[str, Any]] = {}
        for key, raw in data["entries"].items():
            if not isinstance(key, str) or not isinstance(raw, dict):
                continue
            kind = raw.get("kind")
            mac = _normalize_mac(raw.get("mac"))
            if kind not in {"bssid", "mac"} or mac is None:
                continue
            expected_prefix = f"{kind}:"
            if not key.startswith(expected_prefix):
                continue
            raw_buckets = raw.get("buckets")
            if not isinstance(raw_buckets, dict):
                continue
            buckets: dict[str, dict[str, Any]] = {}
            for bucket_key, raw_bucket in raw_buckets.items():
                if not isinstance(bucket_key, str) or not isinstance(raw_bucket, dict):
                    continue
                try:
                    bucket_index = int(bucket_key)
                except ValueError:
                    continue
                if bucket_index < 0:
                    continue
                raw_metrics = raw_bucket.get("metrics")
                if not isinstance(raw_metrics, dict):
                    continue
                metrics: dict[str, dict[str, float | int]] = {}
                for metric, raw_stats in raw_metrics.items():
                    if metric not in BSSID_METRICS and metric not in MAC_METRICS:
                        continue
                    if not isinstance(raw_stats, dict):
                        continue
                    mean = _as_float(raw_stats.get("mean"))
                    variance = _as_float(raw_stats.get("var"))
                    samples = _as_count(raw_stats.get("n"))
                    if variance < 0 or samples < 1:
                        continue
                    metrics[metric] = {
                        "mean": mean,
                        "var": variance,
                        "n": samples,
                    }
                if not metrics:
                    continue
                buckets[bucket_key] = {
                    "last_seen": _as_float(raw_bucket.get("last_seen")),
                    "metrics": metrics,
                }
            if not buckets:
                continue
            first_seen = _as_float(raw.get("first_seen"))
            last_seen = _as_float(raw.get("last_seen"))
            entries[f"{kind}:{mac}"] = {
                "kind": kind,
                "mac": mac,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "buckets": buckets,
            }
        if len(entries) > self.max_entries:
            ordered = sorted(
                entries.items(),
                key=lambda item: _as_float(item[1].get("last_seen")),
                reverse=True,
            )
            entries = dict(ordered[: self.max_entries])
        self.entries = entries

    def save(self) -> None:
        """Atomically persist the baseline; a disabled feature never writes."""
        if not self.enabled:
            return
        payload = {
            "schema_version": BASELINES_SCHEMA_VERSION,
            "entries": self.entries,
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.path.parent),
            prefix=".baselines.",
            suffix=".tmp",
        )
        tmp = Path(tmp_name)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2, sort_keys=True)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
            os.chmod(self.path, 0o600)
            self._dirty = False
        except Exception:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise

    @property
    def dirty(self) -> bool:
        return self._dirty

    # ------------------------------------------------------------------
    # Observation model
    # ------------------------------------------------------------------
    def bucket_for(self, now: float | int | str | datetime | None = None) -> int:
        """UTC time-of-day bucket index for an instant."""
        seconds = _epoch(now) % 86400.0
        index = int(seconds // self.bucket_seconds)
        return min(self.buckets - 1, max(0, index))

    def cold_start(
        self,
        key: str,
        metric: str | None = None,
        bucket: int | None = None,
        *,
        now: float | int | str | datetime | None = None,
    ) -> bool:
        """True while a key/metric/bucket has too few samples to score.

        With only ``key`` supplied, the entry is cold until at least one of
        its metric buckets has reached ``min_observations``.
        """
        entry = self.entries.get(key)
        if entry is None:
            raw_mac = _normalize_mac(key if isinstance(key, str) else None)
            if raw_mac is not None:
                for candidate in (f"bssid:{raw_mac}", f"mac:{raw_mac}"):
                    if candidate in self.entries:
                        entry = self.entries[candidate]
                        break
        if entry is None:
            return True
        if metric is None:
            return (
                max(
                    (
                        int(stats.get("n", 0))
                        for bucket_entry in entry["buckets"].values()
                        for stats in bucket_entry["metrics"].values()
                    ),
                    default=0,
                )
                < self.min_observations
            )
        if bucket is None and now is None:
            return (
                max(
                    (
                        int(bucket_entry["metrics"].get(metric, {}).get("n", 0))
                        for bucket_entry in entry["buckets"].values()
                    ),
                    default=0,
                )
                < self.min_observations
            )
        bucket_index = bucket if bucket is not None else self.bucket_for(now)
        stats = (
            entry["buckets"]
            .get(str(bucket_index), {})
            .get("metrics", {})
            .get(metric)
        )
        return stats is None or int(stats.get("n", 0)) < self.min_observations

    def observe_pcap(
        self,
        result: dict[str, Any],
        now: float | int | str | datetime | None = None,
    ) -> list[dict[str, Any]]:
        """Fold one completed pcap pass into the baseline and return anomalies.

        Each ``(key, metric)`` pair is aggregated before scoring, so a pass
        updates every bucket exactly once even when device counters and
        alerts describe the same frames.
        """
        if not isinstance(result, dict):
            return []
        timestamp = _epoch(now)
        bucket = self.bucket_for(timestamp)
        observations = self._extract_observations(result)
        anomalies: list[dict[str, Any]] = []
        for key, kind, mac, metrics in observations:
            entry = self._entry_for(key, kind, mac, timestamp)
            bucket_entry = entry["buckets"].setdefault(
                str(bucket),
                {"last_seen": timestamp, "metrics": {}},
            )
            bucket_entry["last_seen"] = timestamp
            entry["last_seen"] = timestamp
            for metric, count in metrics.items():
                stats = bucket_entry["metrics"].get(metric)
                if (
                    stats is not None
                    and int(stats["n"]) >= self.min_observations
                    and count >= BASELINE_MIN_COUNT
                ):
                    z = (count - float(stats["mean"])) / math.sqrt(
                        float(stats["var"]) + _EPSILON
                    )
                    if z >= self.threshold_z:
                        anomalies.append(
                            self._anomaly(
                                key=key,
                                kind=kind,
                                mac=mac,
                                metric=metric,
                                count=count,
                                bucket=bucket,
                                stats=stats,
                                z=z,
                                timestamp=timestamp,
                            )
                        )
                self._update(bucket_entry["metrics"], metric, count)
            self._dirty = True
        self.prune(timestamp)
        anomalies.sort(key=lambda item: (item["type"], item["key"], item["metric"]))
        return anomalies

    def _entry_for(
        self, key: str, kind: str, mac: str, timestamp: float
    ) -> dict[str, Any]:
        entry = self.entries.get(key)
        if entry is None:
            entry = {
                "kind": kind,
                "mac": mac,
                "first_seen": timestamp,
                "last_seen": timestamp,
                "buckets": {},
            }
            self.entries[key] = entry
        return entry

    @staticmethod
    def _update(metrics: dict[str, dict[str, float | int]], metric: str, count: int) -> None:
        stats = metrics.get(metric)
        if stats is None:
            metrics[metric] = {
                "mean": float(count),
                "var": 0.0,
                "n": 1,
            }
            return
        mean = float(stats["mean"])
        variance = float(stats["var"])
        delta = count - mean
        stats["mean"] = mean + _EWMA_ALPHA * delta
        stats["var"] = max(
            0.0,
            (1.0 - _EWMA_ALPHA) * (variance + _EWMA_ALPHA * delta * delta),
        )
        stats["n"] = int(stats["n"]) + 1

    def _anomaly(
        self,
        *,
        key: str,
        kind: str,
        mac: str,
        metric: str,
        count: int,
        bucket: int,
        stats: dict[str, float | int],
        z: float,
        timestamp: float,
    ) -> dict[str, Any]:
        return {
            "type": METRIC_ALERT_TYPES[metric],
            "key": key,
            "kind": kind,
            "mac": mac,
            "src_mac": mac,
            "bssid": mac if kind == "bssid" else None,
            "metric": metric,
            "count": count,
            "mean": round(float(stats["mean"]), 6),
            "variance": round(float(stats["var"]), 6),
            "z": round(z, 4),
            "samples": int(stats["n"]),
            "bucket": bucket,
            "bucket_count": self.buckets,
            "bucket_seconds": round(self.bucket_seconds, 3),
            "threshold_z": self.threshold_z,
            "min_count": BASELINE_MIN_COUNT,
            "severity": "medium",
            "first_seen": ts_to_iso(timestamp),
            "last_seen": ts_to_iso(timestamp),
        }

    def _extract_observations(
        self, result: dict[str, Any]
    ) -> list[tuple[str, str, str, dict[str, int]]]:
        """Build one count row per BSSID and source MAC for this pass."""
        bssid_counts: dict[str, dict[str, int]] = {}
        mac_counts: dict[str, dict[str, int]] = {}
        bssid_clients: dict[str, set[str]] = {}
        activity = result.get("bssid_activity")
        devices = result.get("devices")

        def bssid_row(bssid: str) -> dict[str, int]:
            return bssid_counts.setdefault(
                bssid, {metric: 0 for metric in BSSID_METRICS}
            )

        def add_bssid_count(bssid: str, metric: str, count: int) -> None:
            row = bssid_row(bssid)
            row[metric] = max(row[metric], count)

        def add_client(bssid: str, client: Any) -> None:
            mac = _normalize_mac(client)
            if mac is None or mac == bssid:
                return
            bssid_clients.setdefault(bssid, set()).add(mac)

        if isinstance(activity, dict):
            for raw_bssid, item in activity.items():
                if not isinstance(item, dict):
                    continue
                bssid = _normalize_mac(raw_bssid)
                if bssid is None:
                    continue
                row = bssid_row(bssid)
                for metric in BSSID_METRICS:
                    if metric == "unique_clients":
                        continue
                    row[metric] = max(row[metric], _as_count(item.get(metric)))
                unique = item.get("unique_clients")
                if isinstance(unique, (list, tuple, set)):
                    for client in unique:
                        add_client(bssid, client)
                else:
                    row["unique_clients"] = max(
                        row["unique_clients"], _as_count(unique)
                    )

        if isinstance(devices, dict) and devices:
            for raw_mac, entry in devices.items():
                if not isinstance(entry, dict):
                    continue
                mac = _normalize_mac(raw_mac)
                if mac is None:
                    continue
                counters = entry.get("counters")
                counters = counters if isinstance(counters, dict) else entry
                probes = _as_count(counters.get("probes"))
                beacons = _as_count(counters.get("beacons"))
                is_ap = (
                    entry.get("kind") == "ap"
                    or beacons > 0
                    or bool(entry.get("ssids"))
                )
                if not is_ap or probes > 0:
                    mac_counts[mac] = {"probe_total": probes}
                if not is_ap:
                    continue
                bssid_row(mac)
                add_bssid_count(mac, "beacons", beacons)
                add_bssid_count(
                    mac,
                    "deauth_disassoc",
                    _as_count(counters.get("deauths_tx"))
                    + _as_count(counters.get("disassocs_tx")),
                )
                add_bssid_count(mac, "probes", probes)
                add_bssid_count(mac, "assoc_auth", _as_count(counters.get("assocs")))

        alerts = result.get("alerts")
        if isinstance(alerts, (list, tuple)):
            for alert in alerts:
                alert_type = _alert_field(alert, "type")
                if not isinstance(alert_type, str):
                    continue
                bssid = _normalize_mac(_alert_field(alert, "bssid"))
                src = _normalize_mac(_alert_field(alert, "src_mac"))
                dst = _normalize_mac(_alert_field(alert, "dst_mac"))
                metric = _ALERT_METRICS.get(alert_type)
                if metric is not None and bssid is not None:
                    # Alert payloads are a second observation source. A
                    # broadcast probe request falls back to the client's own
                    # MAC as its BSSID, so never invent a BSSID from that.
                    if (
                        alert_type == "PROBE_FLOOD"
                        and bssid == src
                        and bssid not in bssid_counts
                    ):
                        known_bssid = False
                    else:
                        known_bssid = True
                    if known_bssid:
                        add_bssid_count(
                            bssid, metric, _as_count(_alert_field(alert, "count"))
                        )
                        add_client(bssid, src)
                        add_client(bssid, dst)
                if alert_type == "PROBE_FLOOD" and src is not None:
                    row = mac_counts.setdefault(src, {"probe_total": 0})
                    row["probe_total"] = max(
                        row["probe_total"],
                        _as_count(_alert_field(alert, "count")),
                    )

        for bssid, clients in bssid_clients.items():
            row = bssid_row(bssid)
            row["unique_clients"] = max(row["unique_clients"], len(clients))

        observations: list[tuple[str, str, str, dict[str, int]]] = []
        for bssid, counts in sorted(bssid_counts.items()):
            observations.append((f"bssid:{bssid}", "bssid", bssid, counts))
        for mac, counts in sorted(mac_counts.items()):
            observations.append((f"mac:{mac}", "mac", mac, counts))
        return observations

    # ------------------------------------------------------------------
    # Bounding
    # ------------------------------------------------------------------
    def prune(
        self,
        now: float | int | str | datetime | None = None,
        *,
        max_age_days: int = BASELINE_STALE_DAYS,
    ) -> int:
        """Drop expired buckets and cap entries; return the number removed."""
        timestamp = _epoch(now)
        cutoff = timestamp - max(0, int(max_age_days)) * 86400
        removed = 0
        for key, entry in list(self.entries.items()):
            buckets = entry.get("buckets")
            if not isinstance(buckets, dict):
                del self.entries[key]
                removed += 1
                continue
            for bucket_key, bucket_entry in list(buckets.items()):
                if _as_float(bucket_entry.get("last_seen")) < cutoff:
                    del buckets[bucket_key]
                    removed += 1
            if not buckets:
                del self.entries[key]
                removed += 1
        if len(self.entries) > self.max_entries:
            ordered = sorted(
                self.entries.items(),
                key=lambda item: _as_float(item[1].get("last_seen")),
                reverse=True,
            )
            for key, _entry in ordered[self.max_entries :]:
                del self.entries[key]
                removed += 1
        if removed:
            self._dirty = True
        return removed
