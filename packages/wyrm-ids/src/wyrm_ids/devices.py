"""Bounded persistent device-timeline store (audit §2.2 layer 4).

The detector exports per-pass device observations (beaconed SSIDs, channels,
PMF state); the watchdog merges them here so timelines survive restarts and
future detections (fingerprinting, alias grouping, signal tracking) have a
state layer to build on — the first brick of Kismet's devicetracker role.
"""
from __future__ import annotations

import json
import os
import socket
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from wyrm.config import Config

DEVICES_SCHEMA_VERSION = 1
# Identified devices refresh their SIEM enrichment snapshot at most this
# often; material changes (including vendor) still ship immediately.
DEVICE_REFRESH_HOURS = 6.0
MAX_DEVICE_SSIDS = 32
MAX_DEVICE_COUNTERS = 32
# Hard cap enforced at merge time (not only by the daily prune) so a flood of
# spoofed source MACs cannot grow devices.json unbounded between prune runs.
MAX_DEVICES = 50_000


def device_store_path(config: Config) -> Path:
    return Path(config.state_dir) / "devices.json"


class DeviceStore:
    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        self.devices: dict[str, dict] = {}
        self._dirty = False
        self._load()

    def _load(self) -> None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if (
            not isinstance(data, dict)
            or data.get("schema_version") != DEVICES_SCHEMA_VERSION
        ):
            return
        devices = data.get("devices")
        if not isinstance(devices, dict):
            return
        for mac, entry in devices.items():
            if not isinstance(mac, str) or not isinstance(entry, dict):
                continue
            self.devices[mac] = {
                "ssids": set(entry.get("ssids") or []),
                "channels": {int(c) for c in entry.get("channels") or []},
                "pmf": entry.get("pmf"),
                "kind": entry.get("kind") or "ap",
                "first_seen": entry.get("first_seen"),
                "last_seen": entry.get("last_seen"),
                "last_emitted_at": entry.get("last_emitted_at"),
                "beacon_fingerprint": entry.get("beacon_fingerprint"),
                "rsn_digest": entry.get("rsn_digest"),
                "signal_mean_dbm": entry.get("signal_mean_dbm"),
                "vendor": entry.get("vendor"),
                "counters": entry.get("counters") or {},
            }

    def merge(self, observations: dict[str, dict], now: str) -> set[str]:
        """Fold one pass's observations in.

        Returns the MACs with a material inventory change: a new device, or
        a changed SSID/channel/kind/PMF/beacon fingerprint/RSN digest.
        Volatile telemetry (last_seen, counters, signal_mean_dbm) updates the
        store without counting as a change, so inventory events are not
        re-emitted every capture pass. Use ``store.dirty`` to decide whether
        a save is needed.
        """
        changed: set[str] = set()
        for mac, obs in observations.items():
            if not isinstance(mac, str) or not isinstance(obs, dict):
                continue
            entry = self.devices.get(mac)
            if entry is None:
                entry = {
                    "ssids": set(),
                    "channels": set(),
                    "pmf": None,
                    "kind": "ap",
                    "first_seen": now,
                    "last_seen": now,
                }
                self.devices[mac] = entry
                changed.add(mac)
                self._dirty = True
            before_ssids = set(entry["ssids"])
            before_channels = set(entry["channels"])
            before_pmf = entry.get("pmf")
            before_kind = entry.get("kind")
            before_fields = {
                field: entry.get(field)
                for field in ("beacon_fingerprint", "rsn_digest", "vendor")
            }
            entry["ssids"].update(str(s) for s in (obs.get("ssids") or []) if s)
            if len(entry["ssids"]) > MAX_DEVICE_SSIDS:
                entry["ssids"] = set(sorted(entry["ssids"])[:MAX_DEVICE_SSIDS])
            entry["channels"].update(int(c) for c in (obs.get("channels") or []))
            if len(entry["channels"]) > 64:
                entry["channels"] = set(sorted(entry["channels"])[:64])
            for field in ("beacon_fingerprint", "rsn_digest", "signal_mean_dbm", "vendor"):
                if field in obs:
                    entry[field] = obs[field]
            if "counters" in obs and isinstance(obs["counters"], dict):
                merged = entry.setdefault("counters", {})
                for key, value in obs["counters"].items():
                    if isinstance(value, int):
                        merged[str(key)] = int(merged.get(str(key), 0)) + int(value)
                if len(merged) > MAX_DEVICE_COUNTERS:
                    for key in sorted(merged)[: len(merged) - MAX_DEVICE_COUNTERS]:
                        merged.pop(key, None)
                self._dirty = True
            if obs.get("pmf") is not None:
                entry["pmf"] = bool(obs["pmf"])
            entry["kind"] = obs.get("kind") or entry["kind"]
            if entry.get("last_seen") != now:
                entry["last_seen"] = now
                self._dirty = True
            if (
                entry["ssids"] != before_ssids
                or entry["channels"] != before_channels
                or entry.get("pmf") != before_pmf
                or entry.get("kind") != before_kind
                or any(entry.get(f) != before_fields[f] for f in before_fields)
            ):
                changed.add(mac)
                self._dirty = True
        if len(self.devices) > MAX_DEVICES:
            for mac in self._eviction_order()[: len(self.devices) - MAX_DEVICES]:
                del self.devices[mac]
            self._dirty = True
        return changed

    def _eviction_order(self) -> list[str]:
        """MACs to evict first: randomized (locally administered) MACs, then
        oldest last_seen. A spoofed-MAC flood is randomized, so it is evicted
        before legitimate identified devices still within retention."""
        randomized = [mac for mac in self.devices if _is_locally_administered(mac)]
        rest = [
            mac for mac in self.devices if not _is_locally_administered(mac)
        ]
        rest.sort(key=lambda mac: str(self.devices[mac].get("last_seen") or ""))
        return randomized + rest

    @property
    def dirty(self) -> bool:
        """True when the in-memory store has unsaved updates (including
        volatile telemetry that does not count as an inventory change)."""
        return self._dirty

    def refresh_due(
        self,
        observed: set[str],
        now: str,
        *,
        hours: float = DEVICE_REFRESH_HOURS,
    ) -> set[str]:
        """Observed, identified devices whose enrichment snapshot is stale."""
        parsed = datetime.fromisoformat(now.replace("Z", "+00:00"))
        cutoff = (parsed - timedelta(hours=hours)).isoformat().replace(
            "+00:00", "Z"
        )
        due: set[str] = set()
        for mac in observed:
            if _is_locally_administered(mac):
                continue
            entry = self.devices.get(mac)
            if entry is None:
                continue
            last = entry.get("last_emitted_at")
            if not last or str(last) < cutoff:
                due.add(mac)
        return due

    def mark_emitted(self, macs: set[str], now: str) -> None:
        """Record that these devices' snapshots were handed to the outbox."""
        for mac in macs:
            entry = self.devices.get(mac)
            if entry is not None:
                entry["last_emitted_at"] = now
        self._dirty = True

    def prune(self, max_age_days: int, max_devices: int) -> int:
        """Drop devices unseen for max_age_days, then cap the store size."""
        cutoff = (
            (datetime.now(timezone.utc) - timedelta(days=max_age_days))
            .isoformat()
            .replace("+00:00", "Z")
        )
        removed = 0
        for mac in list(self.devices):
            last = self.devices[mac].get("last_seen")
            if not last or str(last) < cutoff:
                del self.devices[mac]
                removed += 1
        if len(self.devices) > max_devices:
            for mac in self._eviction_order()[: len(self.devices) - max_devices]:
                del self.devices[mac]
                removed += 1
        return removed

    def save(self) -> None:
        payload = {
            "schema_version": DEVICES_SCHEMA_VERSION,
            "devices": {
                mac: {
                    "ssids": sorted(entry["ssids"]),
                    "channels": sorted(entry["channels"]),
                    "pmf": entry["pmf"],
                    "kind": entry["kind"],
                    "first_seen": entry["first_seen"],
                    "last_seen": entry["last_seen"],
                    "last_emitted_at": entry.get("last_emitted_at"),
                    "beacon_fingerprint": entry.get("beacon_fingerprint"),
                    "rsn_digest": entry.get("rsn_digest"),
                    "signal_mean_dbm": entry.get("signal_mean_dbm"),
                    "vendor": entry.get("vendor"),
                    "counters": entry.get("counters") or {},
                }
                for mac, entry in sorted(self.devices.items())
            },
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.path.parent), prefix=".devices.", suffix=".tmp"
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

    def stats(self) -> dict:
        randomized = sum(
            1 for mac in self.devices if _is_locally_administered(mac)
        )
        return {
            "devices": len(self.devices),
            "identified": len(self.devices) - randomized,
            "randomized": randomized,
            "path": str(self.path),
        }


def prune_device_store(
    config: Config,
    *,
    max_age_days: int,
    max_devices: int,
) -> dict:
    """Retention hook: prune the device store; never creates it."""
    path = device_store_path(config)
    if not path.exists():
        return {"path": str(path), "removed": 0, "remaining": 0}
    store = DeviceStore(path)
    before = len(store.devices)
    removed = store.prune(max_age_days, max_devices)
    if removed:
        store.save()
    return {"path": str(path), "removed": removed, "remaining": before - removed}


def _is_locally_administered(mac: str) -> bool:
    """True for privacy-randomized (locally administered) MAC addresses.

    The second hex digit of the first octet carries the U/L bit; phones that
    rotate probe MACs set it, so their identities never repeat. They stay in
    the local device store but are noise in the SIEM and are not shipped.
    """
    try:
        return (int(mac[1], 16) & 0b0010) != 0
    except (IndexError, ValueError):
        return False


def build_device_events(
    config: Config,
    *,
    macs: set[str] | None = None,
    timestamp: str | None = None,
) -> list[dict]:
    """Build Oculi inventory events for changed Wi-Fi observations.

    ``macs`` limits the batch to devices observed in the pcap that just
    changed the store. The full store is used when omitted. Randomized
    (locally administered) MACs are skipped: they rotate and cannot identify
    a device, so they never reach the SIEM.
    """
    from wyrm.contracts import device_event

    store = DeviceStore(device_store_path(config))
    selected = (
        {mac.lower() for mac in macs}
        if macs is not None else set(store.devices)
    )
    host = config.outputs.oculi_host or socket.gethostname()
    base = config.outputs.sensor_id
    sensor_id = f"{base}-wifi" if base else None
    events: list[dict] = []
    for mac in sorted(selected):
        entry = store.devices.get(mac)
        # A locally administered address is usually a rotating client, but a
        # legitimate multi-BSSID AP or a rogue AP can also use one. Keep APs.
        if _is_locally_administered(mac) and (entry or {}).get("kind") != "ap":
            continue
        if entry is None:
            continue
        events.append(
            device_event(
                host=host,
                timestamp=timestamp or entry.get("last_seen"),
                mac=mac,
                kind=entry.get("kind") or "ap",
                vendor=entry.get("vendor"),
                ssids=sorted(entry.get("ssids") or []),
                channels=sorted(entry.get("channels") or []),
                pmf=entry.get("pmf"),
                first_seen=entry.get("first_seen"),
                last_seen=entry.get("last_seen"),
                beacon_fingerprint=entry.get("beacon_fingerprint"),
                rsn_digest=entry.get("rsn_digest"),
                signal_mean_dbm=entry.get("signal_mean_dbm"),
                counters=entry.get("counters") or {},
                sensor_id=sensor_id,
            )
        )
    return events
