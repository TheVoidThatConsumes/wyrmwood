from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable

from wyrm.alerts import append_alerts
from wyrm.config import Config
from .detector import Alert, Detector, process_pcap_full
from .devices import DeviceStore, build_device_events, device_store_path
from .outbox import Outbox
from .rf import process_pcap as process_rf_pcap
from .sinks import emit
from .system import capture_interfaces
from .throttle import TypeThrottle
from wyrm.util import mac_norm, now_iso

LOG = logging.getLogger("wyrm_ids.watchdog")

_QUARANTINE_AFTER = 3
# Corrupt-pcap failure counters, keyed by filename. Reset on success.
_failures: dict[str, int] = {}

# Recent alerts are kept for wall-clock minutes even though cross-radio
# suppression only looks a couple of seconds back: a slow host may process a
# backlog of pcaps long after their event timestamps.
_RECENT_ALERT_RETENTION_SECONDS = 300.0
_RECENT_ALERT_MAX_ENTRIES = 10000


def _alert_epoch(alert: Alert) -> float | None:
    """Parse an alert's own event timestamp to epoch seconds."""
    for value in (alert.timestamp, alert.last_seen, alert.first_seen):
        if not value:
            continue
        try:
            parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            continue
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        try:
            return parsed.timestamp()
        except (OverflowError, OSError, ValueError):
            continue
    return None


def _dedupe_key(alert: Alert) -> tuple:
    return (
        str(alert.type or "").upper(),
        mac_norm(alert.src_mac) or "",
        mac_norm(alert.bssid) or "",
        alert.ssid or "",
    )


class CrossRadioDeduper:
    """Process-wide recent-alert index for multi-radio capture.

    The detector already suppresses repeats within one interface, so this
    layer only drops an alert when the same key was admitted from a different
    interface within the window. Every admitted alert refreshes the key, so
    the newest event time is always the comparison point. Suppressed alerts
    do not refresh it: the emitted copy stays canonical.
    """

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: OrderedDict[tuple, tuple[float, str, float]] = OrderedDict()
        self.suppressed = 0

    def reset(self) -> None:
        with self._lock:
            self._entries.clear()
            self.suppressed = 0

    def _prune(self, now: float) -> None:
        cutoff = now - _RECENT_ALERT_RETENTION_SECONDS
        while self._entries:
            _, (_, _, stored_at) = next(iter(self._entries.items()))
            if stored_at >= cutoff:
                break
            self._entries.popitem(last=False)
        while len(self._entries) > _RECENT_ALERT_MAX_ENTRIES:
            self._entries.popitem(last=False)

    def filter(
        self,
        alerts: Iterable[Alert],
        interface: str,
        window_seconds: float,
    ) -> tuple[list[Alert], int]:
        """Return admitted alerts and the number suppressed by this call."""
        items = list(alerts)
        try:
            window = float(window_seconds)
        except (TypeError, ValueError):
            window = 0.0
        if window <= 0 or not items:
            return items, 0

        kept: list[Alert] = []
        dropped = 0
        for alert in items:
            key = _dedupe_key(alert)
            now = self._clock()
            event_ts = _alert_epoch(alert)
            if event_ts is None:
                event_ts = now
            with self._lock:
                self._prune(now)
                previous = self._entries.get(key)
                if previous is not None:
                    previous_ts, previous_interface, _ = previous
                    if (
                        previous_interface != interface
                        and abs(event_ts - previous_ts) <= window
                    ):
                        self.suppressed += 1
                        dropped += 1
                        continue
                    self._entries[key] = (event_ts, interface, now)
                    self._entries.move_to_end(key)
                else:
                    self._entries[key] = (event_ts, interface, now)
            kept.append(alert)
        return kept, dropped


_cross_radio_deduper = CrossRadioDeduper()


def reset_cross_radio_dedupe() -> None:
    """Clear the process-wide cross-radio alert index."""
    _cross_radio_deduper.reset()


def pcap_interface(config: Config, pcap: Path) -> str:
    """Capture interface for a spool pcap.

    The capture supervisor names files ``<interface>-live-<stamp>.pcap``.
    Configured interfaces are matched first; otherwise the prefix before the
    ``-live-`` marker is used. Captures from another producer fall back to the
    primary interface.
    """
    name = pcap.name
    for interface in capture_interfaces(config):
        if name.startswith(f"{interface}-live-"):
            return interface
    head, marker, _ = name.partition("-live-")
    if marker and head:
        return head
    return config.interface


def _safe_mtime(path: Path) -> float:
    try:
        return path.stat().st_mtime
    except OSError:
        return 0.0


def process_once(
    config: Config, *, force: bool = False, detector: Detector | None = None,
    throttle: TypeThrottle | None = None,
) -> tuple[int, int]:
    spool = Path(config.spool_dir)
    if not spool.exists():
        return 0, 0

    files = sorted(
        list(spool.glob("*.pcap")) + list(spool.glob("*.cap")),
        key=_safe_mtime,
    )
    if not files:
        return 0, 0

    newest = files[-1]
    processed = 0
    total_alerts = 0

    for pcap in files:
        done = pcap.with_name(pcap.name + ".done")
        if done.exists():
            continue

        age = time.time() - _safe_mtime(pcap)
        if not force:
            # Never parse the file tcpdump may still be writing. Once it
            # rotates, the old file is no longer newest and gets processed.
            if pcap == newest:
                continue
            if age < config.capture.settle_seconds:
                continue

        try:
            store = DeviceStore(device_store_path(config))
            known_devices = store.devices
        except Exception as exc:
            LOG.warning("device store unavailable: %s", exc)
            store = None
            known_devices = {}
        try:
            result = process_pcap_full(
                str(pcap),
                config.detection,
                default_channel=config.channel,
                known_devices=known_devices,
                state_dir=config.state_dir,
                detector=detector,
            )
            frames = result["frames"]
        except Exception as exc:  # corrupt/partial pcap: retry, then quarantine
            count = _failures.get(pcap.name, 0) + 1
            _failures[pcap.name] = count
            LOG.warning(
                "could not process %s: %s (%d/%d)",
                pcap.name,
                exc,
                count,
                _QUARANTINE_AFTER,
            )
            if count >= _QUARANTINE_AFTER:
                bad = pcap.with_name(pcap.name + ".bad")
                try:
                    pcap.rename(bad)
                except OSError as rename_exc:
                    LOG.warning("could not quarantine %s: %s", pcap.name, rename_exc)
                else:
                    LOG.error("quarantined unprocessable pcap: %s", bad)
                _failures.pop(pcap.name, None)
            continue
        _failures.pop(pcap.name, None)

        interface = pcap_interface(config, pcap)
        # Two radios hear the same frame; keep one copy of the resulting alert.
        # This runs before the per-type throttle so a duplicate never consumes
        # a token that belongs to a genuine alert on its own interface.
        alerts, cross_radio_deduped = _cross_radio_deduper.filter(
            result["alerts"],
            interface,
            config.detection.cross_radio_dedupe_seconds,
        )

        # Per-type rate/burst buckets keep any detection loop from flooding
        # the local JSONL and sinks (audit §2.2 component 6). The throttle is
        # reused across pcaps (and across run_watchdog iterations) so a flood
        # spread over several capture files cannot regain a fresh burst.
        if throttle is None:
            throttle = TypeThrottle(
                allow_bssids=set(config.detection.rogue_ap_allowlist)
            )
        alerts = throttle.filter(alerts)
        devices_seen = len(result["devices"])
        device_events: list[dict] = []
        if store is not None:
            try:
                now = now_iso()
                changed_macs = store.merge(result["devices"], now)
                targets = set(changed_macs)
                if config.outputs.oculi_url:
                    targets |= store.refresh_due(set(result["devices"]), now)
                if store.dirty:
                    store.save()
                if targets and config.outputs.oculi_url:
                    device_events = build_device_events(config, macs=targets)
            except Exception:
                LOG.exception("device store update failed for %s", pcap.name)

        written = append_alerts(alerts, config.alert_file)
        sink_results = emit(alerts, config)
        rf_events: list[dict] = []
        if config.rf.enabled and config.outputs.oculi_url:
            try:
                rf_events = process_rf_pcap(str(pcap), config)
            except Exception:
                LOG.exception("RF analysis failed for %s", pcap.name)
        queued = 0
        device_queued = 0
        rf_queued = 0
        if config.outputs.oculi_url:
            try:
                outbox = Outbox.from_config(config)
                try:
                    queued = outbox.enqueue(alerts, config)
                    device_queued = outbox.enqueue_events(device_events, config)
                    rf_queued = outbox.enqueue_events(rf_events, config)
                finally:
                    outbox.close()
            except Exception as exc:
                # Do not mark the pcap done: local alerts are durable, but the
                # delivery record is not. A retry will re-use the same stable ids.
                LOG.exception("outbox enqueue failed for %s: %s", pcap.name, exc)
                continue
            if store is not None and device_events:
                try:
                    store.mark_emitted(
                        {event["entities"]["mac"] for event in device_events},
                        now_iso(),
                    )
                    store.save()
                except Exception:
                    LOG.exception(
                        "device emission bookkeeping failed for %s", pcap.name
                    )
        payload = (
            json.dumps(
                {
                    "processed_at": now_iso(),
                    "alerts": written,
                    "frames": frames,
                    "throttled": throttle.dropped,
                    "throttled_entities": dict(
                        throttle.dropped_by_entity.most_common(20)
                    ),
                    "devices_seen": devices_seen,
                    "devices_queued": device_queued,
                    "outbox_queued": queued,
                    "rf_events": len(rf_events),
                    "rf_queued": rf_queued,
                    "sinks": sink_results,
                    "pcap": pcap.name,
                    "interface": interface,
                    "cross_radio_deduped": cross_radio_deduped,
                },
                sort_keys=True,
            )
            + "\n"
        )
        tmp = done.with_name(done.name + ".tmp")
        tmp.write_text(payload, encoding="utf-8")
        os.replace(tmp, done)
        processed += 1
        total_alerts += written
        LOG.info(
            "%s [%s]: %d alert(s) deduped=%d outbox=%d devices=%d rf=%d/%d sinks=%s",
            pcap.name,
            interface,
            written,
            cross_radio_deduped,
            queued,
            device_queued,
            len(rf_events),
            rf_queued,
            sink_results,
        )

    return processed, total_alerts


def run_watchdog(config: Config, *, interval: float = 2.0, once: bool = False) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    def new_detector() -> Detector:
        try:
            known = DeviceStore(device_store_path(config)).devices
        except Exception:
            known = {}
        return Detector(
            config.detection,
            default_channel=config.channel,
            known_devices=known,
            state_path=Path(config.state_dir) / "detector-state.json",
        )

    if once:
        processed, alerts = process_once(
            config, force=True, detector=new_detector()
        )
        print(f"processed={processed} alerts={alerts}")
        return 0

    LOG.info(
        "watching %s (interval=%.1fs, window=%ss)",
        config.spool_dir,
        interval,
        config.detection.window_seconds,
    )
    detector = new_detector()
    throttle = TypeThrottle(
        allow_bssids=set(config.detection.rogue_ap_allowlist)
    )
    try:
        while True:
            try:
                process_once(config, detector=detector, throttle=throttle)
            except Exception:
                LOG.exception("watchdog pass failed; retrying")
            time.sleep(interval)
    except KeyboardInterrupt:
        LOG.info("stopping")
        return 0
