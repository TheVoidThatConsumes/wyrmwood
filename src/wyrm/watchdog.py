from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path

from .alerts import append_alerts
from .config import Config
from .detector import process_pcap_full
from .devices import DeviceStore, build_device_events, device_store_path
from .outbox import Outbox
from .rf import process_pcap as process_rf_pcap
from .sinks import emit
from .throttle import TypeThrottle
from .util import now_iso

LOG = logging.getLogger("wyrm.watchdog")

_QUARANTINE_AFTER = 3
# Corrupt-pcap failure counters, keyed by filename. Reset on success.
_failures: dict[str, int] = {}


def _safe_mtime(path: Path) -> float:
    try:
        return path.stat().st_mtime
    except OSError:
        return 0.0


def process_once(config: Config, *, force: bool = False) -> tuple[int, int]:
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
            )
            alerts = result["alerts"]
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

        # Per-type rate/burst buckets keep any detection loop from flooding
        # the local JSONL and sinks (audit §2.2 component 6).
        throttle = TypeThrottle()
        alerts = throttle.filter(alerts)
        devices_seen = len(result["devices"])
        device_events: list[dict] = []
        if store is not None:
            try:
                now = now_iso()
                changed_macs = store.merge(result["devices"], now)
                targets = set(changed_macs)
                if config.outputs.ocelli_url:
                    targets |= store.refresh_due(set(result["devices"]), now)
                if store.dirty:
                    store.save()
                if targets and config.outputs.ocelli_url:
                    device_events = build_device_events(config, macs=targets)
            except Exception:
                LOG.exception("device store update failed for %s", pcap.name)

        written = append_alerts(alerts, config.alert_file)
        sink_results = emit(alerts, config)
        rf_events: list[dict] = []
        if config.rf.enabled and config.outputs.ocelli_url:
            try:
                rf_events = process_rf_pcap(str(pcap), config)
            except Exception:
                LOG.exception("RF analysis failed for %s", pcap.name)
        queued = 0
        device_queued = 0
        rf_queued = 0
        if config.outputs.ocelli_url:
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
                    "devices_seen": devices_seen,
                    "devices_queued": device_queued,
                    "outbox_queued": queued,
                    "rf_events": len(rf_events),
                    "rf_queued": rf_queued,
                    "sinks": sink_results,
                    "pcap": pcap.name,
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
            "%s: %d alert(s) outbox=%d devices=%d rf=%d/%d sinks=%s",
            pcap.name,
            written,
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
    if once:
        processed, alerts = process_once(config, force=True)
        print(f"processed={processed} alerts={alerts}")
        return 0

    LOG.info(
        "watching %s (interval=%.1fs, window=%ss)",
        config.spool_dir,
        interval,
        config.detection.window_seconds,
    )
    try:
        while True:
            try:
                process_once(config)
            except Exception:
                LOG.exception("watchdog pass failed; retrying")
            time.sleep(interval)
    except KeyboardInterrupt:
        LOG.info("stopping")
        return 0
