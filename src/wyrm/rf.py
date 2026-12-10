"""Aggregate RF anomaly producer (wyrm-rf), disabled by default.

This module only reads completed pcap files. It never opens a capture
interface, handles WPA keys, or decrypts frames. It emits aggregate-only
metadata events through the existing outbox.
"""
from __future__ import annotations

import json
import logging
import os
import socket
import statistics
import tempfile
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from .config import Config, RFConfig
from .contracts import RF_EVENTS, rf_event

LOG = logging.getLogger("wyrm.rf")

STATE_SCHEMA_VERSION = 1


@dataclass
class RFWindow:
    """Aggregate metrics for one channel/window."""

    channel: int
    start: int
    frames: int
    signal_dbm: int | None = None
    noise_dbm: int | None = None
    complete: bool = True

    @property
    def start_iso(self) -> str:
        return (
            datetime.fromtimestamp(self.start, tz=timezone.utc)
            .isoformat()
            .replace("+00:00", "Z")
        )


def band_for_channel(channel: int) -> str:
    return "2.4" if 1 <= channel <= 14 else "5"


def _frequency_to_channel(frequency: int | None) -> int | None:
    if frequency is None:
        return None
    if frequency == 2484:
        return 14
    if 2412 <= frequency <= 2484:
        return (frequency - 2407) // 5
    if 5000 <= frequency <= 5900:
        return (frequency - 5000) // 5
    if 5955 <= frequency <= 7115:
        return (frequency - 5950) // 5
    return None


def _radio_metrics(packet) -> tuple[int | None, int | None, int | None]:
    from scapy.all import Dot11, RadioTap

    if not packet.haslayer(RadioTap) or not packet.haslayer(Dot11):
        return None, None, None
    radio = packet[RadioTap]
    dot11 = packet[Dot11]
    if getattr(dot11, "type", None) != 0:
        return None, None, None
    channel = None
    frequency = getattr(radio, "ChannelFrequency", None)
    if frequency is None:
        frequency = getattr(radio, "ChannelPlusFrequency", None)
    if isinstance(frequency, int):
        channel = frequency if 1 <= frequency <= 233 else _frequency_to_channel(frequency)
    if channel is None:
        channel_number = getattr(radio, "ChannelPlusNumber", None)
        if isinstance(channel_number, int) and 1 <= channel_number <= 233:
            channel = channel_number
    signal = getattr(radio, "dBm_AntSignal", None)
    noise = getattr(radio, "dBm_AntNoise", None)
    return (
        channel,
        int(signal) if isinstance(signal, (int, float)) else None,
        int(noise) if isinstance(noise, (int, float)) else None,
    )


def aggregate_pcap(
    path: str | os.PathLike[str],
    window_seconds: int,
) -> list[RFWindow]:
    """Read a radiotap pcap and aggregate management frames per window.

    Non-radiotap or non-802.11 files yield no windows. The function is
    read-only and never opens a capture socket.
    """
    from scapy.all import PcapReader

    buckets: dict[tuple[int, int], dict] = {}
    min_time: float | None = None
    max_time: float | None = None
    with PcapReader(str(path)) as reader:
        for packet in reader:
            channel, signal, noise = _radio_metrics(packet)
            if channel is None:
                continue
            packet_time = float(packet.time)
            min_time = packet_time if min_time is None else min(min_time, packet_time)
            max_time = packet_time if max_time is None else max(max_time, packet_time)
            start = int(packet_time // window_seconds) * window_seconds
            bucket = buckets.setdefault(
                (channel, start),
                {"frames": 0, "signals": [], "noises": []},
            )
            bucket["frames"] += 1
            if signal is not None:
                bucket["signals"].append(signal)
            if noise is not None:
                bucket["noises"].append(noise)

    windows: list[RFWindow] = []
    for (channel, start), bucket in sorted(
        buckets.items(), key=lambda item: (item[0][1], item[0][0])
    ):
        complete = (
            min_time is not None
            and max_time is not None
            and start >= min_time
            and start + window_seconds <= max_time
        )
        windows.append(
            RFWindow(
                channel=channel,
                start=start,
                frames=int(bucket["frames"]),
                signal_dbm=(
                    int(round(statistics.mean(bucket["signals"])))
                    if bucket["signals"]
                    else None
                ),
                noise_dbm=(
                    int(round(statistics.mean(bucket["noises"])))
                    if bucket["noises"]
                    else None
                ),
                complete=complete,
            )
        )
    return windows


def _baseline_values(windows: list[RFWindow]) -> tuple[int, int | None]:
    frames = int(statistics.median(window.frames for window in windows))
    noises = [window.noise_dbm for window in windows if window.noise_dbm is not None]
    noise = int(round(statistics.median(noises))) if noises else None
    return frames, noise


def evaluate_window(
    current: RFWindow,
    baseline: list[RFWindow],
    config: RFConfig,
) -> dict | None:
    """Return an event decision for one window, or None for a cold baseline."""
    if len(baseline) < config.baseline_windows:
        return None
    baseline_frames, baseline_noise = _baseline_values(baseline)
    if baseline_frames < config.min_baseline_frames:
        return None

    drop_pct = 0
    if baseline_frames:
        drop_pct = max(
            0,
            min(
                100,
                int(
                    round(
                        (baseline_frames - current.frames) / baseline_frames * 100
                    )
                ),
            ),
        )
    noise_delta = None
    if baseline_noise is not None and current.noise_dbm is not None:
        noise_delta = current.noise_dbm - baseline_noise

    visibility_drop = drop_pct >= config.visibility_drop_pct
    noise_anomaly = (
        noise_delta is not None and noise_delta >= config.noise_delta_db
    )
    congestion = (
        current.frames >= config.congestion_frames
        and current.frames > baseline_frames * 1.25
    )
    if visibility_drop and (noise_anomaly or congestion):
        event = "jamming_suspected"
        reason = "visibility drop with noise/congestion evidence"
    elif visibility_drop:
        event = "frame_visibility_drop"
        reason = "management frame visibility below baseline"
    elif noise_anomaly:
        event = "noise_anomaly"
        reason = "noise floor above baseline"
    elif congestion:
        event = "channel_congestion"
        reason = "channel frame pressure above baseline"
    else:
        return None
    if event not in RF_EVENTS:
        return None
    return {
        "event": event,
        "baseline_frame_count": baseline_frames,
        "baseline_noise_dbm": baseline_noise,
        "drop_pct": drop_pct,
        "reason": reason,
    }


def _state_path(config: Config) -> Path:
    return Path(config.state_dir) / "rf-state.json"


def _load_state(path: Path) -> dict:
    empty = {"schema_version": STATE_SCHEMA_VERSION, "channels": {}, "last_events": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return empty
    if not isinstance(data, dict) or data.get("schema_version") != STATE_SCHEMA_VERSION:
        return empty
    if not isinstance(data.get("channels"), dict):
        data["channels"] = {}
    if not isinstance(data.get("last_events"), dict):
        data["last_events"] = {}
    return data


def _save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent),
        prefix=".rf-state.",
        suffix=".tmp",
    )
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=2, sort_keys=True)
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


def process_pcap(
    path: str | os.PathLike[str],
    config: Config,
    *,
    interface: str | None = None,
) -> list[dict]:
    """Analyze one completed pcap and return aggregate RF anomaly events.

    This function is a no-op unless ``rf.enabled`` is true. It reads only the
    supplied file; it never captures or decrypts.
    """
    if not config.rf.enabled:
        return []
    interface = interface or config.interface
    windows = aggregate_pcap(path, config.rf.window_seconds)
    if not windows:
        return []

    by_channel: dict[int, list[RFWindow]] = defaultdict(list)
    for window in windows:
        by_channel[window.channel].append(window)

    state_path = _state_path(config)
    state = _load_state(state_path)
    events: list[dict] = []
    host = config.outputs.ocelli_host or socket.gethostname()

    for channel, channel_windows in sorted(by_channel.items()):
        key = f"{interface}:{channel}"
        baseline_rows = list(state["channels"].get(key, []))
        for window in channel_windows:
            if not window.complete:
                continue
            baseline = [
                RFWindow(**row)
                for row in baseline_rows
                if int(row.get("start", 0)) < window.start
            ][-config.rf.baseline_windows :]
            decision = evaluate_window(window, baseline, config.rf)
            if decision is not None:
                last_key = f"{key}:{decision['event']}"
                last = state["last_events"].get(last_key)
                if last is None or window.start - int(last) >= config.rf.rate_limit_seconds:
                    events.append(
                        rf_event(
                            host=host,
                            timestamp=datetime.now(timezone.utc)
                            .isoformat()
                            .replace("+00:00", "Z"),
                            event=decision["event"],
                            interface=interface,
                            channel=channel,
                            band=band_for_channel(channel),
                            window_seconds=config.rf.window_seconds,
                            window_start=window.start_iso,
                            frame_count=window.frames,
                            baseline_frame_count=decision["baseline_frame_count"],
                            drop_pct=decision["drop_pct"],
                            signal_dbm=window.signal_dbm,
                            noise_dbm=window.noise_dbm,
                            reason=decision["reason"],
                            sensor_id=config.outputs.sensor_id,
                        )
                    )
                    state["last_events"][last_key] = window.start
            baseline_rows.append(asdict(window))
            baseline_rows = baseline_rows[-config.rf.baseline_windows :]
        state["channels"][key] = baseline_rows

    _save_state(state_path, state)
    return events
