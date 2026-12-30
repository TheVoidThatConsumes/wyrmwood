from __future__ import annotations

import json
import heapq
import logging
import os
from pathlib import Path
from collections import Counter, defaultdict, deque
from typing import Iterable, Iterator

from wyrmtap import Frame, WirelessError, fingerprint as _wireless_fingerprint, has_wps as _wireless_has_wps, iter_capture, iter_frames, parse_frame, parse_rsn as _wireless_parse_rsn, rsn_digest as _wireless_rsn_digest, rsn_mfpc as _wireless_rsn_mfpc, ssid as _wireless_ssid, ssid_len as _wireless_ssid_len, ssids as _wireless_ssids, weird_reasons as _wireless_weird_reasons

from wyrm.alerts import Alert
from wyrm.config import Config, DetectionConfig
from wyrm.util import mac_norm, ts_to_iso


MAX_DEV_COUNTERS = 20_000
MAX_BSSID_TABLES = 20_000
# Consecutive observations of a new RSN digest before _security_change_alert
# re-baselines. A genuine one-time reconfiguration alerts once and then
# adopts the new value; a lone (twin) frame never reaches this count, so it
# cannot silently become the new baseline.
_RSN_REBASELINE_OBSERVATIONS = 2
# 802.11 sequence numbers are 12 bits. A deauth behind the AP's counter by at
# least this tolerance (but less than half the space, i.e. not a wrap) is
# treated as forged; a few frames of capture reordering are tolerated.
_AP_SEQ_MOD = 4096
_AP_SEQ_TOLERANCE = 16
MAX_WINDOWS = 50_000
MAX_PROBE_FINGERPRINTS = 10_000


def _normalize_ssid(value: str) -> str:
    """Case/whitespace-insensitive SSID comparison for lookalike clones.

    802.11 SSIDs are byte strings; attackers clone an allowlisted SSID with
    leading/trailing whitespace or case changes. NFKC + strip + casefold
    catches those without attempting full homoglyph resolution.
    """
    import unicodedata

    text = unicodedata.normalize("NFKC", str(value or ""))
    # Drop control and format characters (zero-width spaces, bidi overrides):
    # they are invisible in a console but change the SSID bytes.
    text = "".join(
        ch for ch in text if unicodedata.category(ch) not in {"Cc", "Cf"}
    )
    return text.strip().casefold()


def _levenshtein(left: str, right: str) -> int:
    """Bounded-friendly Levenshtein distance for short SSID strings."""
    if left == right:
        return 0
    if not left:
        return len(right)
    if not right:
        return len(left)
    previous = list(range(len(right) + 1))
    for i, lch in enumerate(left, 1):
        current = [i]
        for j, rch in enumerate(right, 1):
            current.append(
                min(
                    previous[j] + 1,
                    current[j - 1] + 1,
                    previous[j - 1] + (lch != rch),
                )
            )
        previous = current
    return previous[-1]

LOG = logging.getLogger("wyrm_ids.detector")
_FINGERPRINT_SCHEME = "v2"


def _as_frame(packet) -> Frame | None:
    """Accept a parsed Frame or a Scapy-style packet (tests/back-compat)."""
    if isinstance(packet, Frame):
        return packet
    if hasattr(packet, "getlayer"):
        try:
            timestamp = float(getattr(packet, "time", 0.0) or 0.0)
            return parse_frame(bytes(packet), timestamp=timestamp)
        except (TypeError, ValueError, WirelessError):
            return None
    return None


def _ssid(packet) -> str | None:
    frame = _as_frame(packet)
    return _wireless_ssid(frame) if frame is not None else None


def _ssid_len(packet) -> int | None:
    frame = _as_frame(packet)
    return _wireless_ssid_len(frame) if frame is not None else None


def _rsn_mfpc(packet) -> bool | None:
    frame = _as_frame(packet)
    return _wireless_rsn_mfpc(frame) if frame is not None else None


def _probe_ssids(packet) -> list[str]:
    frame = _as_frame(packet)
    return _wireless_ssids(frame) if frame is not None else []


def _has_ie(packet, ie_id: int) -> bool:
    frame = _as_frame(packet)
    return frame.has_ie(ie_id) if frame is not None else False


def _has_wps_ie(packet) -> bool:
    frame = _as_frame(packet)
    return _wireless_has_wps(frame) if frame is not None else False


def _beacon_fingerprint(packet, full_ie_ids) -> str:
    frame = _as_frame(packet)
    return _wireless_fingerprint(frame, full_ie_ids) if frame is not None else "v2:"


def _rsn_digest(packet) -> str | None:
    frame = _as_frame(packet)
    return _wireless_rsn_digest(frame) if frame is not None else None


def _rsn_summary(packet) -> dict | None:
    """Decoded RSN element for alert evidence; None when absent/malformed."""
    frame = _as_frame(packet)
    if frame is None:
        return None
    values = frame.ie_values(48)
    if not values:
        return None
    try:
        info = _wireless_parse_rsn(values[0])
    except (WirelessError, TypeError, ValueError):
        return None
    return {
        "version": info["version"],
        "group_cipher": info["group_cipher"],
        "pairwise_ciphers": list(info["pairwise_ciphers"]),
        "akm_suites": list(info["akm_suites"]),
        "capabilities": info["capabilities"],
        "mfpc": info["mfpc"],
        "mfpr": info["mfpr"],
    }


def _signal_dbm(packet) -> int | None:
    frame = _as_frame(packet)
    return frame.signal if frame is not None else None


class Detector:
    """Stateful 802.11 management-frame detector.

    The detector keeps sliding windows per source/BSSID. It never needs to know
    the Wi-Fi password: management frames are unencrypted by design.
    """

    def __init__(
        self,
        config: DetectionConfig,
        *,
        default_channel: int | None = None,
        evidence: str | None = None,
        known_devices: dict | None = None,
        state_path: str | "os.PathLike[str]" | None = None,
    ) -> None:
        self.config = config
        self.default_channel = default_channel
        self.evidence = evidence
        self.state_path = Path(state_path) if state_path is not None else None
        self._windows: dict[tuple, deque] = defaultdict(deque)
        self._last_alert: dict[tuple, float] = {}
        # Burst/window alerts are finalized when their window closes (or in
        # finish()) so count/first_seen/last_seen cover the whole burst, not
        # just the frame that crossed the threshold.
        self._pending: dict[tuple, dict] = {}
        # Min-heap of (deadline, pkey) so _flush_expired only visits entries
        # whose window actually ended, instead of scanning all of _pending on
        # every frame (which is O(frames × pending) under a flood).
        self._pending_heap: list[tuple[float, tuple]] = []
        self._ready: list[Alert] = []
        self._beacons: dict[str, dict[str, float]] = defaultdict(dict)
        self._last_prune = 0.0
        self._allowlist = {mac_norm(m) for m in config.rogue_ap_allowlist if m}
        # Per-BSSID aggregate windows (CRIT-1): count deauth/disassoc frames for
        # one BSSID regardless of source MAC, so floods with randomised or
        # spoofed source MACs still cross the threshold. Each deque entry is
        # (ts, frame_no, src) and a parallel Counter tracks distinct sources so
        # a single-source flood is left to the per-source detector (no dupes).
        self._bssid_windows: dict[tuple, deque] = defaultdict(deque)
        self._bssid_sources: dict[tuple, Counter] = defaultdict(Counter)
        # M8 state layers for the opt-in detections.
        self._ssid_allowlist = {
            _normalize_ssid(value) for value in config.rogue_ssid_allowlist if value
        }
        self._ssid_lookalike_distance = int(
            getattr(config, "evil_twin_lookalike_distance", 0) or 0
        )
        self._pmf_state: dict[tuple, dict] = {}
        self._channels: dict[str, dict[int, float]] = defaultdict(dict)
        self._probe_fingerprints: dict[tuple, dict[str, float]] = defaultdict(dict)
        # M8 layer-4 state, seeded from the persistent device store so
        # detections work across pcaps and restarts.
        self._fingerprints: dict[str, set[str]] = {}
        self._rsn_digests: dict[str, str | None] = {}
        self._rsn_summaries: dict[str, dict | None] = {}
        # Debounced re-baseline state for _security_change_alert: per-BSSID
        # (candidate digest, consecutive count).
        self._rsn_pending: dict[str, tuple[str | None, int]] = {}
        self._signals: dict[str, deque] = defaultdict(
            lambda: deque(maxlen=20)
        )
        from .oui import OuiResolver

        self._oui = OuiResolver(config.oui_file)
        # Per-MAC activity counters (per-frame device timelines).
        self._dev_counters: dict[str, dict] = defaultdict(
            lambda: {
                "frames": 0,
                "probes": 0,
                "assocs": 0,
                "beacons": 0,
                "deauths_tx": 0,
                "deauths_rx": 0,
                "disassocs_tx": 0,
                "disassocs_rx": 0,
            }
        )
        self._kick_events: dict[str, deque] = defaultdict(deque)
        self._slow_deauth: dict[str, deque] = defaultdict(deque)
        # RF-layer DoS: control-frame flood windows per (subtype, channel) and
        # long-duration (NAV) frames per source.
        self._ctrl_windows: dict[tuple[int, int | None], deque] = defaultdict(deque)
        # NAV-abuse windows are keyed on (subtype, channel) — the same
        # non-spoofable key as the flood window — so an attacker randomising
        # the transmitter MAC cannot spread jumbo-NAV frames across many
        # per-source buckets and stay below the threshold.
        self._nav_windows: dict[tuple, deque] = defaultdict(deque)
        # Last 802.11 sequence number seen from each BSSID itself (bssid ->
        # (seq, ts)); a deauth that jumps backwards is likely spoofed.
        self._ap_seq: dict[str, tuple[int, float]] = {}
        self._beacon_bssids: deque = deque()
        # Parallel per-BSSID count so the distinct-BSSID flood check reads
        # len(counter) instead of rebuilding a set from the whole deque on
        # every beacon (O(1) instead of O(n) per frame).
        self._beacon_bssid_counts: Counter[str] = Counter()
        # Per-BSSID activity summary for statistical behavioral baselines.
        # Counts every management frame once, independent of per-source
        # windows, and tracks which client MACs were visible this pass.
        self._bssid_activity: dict[str, dict] = {}
        if self.state_path is not None:
            self.load_state()
        for mac, entry in (known_devices or {}).items():
            if not isinstance(mac, str) or not isinstance(entry, dict):
                continue
            if entry.get("beacon_fingerprint"):
                self._fingerprints.setdefault(mac, set()).add(
                    str(entry["beacon_fingerprint"])
                )
            if "rsn_digest" in entry:
                self._rsn_digests[mac] = entry.get("rsn_digest")
            signal = entry.get("signal_mean_dbm")
            if isinstance(signal, (int, float)):
                self._signals[mac].append(int(signal))

    def _snapshot(self) -> dict:
        return {
            "version": 1,
            "windows": [
                [list(key), [[ts, frame] for ts, frame in values]]
                for key, values in self._windows.items()
            ],
            "bssid_windows": [
                [list(key), [[ts, frame, src] for ts, frame, src in values]]
                for key, values in self._bssid_windows.items()
            ],
            "bssid_sources": [
                [list(key), dict(counts)]
                for key, counts in self._bssid_sources.items()
            ],
            "beacons": {key: dict(value) for key, value in self._beacons.items()},
            "pmf_state": [[list(key), value] for key, value in self._pmf_state.items()],
            "channels": {
                bssid: {str(channel): ts for channel, ts in values.items()}
                for bssid, values in self._channels.items()
            },
            "probe_fingerprints": [
                [list(key), dict(value)]
                for key, value in self._probe_fingerprints.items()
            ],
            "kick_events": {
                client: [[kind, ts] for kind, ts in events]
                for client, events in self._kick_events.items()
            },
            "slow_deauth": {
                bssid: list(events) for bssid, events in self._slow_deauth.items()
            },
            "beacon_bssids": [[ts, bssid] for ts, bssid in self._beacon_bssids],
            "last_prune": self._last_prune,
        }

    def save_state(self) -> None:
        if self.state_path is None:
            return
        import tempfile

        self._bound_tables()
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(
            dir=str(self.state_path.parent), prefix=".detector.", suffix=".tmp"
        )
        tmp = Path(name)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(self._snapshot(), handle, separators=(",", ":"))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.state_path)
        except Exception:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise

    def load_state(self) -> None:
        if self.state_path is None:
            return
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if not isinstance(data, dict) or data.get("version") != 1:
            return
        try:
            for key, values in data.get("windows", []):
                self._windows[tuple(key)] = deque(
                    (float(ts), int(frame)) for ts, frame in values
                )
            for key, values in data.get("bssid_windows", []):
                self._bssid_windows[tuple(key)] = deque(
                    (float(ts), int(frame), str(src)) for ts, frame, src in values
                )
            for key, counts in data.get("bssid_sources", []):
                self._bssid_sources[tuple(key)] = Counter(
                    {str(k): int(v) for k, v in counts.items()}
                )
            for key, value in data.get("beacons", {}).items():
                self._beacons[str(key)] = {
                    str(k): float(v) for k, v in value.items()
                }
            for key, value in data.get("pmf_state", []):
                self._pmf_state[tuple(key)] = dict(value)
            for bssid, values in data.get("channels", {}).items():
                self._channels[str(bssid)] = {
                    int(channel): float(ts) for channel, ts in values.items()
                }
            for key, value in data.get("probe_fingerprints", []):
                self._probe_fingerprints[tuple(key)] = {
                    str(k): float(v) for k, v in value.items()
                }
            for client, events in data.get("kick_events", {}).items():
                self._kick_events[str(client)] = deque(
                    (str(kind), float(ts)) for kind, ts in events
                )
            for bssid, events in data.get("slow_deauth", {}).items():
                self._slow_deauth[str(bssid)] = deque(float(ts) for ts in events)
            self._beacon_bssids = deque(
                (float(ts), str(bssid))
                for ts, bssid in data.get("beacon_bssids", [])
            )
            self._beacon_bssid_counts = Counter(bssid for _, bssid in self._beacon_bssids)
            self._last_prune = float(data.get("last_prune", 0.0))
        except (TypeError, ValueError, KeyError):
            # A corrupt snapshot is ignored; live detection must not fail.
            return
        self._bound_tables()

    def _bound_tables(self) -> None:
        """Hard caps for attacker-inflated per-MAC/per-BSSID state.

        Time-based pruning is not enough during a randomized-MAC flood: one
        rotation window can create hundreds of thousands of keys before the
        next prune. Bound the tables every frame.
        """
        limits = (
            (self._dev_counters, MAX_DEV_COUNTERS),
            (self._fingerprints, MAX_BSSID_TABLES),
            (self._rsn_digests, MAX_BSSID_TABLES),
            (self._rsn_summaries, MAX_BSSID_TABLES),
            (self._rsn_pending, MAX_BSSID_TABLES),
            (self._signals, MAX_BSSID_TABLES),
            (self._channels, MAX_BSSID_TABLES),
            (self._beacons, MAX_BSSID_TABLES),
            (self._bssid_windows, MAX_BSSID_TABLES),
            (self._bssid_sources, MAX_BSSID_TABLES),
            (self._bssid_activity, MAX_BSSID_TABLES),
            (self._windows, MAX_WINDOWS),
            (self._pending, MAX_WINDOWS),
            (self._last_alert, MAX_WINDOWS),
            (self._pmf_state, MAX_BSSID_TABLES),
            (self._kick_events, MAX_BSSID_TABLES),
            (self._probe_fingerprints, MAX_PROBE_FINGERPRINTS),
            (self._slow_deauth, MAX_BSSID_TABLES),
            (self._ap_seq, MAX_BSSID_TABLES),
            (self._ctrl_windows, MAX_BSSID_TABLES),
            (self._nav_windows, MAX_BSSID_TABLES),
        )
        for table, limit in limits:
            excess = len(table) - limit
            if excess > 0:
                for key in list(table)[:excess]:
                    table.pop(key, None)
        # _beacon_bssids is a deque, not a keyed dict: cap its length too.
        if len(self._beacon_bssids) > MAX_BSSID_TABLES:
            for _ in range(len(self._beacon_bssids) - MAX_BSSID_TABLES):
                self._beacon_popleft()

    def _prune_state(self, ts: float) -> None:
        """Bound memory when randomized MACs create many short-lived keys."""
        if ts - self._last_prune < max(5, self.config.window_seconds):
            return
        cutoff = ts - max(60, self.config.window_seconds * 4)
        for key, dq in list(self._windows.items()):
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            if not dq:
                del self._windows[key]
        for key, last in list(self._last_alert.items()):
            if last < cutoff:
                del self._last_alert[key]
        for bssid, (_seq, seen_ts) in list(self._ap_seq.items()):
            if seen_ts < cutoff:
                del self._ap_seq[bssid]
        for key, dq in list(self._ctrl_windows.items()):
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            if not dq:
                del self._ctrl_windows[key]
        for key, dq in list(self._nav_windows.items()):
            while dq and dq[0] < cutoff:
                dq.popleft()
            if not dq:
                del self._nav_windows[key]
        for src, seen in list(self._beacons.items()):
            for ssid, seen_ts in list(seen.items()):
                if seen_ts < cutoff:
                    del seen[ssid]
            if not seen:
                del self._beacons[src]
        for key, dq in list(self._bssid_windows.items()):
            counts = self._bssid_sources[key]
            while dq and dq[0][0] < cutoff:
                _, _, old_src = dq.popleft()
                counts[old_src] -= 1
                if counts[old_src] <= 0:
                    del counts[old_src]
            if not dq:
                del self._bssid_windows[key]
                self._bssid_sources.pop(key, None)
        for key, item in list(self._pmf_state.items()):
            if item["ts"] < cutoff:
                del self._pmf_state[key]
        for bssid, seen in list(self._channels.items()):
            for channel, seen_ts in list(seen.items()):
                if seen_ts < cutoff:
                    del seen[channel]
            if not seen:
                del self._channels[bssid]
        for fingerprint, sources in list(self._probe_fingerprints.items()):
            for source, seen_ts in list(sources.items()):
                if seen_ts < cutoff:
                    del sources[source]
            if not sources:
                del self._probe_fingerprints[fingerprint]
        for bssid, events in list(self._slow_deauth.items()):
            while events and events[0] < cutoff:
                events.popleft()
            if not events:
                del self._slow_deauth[bssid]
        while self._beacon_bssids and self._beacon_bssids[0][0] < cutoff:
            self._beacon_popleft()
        for client, events in list(self._kick_events.items()):
            while events and events[0][1] < cutoff:
                events.popleft()
            if not events:
                del self._kick_events[client]
        for bssid, activity in list(self._bssid_activity.items()):
            if activity["last_seen"] < cutoff:
                del self._bssid_activity[bssid]
        self._last_prune = ts

    def _track_bssid_activity(
        self,
        *,
        subtype: int,
        ts: float,
        bssid: str | None,
        src: str | None,
        dst: str | None,
    ) -> None:
        """Count one management frame under its BSSID for baseline sampling.

        Probe requests are included only when they carry a concrete BSSID;
        the usual broadcast probe would otherwise register the client's own
        MAC as a BSSID.
        """
        if bssid is None or subtype not in (0, 2, 4, 8, 10, 11, 12):
            return
        if subtype == 4 and bssid == src:
            return
        activity = self._bssid_activity.get(bssid)
        if activity is None:
            activity = {
                "beacons": 0,
                "deauth_disassoc": 0,
                "probes": 0,
                "assoc_auth": 0,
                "clients": set(),
                "last_seen": ts,
            }
            self._bssid_activity[bssid] = activity
        activity["last_seen"] = ts
        if subtype == 8:
            activity["beacons"] += 1
        elif subtype in (10, 12):
            activity["deauth_disassoc"] += 1
        elif subtype == 4:
            activity["probes"] += 1
        elif subtype in (0, 2, 11):
            activity["assoc_auth"] += 1
        for candidate in (src, dst):
            if (
                candidate
                and candidate != bssid
                and candidate not in {"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"}
            ):
                activity["clients"].add(candidate)

    def bssid_activity(self) -> dict[str, dict]:
        """Per-BSSID management-frame activity for this pass.

        This is the statistical-baseline observation source: frame counts are
        derived before any threshold logic, so normal (sub-threshold) traffic
        still contributes samples. Client identities never leave this method;
        only the distinct count is exported.
        """
        return {
            bssid: {
                "beacons": int(activity["beacons"]),
                "deauth_disassoc": int(activity["deauth_disassoc"]),
                "probes": int(activity["probes"]),
                "assoc_auth": int(activity["assoc_auth"]),
                "unique_clients": len(activity["clients"]),
                "last_seen": activity["last_seen"],
            }
            for bssid, activity in sorted(self._bssid_activity.items())
        }

    def _make_alert(
        self,
        *,
        type_: str,
        severity: str,
        src: str | None,
        dst: str | None,
        bssid: str | None,
        ssid: str | None,
        channel: int | None,
        count: int,
        first_ts: float,
        last_ts: float,
        frame_start: int | None,
        frame_end: int | None,
        protected: bool | None = None,
        vendor: str | None = None,
        evidence: str | None = None,
    ) -> Alert:
        return Alert(
            timestamp=ts_to_iso(last_ts),
            type=type_,
            severity=severity,
            src_mac=src,
            dst_mac=dst,
            bssid=bssid,
            ssid=ssid,
            channel=channel,
            count=count,
            window_seconds=self.config.window_seconds,
            first_seen=ts_to_iso(first_ts),
            last_seen=ts_to_iso(last_ts),
            protected=protected,
            evidence=evidence if evidence is not None else self.evidence,
            frame_start=frame_start,
            frame_end=frame_end,
            vendor=vendor,
        )

    def _push_pending(self, pkey: tuple, pending: dict) -> None:
        self._pending[pkey] = pending
        heapq.heappush(self._pending_heap, (pending["deadline"], pkey))

    def _flush_expired(self, ts: float) -> None:
        """Finalize bursts whose fixed window ended before this frame."""
        while self._pending_heap:
            deadline, pkey = self._pending_heap[0]
            if ts <= deadline:
                break
            heapq.heappop(self._pending_heap)
            # Lazy deletion: the entry may have been finalized already.
            if self._pending.get(pkey, {}).get("deadline") == deadline:
                self._finalize_pending(pkey)

    def _finalize_pending(self, pkey: tuple) -> None:
        pending = self._pending.pop(pkey, None)
        if pending is None:
            return
        kind = pending["kind"]
        key = pending["key"]
        if kind == "window":
            self._windows.pop(key, None)
            alert = self._make_alert(
                type_=pending["type_"],
                severity=pending["severity"],
                src=pending["src"],
                dst=pending["dst"],
                bssid=pending["bssid"],
                ssid=pending["ssid"],
                channel=pending["channel"],
                count=pending["count"],
                first_ts=pending["first_ts"],
                last_ts=pending["last_ts"],
                frame_start=pending["first_frame"],
                frame_end=pending["last_frame"],
                protected=pending["protected"],
            )
        elif kind == "bssid":
            self._bssid_windows.pop(key, None)
            self._bssid_sources.pop(key, None)
            alert = self._make_alert(
                type_=pending["type_"],
                severity=pending["severity"],
                src=None,
                dst=None,
                bssid=pending["bssid"],
                ssid=None,
                channel=pending["channel"],
                count=pending["count"],
                first_ts=pending["first_ts"],
                last_ts=pending["last_ts"],
                frame_start=pending["first_frame"],
                frame_end=pending["last_frame"],
            )
        elif kind == "rogue":
            alert = self._finalize_rogue(pending)
        else:
            return
        self._last_alert[key] = pending["last_ts"]
        self._ready.append(alert)

    def _finalize_rogue(self, pending: dict) -> Alert:
        items = pending["items"]
        ordered = sorted(items.items())
        channel = pending["channel"]
        if len(ordered) == 1:
            bssid, item = ordered[0]
            return self._make_alert(
                type_="ROGUE_AP",
                severity="medium",
                src=item["src"] or bssid,
                dst=item["dst"],
                bssid=bssid,
                ssid=item["ssid"],
                channel=channel,
                count=item["count"],
                first_ts=item["first_ts"],
                last_ts=item["last_ts"],
                frame_start=item["first_frame"],
                frame_end=item["last_frame"],
                protected=item["protected"],
            )
        # Several rogue BSSIDs in one window collapse into one summary alert
        # instead of one alert per neighbour AP per window.
        payload: dict = {
            "distinct_bssids": len(ordered),
            "rogue_bssids": [
                {"bssid": bssid, "count": item["count"], "ssid": item["ssid"]}
                for bssid, item in ordered[:20]
            ],
        }
        if self.evidence:
            payload["pcap"] = self.evidence
        return self._make_alert(
            type_="ROGUE_AP",
            severity="medium",
            src=None,
            dst=None,
            bssid=None,
            ssid=None,
            channel=channel,
            count=sum(item["count"] for _, item in ordered),
            first_ts=pending["first_ts"],
            last_ts=pending["last_ts"],
            frame_start=pending["first_frame"],
            frame_end=pending["last_frame"],
            protected=pending["protected"],
            evidence=json.dumps(payload, sort_keys=True),
        )

    def _rogue_ap_alert(
        self,
        *,
        bssid: str | None,
        src: str | None,
        dst: str | None,
        ssid: str | None,
        ts: float,
        frame_no: int,
        channel: int | None,
        protected: bool | None = None,
    ) -> Alert | None:
        """Accumulate rogue beacons into one per-window, per-channel alert."""
        if (
            not self.config.detect_rogue_ap
            or not self._allowlist
            or bssid is None
            or bssid in self._allowlist
        ):
            return None
        pkey = ("rogue", channel)
        pending = self._pending.get(pkey)
        if pending is not None and ts > pending["deadline"]:
            self._finalize_pending(pkey)
            pending = None
        if pending is None:
            pending = {
                "kind": "rogue",
                "key": ("ROGUE", channel),
                "deadline": ts + self.config.window_seconds,
                "channel": channel,
                "items": {},
                "first_ts": ts,
                "first_frame": frame_no,
                "last_ts": ts,
                "last_frame": frame_no,
                "protected": protected,
            }
            self._push_pending(pkey, pending)
        item = pending["items"].get(bssid)
        if item is None:
            pending["items"][bssid] = {
                "ssid": ssid,
                "src": src,
                "dst": dst,
                "first_ts": ts,
                "last_ts": ts,
                "first_frame": frame_no,
                "last_frame": frame_no,
                "count": 1,
                "protected": protected,
            }
        else:
            item["last_ts"] = ts
            item["last_frame"] = frame_no
            item["count"] += 1
            if ssid is not None:
                item["ssid"] = ssid
        pending["last_ts"] = ts
        pending["last_frame"] = frame_no
        if protected:
            pending["protected"] = True
        self._last_alert[("ROGUE", channel)] = ts
        return None

    def _window_alert(
        self,
        *,
        key: tuple,
        ts: float,
        frame_no: int,
        threshold: int,
        type_: str,
        severity: str,
        src: str | None,
        dst: str | None,
        bssid: str | None,
        ssid: str | None,
        channel: int | None,
        protected: bool | None = None,
        single_type: str | None = None,
    ) -> Alert | None:
        pkey = ("window",) + key
        pending = self._pending.get(pkey)
        if pending is not None:
            if ts <= pending["deadline"]:
                pending["count"] += 1
                pending["last_ts"] = ts
                pending["last_frame"] = frame_no
                if protected:
                    pending["protected"] = True
                return None
            self._finalize_pending(pkey)
            self._windows.pop(key, None)

        dq = self._windows[key]
        dq.append((ts, frame_no))
        cutoff = ts - self.config.window_seconds
        while dq and dq[0][0] < cutoff:
            dq.popleft()

        if len(dq) < threshold:
            if self.config.emit_single and single_type:
                # Rate-limit single-frame visibility to one alert per window
                # per (type, src, bssid): otherwise every frame of a sub-
                # threshold burst emits an alert (audit W-10).
                single_key = ("SINGLE", single_type, src, bssid)
                last = self._last_alert.get(single_key)
                if last is not None and ts - last < self.config.window_seconds:
                    return None
                self._last_alert[single_key] = ts
                return self._make_alert(
                    type_=single_type,
                    severity="low",
                    src=src,
                    dst=dst,
                    bssid=bssid,
                    ssid=ssid,
                    channel=channel,
                    count=1,
                    first_ts=ts,
                    last_ts=ts,
                    frame_start=frame_no,
                    frame_end=frame_no,
                    protected=protected,
                )
            return None

        first_ts, first_frame = dq[0]
        self._push_pending(pkey, {
            "kind": "window",
            "key": key,
            "deadline": first_ts + self.config.window_seconds,
            "type_": type_,
            "severity": severity,
            "src": src,
            "dst": dst,
            "bssid": bssid,
            "ssid": ssid,
            "channel": channel,
            "protected": protected,
            "first_ts": first_ts,
            "first_frame": first_frame,
            "last_ts": ts,
            "last_frame": frame_no,
            "count": len(dq),
        })
        # Mark the throttle now so slow-deauth/other checks can see that a
        # flood is already being reported for this key.
        self._last_alert[key] = ts
        return None

    def _pmf_alert(
        self,
        *,
        subtype: int,
        src: str | None,
        dst: str | None,
        bssid: str | None,
        channel: int | None,
        ts: float,
        frame_no: int,
        protected: bool | None,
    ) -> Alert | None:
        if not self.config.require_pmf or protected is not False:
            return None
        key = ("PMF", subtype, src, bssid)
        last = self._last_alert.get(key)
        if last is not None and ts - last < self.config.window_seconds:
            return None
        self._last_alert[key] = ts
        type_ = "DEAUTH_UNPROTECTED" if subtype == 12 else "DISASSOC_UNPROTECTED"
        return self._make_alert(
            type_=type_,
            severity="medium",
            src=src,
            dst=dst,
            bssid=bssid,
            ssid=None,
            channel=channel,
            count=1,
            first_ts=ts,
            last_ts=ts,
            frame_start=frame_no,
            frame_end=frame_no,
            protected=protected,
        )

    def _bssid_window_alert(
        self,
        *,
        subtype: int,
        bssid: str,
        src: str | None,
        ts: float,
        frame_no: int,
        threshold: int,
        type_: str,
        channel: int | None,
        severity: str = "high",
    ) -> Alert | None:
        """Aggregate deauth/disassoc window keyed on BSSID alone.

        Only fires when more than one distinct source contributes, so a
        single-source flood is reported once by the per-(src, bssid) detector
        and never duplicated here. This catches floods with randomised or
        spoofed source MACs, which per-source windows cannot see (CRIT-1).
        """
        key = (type_, bssid)
        pkey = ("bssid",) + key
        pending = self._pending.get(pkey)
        if pending is not None:
            if ts <= pending["deadline"]:
                pending["count"] += 1
                pending["last_ts"] = ts
                pending["last_frame"] = frame_no
                return None
            self._finalize_pending(pkey)
            self._bssid_windows.pop(key, None)
            self._bssid_sources.pop(key, None)

        dq = self._bssid_windows[key]
        counts = self._bssid_sources[key]
        src_key = src or "unknown"
        dq.append((ts, frame_no, src_key))
        counts[src_key] += 1
        cutoff = ts - self.config.window_seconds
        while dq and dq[0][0] < cutoff:
            _, _, old_src = dq.popleft()
            counts[old_src] -= 1
            if counts[old_src] <= 0:
                del counts[old_src]

        if len(dq) < threshold or len(counts) < 2:
            return None

        first_ts, first_frame, _ = dq[0]
        self._push_pending(pkey, {
            "kind": "bssid",
            "key": key,
            "deadline": first_ts + self.config.window_seconds,
            "type_": type_,
            "severity": severity,
            "bssid": None if bssid == "*" else bssid,
            "channel": channel,
            "first_ts": first_ts,
            "first_frame": first_frame,
            "last_ts": ts,
            "last_frame": frame_no,
            "count": len(dq),
        })
        self._last_alert[key] = ts
        return None

    _CONTROL_NAMES = {11: "RTS", 12: "CTS"}

    def _rf_control_alerts(self, frame: Frame, frame_no: int) -> list[Alert]:
        """Control-frame floods and forged NAV durations (RF-layer DoS).

        Every station must honour the Duration/ID value and a long CTS: a
        storm of RTS/CTS frames with jumbo durations silences the channel
        without breaking any management-frame check. Opt-in: control frames
        are only kept by some capture setups and busy channels carry them
        legitimately.
        """
        if not self.config.detect_rf_dos:
            return []
        subtype = frame.subtype
        if subtype not in (11, 12):  # RTS / CTS (ACKs set no NAV)
            return []
        ts = frame.timestamp
        channel = frame.channel or self.default_channel
        duration = frame.duration or 0
        cutoff = ts - self.config.window_seconds
        alerts: list[Alert] = []

        window = self._ctrl_windows[(subtype, channel)]
        window.append((ts, frame.addr2 or frame.addr1 or "unknown", duration))
        while window and window[0][0] < cutoff:
            window.popleft()
        threshold = max(1, int(self.config.rf_dos_threshold))
        if len(window) >= threshold:
            key = ("RF_DOS", "flood", subtype, channel)
            last = self._last_alert.get(key)
            if last is None or ts - last >= self.config.window_seconds:
                self._last_alert[key] = ts
                top_src = Counter(src for _t, src, _d in window).most_common(1)[0][0]
                longest = max(d for _t, _s, d in window)
                alerts.append(
                    self._make_alert(
                        type_="RF_DOS",
                        severity="medium",
                        src=top_src,
                        dst=None,
                        bssid=None,
                        ssid=None,
                        channel=channel,
                        count=len(window),
                        first_ts=window[0][0],
                        last_ts=ts,
                        frame_start=frame_no,
                        frame_end=frame_no,
                        evidence=(
                            f"{self._CONTROL_NAMES[subtype]} flood: "
                            f"{len(window)} frames in {self.config.window_seconds}s, "
                            f"max duration {longest} us"
                        ),
                    )
                )

        nav_threshold = int(self.config.nav_duration_threshold)
        if nav_threshold > 0 and duration >= nav_threshold:
            src = frame.addr2 or frame.addr1 or "unknown"
            nav_key = (subtype, channel)
            navs = self._nav_windows[nav_key]
            navs.append(ts)
            while navs and navs[0] < cutoff:
                navs.popleft()
            min_count = max(2, int(self.config.nav_abuse_threshold))
            if len(navs) >= min_count:
                key = ("RF_DOS", "nav", nav_key)
                last = self._last_alert.get(key)
                if last is None or ts - last >= self.config.window_seconds:
                    self._last_alert[key] = ts
                    alerts.append(
                        self._make_alert(
                            type_="RF_DOS",
                            severity="medium",
                            src=src,
                            dst=None,
                            bssid=None,
                            ssid=None,
                            channel=channel,
                            count=len(navs),
                            first_ts=navs[0],
                            last_ts=ts,
                            frame_start=frame_no,
                            frame_end=frame_no,
                            evidence=(
                                f"NAV abuse: {len(navs)} frames with duration >= "
                                f"{nav_threshold} us in {self.config.window_seconds}s"
                            ),
                        )
                    )
        return alerts

    def _forged_deauth_alert(
        self, *, bssid: str | None, src: str | None, dst: str | None,
        seq: int | None, expected: int | None, ts: float, frame_no: int,
        channel: int | None,
    ) -> Alert | None:
        """Deauth whose sequence number jumped behind the AP's own counter.

        A real AP increments one sequence counter for every frame it sends, so
        a deauth it emits is newer than anything seen from it before. A
        spoofed deauth usually carries the attacker card's counter, which
        lands behind. Retransmissions repeat a number and are not flagged; a
        large backward jump counts as a wrap or an AP reboot and is not
        flagged either. Heuristic, opt-in.
        """
        if not self.config.detect_forged_deauth:
            return None
        if seq is None or expected is None or not bssid or src != bssid:
            return None
        behind = (expected - seq) % _AP_SEQ_MOD
        if not (_AP_SEQ_TOLERANCE <= behind < _AP_SEQ_MOD // 2):
            return None
        key = ("FORGED_DEAUTH", bssid)
        last = self._last_alert.get(key)
        if last is not None and ts - last < 60:
            return None
        self._last_alert[key] = ts
        return self._make_alert(
            type_="FORGED_DEAUTH",
            severity="medium",
            src=src,
            dst=dst,
            bssid=bssid,
            ssid=None,
            channel=channel,
            count=1,
            first_ts=ts,
            last_ts=ts,
            frame_start=frame_no,
            frame_end=frame_no,
        )

    def _slow_deauth_alert(
        self, *, bssid: str, src: str | None, ts: float, frame_no: int,
        channel: int | None,
    ) -> Alert | None:
        """Low-severity long-window deauth counter.

        A single well-timed deauth is below the flood threshold; five to the
        same BSSID in a minute is still worth surfacing at low severity.
        """
        events = self._slow_deauth[bssid]
        events.append(ts)
        cutoff = ts - 60
        while events and events[0] < cutoff:
            events.popleft()
        threshold = max(2, int(self.config.deauth_slow_threshold))
        if len(events) < threshold:
            return None
        # A burst already covered by the flood detector is not "low and slow".
        for flood_key in (
            ("DEAUTH", src, bssid),
            ("DEAUTH_BSSID", bssid),
            ("DEAUTH_FLOOD", bssid),
        ):
            flood_last = self._last_alert.get(flood_key)
            if flood_last is not None and ts - flood_last < 60:
                return None
        key = ("DEAUTH_SLOW", bssid)
        last = self._last_alert.get(key)
        if last is not None and ts - last < 60:
            return None
        self._last_alert[key] = ts
        return self._make_alert(
            type_="DEAUTH",
            severity="low",
            src=src,
            dst=None,
            bssid=bssid,
            ssid=None,
            channel=channel,
            count=len(events),
            first_ts=events[0],
            last_ts=ts,
            frame_start=frame_no,
            frame_end=frame_no,
        )

    def _beacon_append(self, ts: float, bssid: str) -> None:
        self._beacon_bssids.append((ts, bssid))
        self._beacon_bssid_counts[bssid] += 1

    def _beacon_popleft(self) -> None:
        _, bssid = self._beacon_bssids.popleft()
        self._beacon_bssid_counts[bssid] -= 1
        if self._beacon_bssid_counts[bssid] <= 0:
            del self._beacon_bssid_counts[bssid]

    def _beacon_bssid_alert(
        self, *, bssid: str, ts: float, frame_no: int, channel: int | None
    ) -> Alert | None:
        """Channel-wide distinct-BSSID beacon flood (random MAC/SSID)."""
        self._beacon_append(ts, bssid)
        cutoff = ts - self.config.window_seconds
        while self._beacon_bssids and self._beacon_bssids[0][0] < cutoff:
            self._beacon_popleft()
        distinct = len(self._beacon_bssid_counts)
        threshold = max(10, int(self.config.beacon_bssid_threshold))
        if distinct < threshold:
            return None
        key = ("BEACON_BSSID", "*")
        last = self._last_alert.get(key)
        if last is not None and ts - last < self.config.window_seconds:
            return None
        self._last_alert[key] = ts
        return self._make_alert(
            type_="BEACON_FLOOD",
            severity="medium",
            src=None,
            dst=None,
            bssid=None,
            ssid=None,
            channel=channel,
            count=distinct,
            first_ts=self._beacon_bssids[0][0],
            last_ts=ts,
            frame_start=frame_no,
            frame_end=frame_no,
        )

    def _match_ssid(self, ssid: str) -> tuple[bool, int | None]:
        """Match an observed SSID against the allowlist, including lookalikes."""
        normalized = _normalize_ssid(ssid)
        if normalized in self._ssid_allowlist:
            return True, 0
        limit = self._ssid_lookalike_distance
        if limit <= 0:
            return False, None
        for allowed in self._ssid_allowlist:
            if abs(len(normalized) - len(allowed)) > limit:
                continue
            distance = _levenshtein(normalized, allowed)
            if distance <= limit:
                return True, distance
        return False, None

    def _evil_twin_alert(
        self, *, bssid: str, ssid: str, ts: float, frame_no: int, channel: int | None
    ) -> Alert | None:
        """Alert when an allowlisted SSID is advertised by a foreign BSSID."""
        if not self.config.detect_evil_twin:
            return None
        matched, distance = self._match_ssid(ssid)
        if not self._ssid_allowlist or not matched:
            return None
        if bssid in self._allowlist:
            return None
        # Dual-band routers advertise one SSID from two adjacent BSSIDs (same
        # NIC, last octet off by one or two). That is the most-reported OSS
        # WIDS false positive, so an allowlisted neighbour suppresses it.
        if self._adjacent_allowlisted(bssid) is not None:
            return None
        key = ("EVIL_TWIN", ssid, bssid)
        last = self._last_alert.get(key)
        if last is not None and ts - last < self.config.window_seconds:
            return None
        self._last_alert[key] = ts
        return self._make_alert(
            type_="EVIL_TWIN",
            severity="high",
            src=bssid,
            dst=None,
            bssid=bssid,
            ssid=ssid,
            channel=channel,
            count=1,
            first_ts=ts,
            last_ts=ts,
            evidence=(
                f"lookalike SSID (edit distance {distance})" if distance else None
            ),
            frame_start=frame_no,
            frame_end=frame_no,
        )

    def _adjacent_allowlisted(self, bssid: str) -> str | None:
        """An allowlisted BSSID on the same NIC within the configured span."""
        span = self.config.evil_twin_adjacent_octet_span
        if span <= 0:
            return None
        prefix, _, last = bssid.rpartition(":")
        try:
            value = int(last, 16)
        except ValueError:
            return None
        for known in self._allowlist:
            known_prefix, _, known_last = known.rpartition(":")
            if known_prefix != prefix:
                continue
            try:
                known_value = int(known_last, 16)
            except ValueError:
                continue
            if abs(known_value - value) <= span:
                return known
        return None

    def _karma_alert(
        self, *, src: str, ssid: str, ts: float, frame_no: int, channel: int | None
    ) -> Alert | None:
        """Alert when a probe response advertises an SSID the BSSID never beaconed.

        Note: hidden-SSID networks legitimately respond to directed probes
        without beaconing their SSID, which is why this is opt-in.
        """
        if not ssid:
            return None
        karma_memory = max(60.0, self.config.window_seconds * 6.0)
        seen = self._beacons.get(src)
        if seen is not None and seen.get(ssid, 0.0) >= ts - karma_memory:
            return None
        key = ("KARMA", src, ssid)
        last = self._last_alert.get(key)
        if last is not None and ts - last < self.config.window_seconds:
            return None
        self._last_alert[key] = ts
        return self._make_alert(
            type_="KARMA_ACTIVITY",
            severity="medium",
            src=src,
            dst=None,
            bssid=src,
            ssid=ssid,
            channel=channel,
            count=1,
            first_ts=ts,
            last_ts=ts,
            frame_start=frame_no,
            frame_end=frame_no,
        )

    def _pmf_check(
        self,
        *,
        bssid: str,
        ssid: str | None,
        mfpc: bool | None,
        ts: float,
        frame_no: int,
        channel: int | None,
    ) -> Alert | None:
        """Track per-(BSSID, SSID) MFPC state and alert on downgrades.

        Only RSN-present beacons are compared (MFPC=1 → MFPC=0). A downgrade
        to an open network (RSN removed entirely) is not flagged, to avoid
        transitional false positives.
        """
        if ssid is None or mfpc is None:
            return None
        key = (bssid, ssid)
        previous = self._pmf_state.get(key)
        alert = None
        if previous is not None and previous["mfpc"] and not mfpc:
            last_key = ("PMF_DOWNGRADE", bssid, ssid)
            last = self._last_alert.get(last_key)
            if last is None or ts - last >= self.config.window_seconds:
                self._last_alert[last_key] = ts
                alert = self._make_alert(
                    type_="PMF_DOWNGRADE",
                    severity="high",
                    src=bssid,
                    dst=None,
                    bssid=bssid,
                    ssid=ssid,
                    channel=channel,
                    count=1,
                    first_ts=ts,
                    last_ts=ts,
                    frame_start=frame_no,
                    frame_end=frame_no,
                )
        self._pmf_state[key] = {"mfpc": mfpc, "ts": ts}
        return alert

    def _malformed_ie_alert(
        self, *, bssid: str, ssid: str | None, ts: float, frame_no: int, channel: int | None
    ) -> Alert | None:
        """Alert on SSID elements longer than the 802.11 limit (32 octets)."""
        key = ("MALFORMED_IE", bssid)
        last = self._last_alert.get(key)
        if last is not None and ts - last < self.config.window_seconds:
            return None
        self._last_alert[key] = ts
        return self._make_alert(
            type_="MALFORMED_IE",
            severity="medium",
            src=bssid,
            dst=None,
            bssid=bssid,
            ssid=ssid,
            channel=channel,
            count=1,
            first_ts=ts,
            last_ts=ts,
            frame_start=frame_no,
            frame_end=frame_no,
        )

    def _weird_alert(
        self,
        *,
        bssid: str,
        ssid: str | None,
        ts: float,
        frame_no: int,
        channel: int | None,
        reasons: list[str],
    ) -> Alert | None:
        key = ("WEIRD", bssid)
        last = self._last_alert.get(key)
        if last is not None and ts - last < self.config.window_seconds:
            return None
        self._last_alert[key] = ts
        return self._make_alert(
            type_="WEIRD",
            severity="low",
            src=bssid,
            dst=None,
            bssid=bssid,
            ssid=ssid,
            channel=channel,
            count=len(reasons),
            first_ts=ts,
            last_ts=ts,
            frame_start=frame_no,
            frame_end=frame_no,
            evidence=json.dumps({"reasons": reasons}, sort_keys=True),
        )

    def _channel_check(
        self, *, bssid: str, channel: int, ts: float, frame_no: int
    ) -> Alert | None:
        """Alert when one BSSID beacons on several channels inside a window.

        Opt-in: sequential channel hopping can misattribute frames that arrive
        mid-retune, so this is noisy on hopping captures.
        """
        seen = self._channels[bssid]
        seen[channel] = ts
        if len(seen) < 2:
            return None
        key = ("MULTICHANNEL", bssid)
        last = self._last_alert.get(key)
        if last is not None and ts - last < self.config.window_seconds:
            return None
        self._last_alert[key] = ts
        return self._make_alert(
            type_="MULTICHANNEL_BSSID",
            severity="medium",
            src=bssid,
            dst=None,
            bssid=bssid,
            ssid=None,
            channel=channel,
            count=1,
            first_ts=ts,
            last_ts=ts,
            frame_start=frame_no,
            frame_end=frame_no,
        )

    def _csa_alert(
        self, *, bssid: str, ts: float, frame_no: int, channel: int | None
    ) -> Alert | None:
        """Alert on Channel Switch Announcement elements (ID 37) in beacons.

        Opt-in: legitimate APs emit CSA during DFS radar events on 5 GHz, so
        this is noisy unless the deployment has no DFS channels.
        """
        key = ("CSA", bssid)
        last = self._last_alert.get(key)
        if last is not None and ts - last < self.config.window_seconds:
            return None
        self._last_alert[key] = ts
        return self._make_alert(
            type_="CHANNEL_SWITCH_ANNOUNCEMENT",
            severity="medium",
            src=bssid,
            dst=None,
            bssid=bssid,
            ssid=None,
            channel=channel,
            count=1,
            first_ts=ts,
            last_ts=ts,
            frame_start=frame_no,
            frame_end=frame_no,
        )

    def _mac_rotation_alert(
        self,
        *,
        src: str | None,
        ssids: list[str],
        ts: float,
        frame_no: int,
        channel: int | None,
    ) -> Alert | None:
        """Group rotating/randomised MACs by shared multi-SSID probe fingerprint.

        The fingerprint must contain at least two SSIDs to avoid the trivial
        false positive where many stations probe one popular SSID. A probe
        request can only carry one SSID, so a multi-SSID probe is itself
        anomalous (802.11 forbids it) — exactly the kind of frame scanners
        and deauth-automation tools emit.
        """
        fingerprint = tuple(sorted(set(ssids)))
        if len(fingerprint) < 2:
            return None
        sources = self._probe_fingerprints[fingerprint]
        sources[src or "unknown"] = ts
        if len(sources) < self.config.mac_rotation_threshold:
            return None
        key = ("MAC_ROTATION", fingerprint)
        last = self._last_alert.get(key)
        if last is not None and ts - last < self.config.window_seconds:
            return None
        self._last_alert[key] = ts
        return self._make_alert(
            type_="MAC_ROTATION",
            severity="medium",
            src=src,
            dst=None,
            bssid=None,
            ssid=",".join(fingerprint),
            channel=channel,
            count=len(sources),
            first_ts=ts,
            last_ts=ts,
            frame_start=frame_no,
            frame_end=frame_no,
        )

    def _fingerprint_alert(
        self, *, bssid: str, fingerprint: str, ts: float, frame_no: int, channel: int | None
    ) -> Alert | None:
        known = self._fingerprints.setdefault(bssid, set())
        # Keep a set, not a single overwritten baseline: a twin seen in one
        # pass must not become the new "legit" fingerprint.
        stable = {
            value
            for value in known
            if value.startswith(f"{_FINGERPRINT_SCHEME}:")
        }
        if fingerprint in known or not stable:
            known.add(fingerprint)
            if len(known) > 8:
                known.pop()
            return None
        key = ("FINGERPRINT", bssid)
        last = self._last_alert.get(key)
        if last is not None and ts - last < self.config.window_seconds:
            return None
        known.add(fingerprint)
        if len(known) > 8:
            known.pop()
        self._last_alert[key] = ts
        return self._make_alert(
            type_="FINGERPRINT_CHANGE",
            severity="high",
            src=bssid,
            dst=None,
            bssid=bssid,
            ssid=None,
            channel=channel,
            count=1,
            first_ts=ts,
            last_ts=ts,
            frame_start=frame_no,
            frame_end=frame_no,
        )

    def _vendor_alert(
        self, *, bssid: str, ssid: str, ts: float, frame_no: int, channel: int | None
    ) -> Alert | None:
        """OUI rule: an allowlisted SSID beaconed by hardware whose vendor is
        not in allowed_vendors is an evil twin on foreign equipment."""
        matched, _ = self._match_ssid(ssid)
        if not self._ssid_allowlist or not matched:
            return None
        if bssid in self._allowlist:
            return None
        if not self.config.allowed_vendors:
            return None
        vendor = self._oui.vendor_of(bssid)
        if vendor is None or vendor in self.config.allowed_vendors:
            return None
        key = ("VENDOR", ssid, bssid)
        last = self._last_alert.get(key)
        if last is not None and ts - last < self.config.window_seconds:
            return None
        self._last_alert[key] = ts
        return self._make_alert(
            type_="VENDOR_MISMATCH",
            severity="high",
            src=bssid,
            dst=None,
            bssid=bssid,
            ssid=ssid,
            channel=channel,
            count=1,
            first_ts=ts,
            last_ts=ts,
            frame_start=frame_no,
            frame_end=frame_no,
            vendor=vendor,
        )

    def _security_change_alert(
        self,
        *,
        bssid: str,
        digest: str | None,
        ts: float,
        frame_no: int,
        channel: int | None,
        ssid: str | None = None,
        summary: dict | None = None,
    ) -> Alert | None:
        """Always-on narrow check: RSN parameters changed for a known BSSID.

        The full IE fingerprint stays opt-in; a changed RSN element is a
        strong security signal with little benign churn. The first-seen value
        is kept as the baseline on a mismatch (a twin must not become legit).
        """
        if digest is None:
            return None
        if bssid not in self._rsn_digests:
            self._rsn_digests[bssid] = digest
            self._rsn_summaries[bssid] = summary
            return None
        previous = self._rsn_digests[bssid]
        if previous is None:
            self._rsn_digests[bssid] = digest
            self._rsn_summaries[bssid] = summary
            return None
        if previous == digest:
            # Populate the decoded baseline if it came from unsummarised
            # persistent state (known_devices carries only the digest).
            self._rsn_summaries.setdefault(bssid, summary)
            # Back on the baseline: cancel any in-flight re-baseline candidate.
            self._rsn_pending.pop(bssid, None)
            return None
        previous_summary = self._rsn_summaries.get(bssid)
        changed: list[str] = []
        if isinstance(previous_summary, dict) and isinstance(summary, dict):
            for field in (
                "version",
                "group_cipher",
                "pairwise_ciphers",
                "akm_suites",
                "capabilities",
                "mfpc",
                "mfpr",
            ):
                if previous_summary.get(field) != summary.get(field):
                    changed.append(field)
            if not changed:
                # The raw element differs only in bytes the decoder ignores
                # (padding or vendor data). Keep the first-seen baseline and
                # do not raise a security alert for it.
                return None
        else:
            changed = ["rsn_element"]
        # Debounced re-baseline: alert on a genuine change, then adopt the new
        # digest as the baseline once it has been seen consecutively. This
        # prevents a single reconfiguration from alerting on every subsequent
        # beacon forever, while a lone (twin) frame never re-baselines.
        pending = self._rsn_pending.get(bssid)
        if pending is not None and pending[0] == digest:
            pending = (digest, pending[1] + 1)
            self._rsn_pending[bssid] = pending
            if pending[1] >= _RSN_REBASELINE_OBSERVATIONS:
                self._rsn_digests[bssid] = digest
                self._rsn_summaries[bssid] = summary
                self._rsn_pending.pop(bssid, None)
                return None
        else:
            self._rsn_pending[bssid] = (digest, 1)
        key = ("SECURITY_CHANGE", bssid)
        last = self._last_alert.get(key)
        if last is not None and ts - last < self.config.window_seconds:
            return None
        self._last_alert[key] = ts
        evidence = {
            "changed": changed,
            "observed": summary,
            "observed_rsn": digest,
            "previous": previous_summary,
            "previous_rsn": previous,
        }
        if ssid is not None:
            evidence["ssid"] = ssid
        return self._make_alert(
            type_="SECURITY_CHANGE",
            severity="high",
            src=bssid,
            dst=None,
            bssid=bssid,
            ssid=ssid,
            channel=channel,
            count=1,
            first_ts=ts,
            last_ts=ts,
            frame_start=frame_no,
            frame_end=frame_no,
            evidence=json.dumps(evidence, sort_keys=True),
        )

    def _security_alert(
        self, *, bssid: str, digest: str | None, ts: float, frame_no: int, channel: int | None
    ) -> Alert | None:
        """Alert when a BSSID that advertised RSN later beacons without it."""
        previous = self._rsn_digests.get(bssid)
        # Never overwrite the first-seen baseline here. _security_change_alert
        # owns self._rsn_digests and re-seeds it silently when it sees None;
        # writing None on a no-RSN beacon would let a twin reset the baseline
        # with one frame and then install its own RSN undetected.
        if previous is None or digest is not None:
            return None
        key = ("SECURITY", bssid)
        last = self._last_alert.get(key)
        if last is not None and ts - last < self.config.window_seconds:
            return None
        self._last_alert[key] = ts
        return self._make_alert(
            type_="SECURITY_DOWNGRADE",
            severity="high",
            src=bssid,
            dst=None,
            bssid=bssid,
            ssid=None,
            channel=channel,
            count=1,
            first_ts=ts,
            last_ts=ts,
            frame_start=frame_no,
            frame_end=frame_no,
        )

    def _signal_alert(
        self, *, bssid: str, signal: int, ts: float, frame_no: int, channel: int | None
    ) -> Alert | None:
        """Alert when beacon power deviates sharply from the BSSID baseline.

        The baseline is a rolling mean seeded from the device store, so it
        works across pcaps. Opt-in: hopping captures can misattribute frames
        mid-retune, which also shifts reported power.
        """
        samples = self._signals[bssid]
        samples.append(signal)
        if len(samples) < 3:
            return None
        baseline = sum(samples) / len(samples)
        if abs(signal - baseline) <= self.config.signal_deviation_db:
            return None
        key = ("SIGNAL", bssid)
        last = self._last_alert.get(key)
        if last is not None and ts - last < self.config.window_seconds:
            return None
        self._last_alert[key] = ts
        return self._make_alert(
            type_="SIGNAL_DEVIATION",
            severity="medium",
            src=bssid,
            dst=None,
            bssid=bssid,
            ssid=None,
            channel=channel,
            count=int(round(abs(signal - baseline))),
            first_ts=ts,
            last_ts=ts,
            frame_start=frame_no,
            frame_end=frame_no,
        )

    def _kick_loop_alert(
        self,
        *,
        client: str | None,
        bssid: str | None,
        kind: str,
        ts: float,
        frame_no: int,
        channel: int | None,
    ) -> Alert | None:
        """Alert when a client repeatedly associates and gets kicked.

        The classic deauth-kick loop: an attacker keeps disconnecting a
        client that keeps reconnecting. ``kind`` is "assoc" for association
        requests and "kick" for deauth/disassoc frames addressed to the
        client.
        """
        if not self.config.detect_kick_loop:
            return None
        if client is None or client in {"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"}:
            # Broadcast kicks cannot be keyed to one client; use the BSSID so
            # a broadcast deauth/assoc pattern still has a stable key.
            client = f"broadcast:{bssid}" if bssid else None
            if client is None:
                return None
        events = self._kick_events[client]
        events.append((kind, ts))
        # A 5-6 s kick cadence is effectively unusable but does not fit the
        # short flood window; use a longer 60 s loop window.
        cutoff = ts - max(60, self.config.window_seconds * 6)
        while events and events[0][1] < cutoff:
            events.popleft()
        assocs = sum(1 for k, _ in events if k == "assoc")
        kicks = sum(1 for k, _ in events if k == "kick")
        threshold = self.config.kick_loop_threshold
        if assocs < threshold or kicks < threshold:
            return None
        key = ("KICK_LOOP", client)
        last = self._last_alert.get(key)
        if last is not None and ts - last < self.config.window_seconds:
            return None
        self._last_alert[key] = ts
        return self._make_alert(
            type_="CLIENT_KICK_LOOP",
            severity="high",
            src=client,
            dst=None,
            bssid=bssid,
            ssid=None,
            channel=channel,
            count=kicks,
            first_ts=events[0][1],
            last_ts=ts,
            frame_start=frame_no,
            frame_end=frame_no,
        )

    def device_summary(self) -> dict[str, dict]:
        """Layer-4 state export for the device-timeline store.

        Returns bounded per-device observations collected this pass: beaconed
        SSIDs, channels seen, and PMF state, keyed by MAC. Consumers merge
        this into the persistent device store.
        """
        summary: dict[str, dict] = {}
        for src, ssids in self._beacons.items():
            if not src or src == "unknown":
                continue
            entry = summary.setdefault(
                src, {"ssids": set(), "channels": set(), "pmf": None, "kind": "ap"}
            )
            entry["ssids"].update(s for s in ssids if s)
        for bssid, channels in self._channels.items():
            entry = summary.setdefault(
                bssid, {"ssids": set(), "channels": set(), "pmf": None, "kind": "ap"}
            )
            entry["channels"].update(channels)
        for (bssid, ssid), state in self._pmf_state.items():
            entry = summary.setdefault(
                bssid, {"ssids": set(), "channels": set(), "pmf": None, "kind": "ap"}
            )
            if ssid:
                entry["ssids"].add(ssid)
            entry["pmf"] = bool(state["mfpc"])
        for bssid, fingerprints in self._fingerprints.items():
            entry = summary.setdefault(
                bssid, {"ssids": set(), "channels": set(), "pmf": None, "kind": "ap"}
            )
            entry["beacon_fingerprint"] = sorted(fingerprints)[0] if fingerprints else None
        for bssid, digest in self._rsn_digests.items():
            entry = summary.setdefault(
                bssid, {"ssids": set(), "channels": set(), "pmf": None, "kind": "ap"}
            )
            entry["rsn_digest"] = digest
        for bssid, samples in self._signals.items():
            if samples:
                entry = summary.setdefault(
                    bssid, {"ssids": set(), "channels": set(), "pmf": None, "kind": "ap"}
                )
                entry["signal_mean_dbm"] = int(round(sum(samples) / len(samples)))
        for mac, mac_counters in self._dev_counters.items():
            if mac and mac != "unknown":
                entry = summary.get(mac)
                if entry is None:
                    entry = summary.setdefault(
                        mac,
                        {"ssids": set(), "channels": set(), "pmf": None, "kind": "device"},
                    )
                entry["counters"] = dict(mac_counters)
        # Enrich every entry after client-only counters have been merged.
        for mac in list(summary):
            vendor = self._oui.vendor_of(mac)
            if vendor:
                summary[mac]["vendor"] = vendor
        return summary

    def feed(self, packet, frame_no: int) -> list[Alert]:
        alerts = self._feed_frame(packet, frame_no)
        if self._ready:
            alerts = list(alerts) + self._ready
            self._ready = []
        return alerts

    def _feed_frame(self, packet, frame_no: int) -> list[Alert]:
        self._bound_tables()
        frame = _as_frame(packet)
        if frame is None:
            return []

        ts = frame.timestamp
        self._flush_expired(ts)
        self._prune_state(ts)
        if frame.type == 1:  # control frames: RF-layer DoS only
            return self._rf_control_alerts(frame, frame_no)
        if frame.type != 0:
            return []

        subtype = frame.subtype
        channel = frame.channel or self.default_channel
        protected = frame.protected

        src = mac_norm(frame.addr2)
        dst = mac_norm(frame.addr1)
        bssid = mac_norm(frame.addr3) or src
        if bssid in {"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"}:
            bssid = src

        # Track the BSSID's own 802.11 sequence counter (only frames sent by
        # the AP itself advance it) for forged-deauth detection below.
        seq = frame.seq
        ap_seq_before: int | None = None
        if seq is not None and bssid and src == bssid:
            seen = self._ap_seq.get(bssid)
            if seen is None:
                self._ap_seq[bssid] = (seq, ts)
            else:
                ap_seq_before = seen[0]
                behind = (seen[0] - seq) % _AP_SEQ_MOD
                # Keep the high-water mark when a frame looks spoofed (behind
                # by more than reordering tolerance but not a wrap/reboot);
                # otherwise follow the AP so a reboot self-heals.
                if not (_AP_SEQ_TOLERANCE <= behind < _AP_SEQ_MOD // 2):
                    self._ap_seq[bssid] = (seq, ts)

        self._track_bssid_activity(
            subtype=subtype,
            ts=ts,
            bssid=bssid,
            src=src,
            dst=dst,
        )

        # Per-MAC activity counters feed the persistent device timelines.
        counters = self._dev_counters[src] if src else None
        if counters is not None:
            counters["frames"] += 1
            if subtype == 4:
                counters["probes"] += 1
            elif subtype in (0, 2):
                counters["assocs"] += 1
            elif subtype == 8:
                counters["beacons"] += 1
            elif subtype == 12:
                counters["deauths_tx"] += 1
            elif subtype == 10:
                counters["disassocs_tx"] += 1
        if dst and dst not in {"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"}:
            if subtype == 12:
                self._dev_counters[dst]["deauths_rx"] += 1
            elif subtype == 10:
                self._dev_counters[dst]["disassocs_rx"] += 1

        alerts: list[Alert] = []

        if self.config.detect_weird:
            reasons = _wireless_weird_reasons(frame)
            if reasons:
                weird = self._weird_alert(
                    bssid=bssid or "unknown",
                    ssid=_ssid(frame),
                    ts=ts,
                    frame_no=frame_no,
                    channel=channel,
                    reasons=reasons,
                )
                if weird:
                    alerts.append(weird)

        if subtype in (12, 10):  # deauth / disassoc
            if subtype == 12:
                forged = self._forged_deauth_alert(
                    bssid=bssid,
                    src=src,
                    dst=dst,
                    seq=seq,
                    expected=ap_seq_before,
                    ts=ts,
                    frame_no=frame_no,
                    channel=channel,
                )
                if forged:
                    alerts.append(forged)
            pmf = self._pmf_alert(
                subtype=subtype,
                src=src,
                dst=dst,
                bssid=bssid,
                channel=channel,
                ts=ts,
                frame_no=frame_no,
                protected=protected,
            )
            if pmf:
                alerts.append(pmf)
            if subtype == 12:
                alert = self._window_alert(
                    key=("DEAUTH", src, bssid),
                    ts=ts,
                    frame_no=frame_no,
                    threshold=self.config.deauth_threshold,
                    type_="DEAUTH_FLOOD",
                    severity="high",
                    src=src,
                    dst=dst,
                    bssid=bssid,
                    ssid=None,
                    channel=channel,
                    protected=protected,
                    single_type="DEAUTH",
                )
            else:
                alert = self._window_alert(
                    key=("DISASSOC", src, bssid),
                    ts=ts,
                    frame_no=frame_no,
                    threshold=self.config.disassoc_threshold,
                    type_="DISASSOC_FLOOD",
                    severity="high",
                    src=src,
                    dst=dst,
                    bssid=bssid,
                    ssid=None,
                    channel=channel,
                    protected=protected,
                    single_type="DISASSOC",
                )
            if alert:
                alerts.append(alert)
            if bssid is not None:
                aggregate = self._bssid_window_alert(
                    subtype=subtype,
                    bssid=bssid,
                    src=src,
                    ts=ts,
                    frame_no=frame_no,
                    threshold=(
                        self.config.deauth_threshold
                        if subtype == 12
                        else self.config.disassoc_threshold
                    ),
                    type_="DEAUTH_FLOOD" if subtype == 12 else "DISASSOC_FLOOD",
                    channel=channel,
                )
                if aggregate:
                    alerts.append(aggregate)
            kick = self._kick_loop_alert(
                client=dst, bssid=bssid, kind="kick", ts=ts, frame_no=frame_no, channel=channel
            )
            if kick:
                alerts.append(kick)
            if subtype == 12 and bssid is not None:
                slow = self._slow_deauth_alert(
                    bssid=bssid, src=src, ts=ts, frame_no=frame_no, channel=channel
                )
                if slow:
                    alerts.append(slow)
            return alerts

        if subtype in (0, 2):  # association / reassociation request
            alert = self._window_alert(
                key=("ASSOC", src, bssid),
                ts=ts,
                frame_no=frame_no,
                threshold=self.config.assoc_threshold,
                type_="ASSOC_FLOOD",
                severity="medium",
                src=src,
                dst=dst,
                bssid=bssid,
                ssid=None,
                channel=channel,
                protected=protected,
            )
            result = [alert] if alert else []
            if self.config.detect_wps and _has_wps_ie(frame):
                wps = self._window_alert(
                    key=("WPS", src, bssid),
                    ts=ts,
                    frame_no=frame_no,
                    threshold=self.config.wps_threshold,
                    type_="WPS_BRUTE",
                    severity="medium",
                    src=src,
                    dst=dst,
                    bssid=bssid,
                    ssid=None,
                    channel=channel,
                    protected=protected,
                )
                if wps:
                    result.append(wps)
            if bssid is not None:
                aggregate = self._bssid_window_alert(
                    subtype=subtype,
                    bssid=bssid,
                    src=src,
                    ts=ts,
                    frame_no=frame_no,
                    threshold=self.config.assoc_threshold,
                    type_="ASSOC_FLOOD",
                    channel=channel,
                    severity="medium",
                )
                if aggregate:
                    result.append(aggregate)
            kick = self._kick_loop_alert(
                client=src, bssid=bssid, kind="assoc", ts=ts, frame_no=frame_no, channel=channel
            )
            if kick:
                result.append(kick)
            return result

        if subtype == 11:  # authentication
            alert = self._window_alert(
                key=("AUTH", src, bssid),
                ts=ts,
                frame_no=frame_no,
                threshold=self.config.auth_threshold,
                type_="AUTH_FLOOD",
                severity="medium",
                src=src,
                dst=dst,
                bssid=bssid,
                ssid=None,
                channel=channel,
                protected=protected,
            )
            result = [alert] if alert else []
            if self.config.detect_wps and _has_wps_ie(frame):
                wps = self._window_alert(
                    key=("WPS", src, bssid),
                    ts=ts,
                    frame_no=frame_no,
                    threshold=self.config.wps_threshold,
                    type_="WPS_BRUTE",
                    severity="medium",
                    src=src,
                    dst=dst,
                    bssid=bssid,
                    ssid=None,
                    channel=channel,
                    protected=protected,
                )
                if wps:
                    result.append(wps)
            if bssid is not None:
                aggregate = self._bssid_window_alert(
                    subtype=subtype,
                    bssid=bssid,
                    src=src,
                    ts=ts,
                    frame_no=frame_no,
                    threshold=self.config.auth_threshold,
                    type_="AUTH_FLOOD",
                    channel=channel,
                    severity="medium",
                )
                if aggregate:
                    result.append(aggregate)
            return result

        if subtype == 4:  # probe request
            alert = self._window_alert(
                key=("PROBE", src, bssid),
                ts=ts,
                frame_no=frame_no,
                threshold=self.config.probe_threshold,
                type_="PROBE_FLOOD",
                severity="low",
                src=src,
                dst=dst,
                bssid=bssid,
                ssid=None,
                channel=channel,
                protected=protected,
            )
            if alert:
                alerts.append(alert)
            aggregate = self._bssid_window_alert(
                subtype=subtype,
                bssid=f"*:{channel}",
                src=src,
                ts=ts,
                frame_no=frame_no,
                threshold=self.config.probe_threshold,
                type_="PROBE_FLOOD",
                channel=channel,
                severity="low",
            )
            if aggregate:
                alerts.append(aggregate)
            if self.config.detect_wps and _has_wps_ie(frame):
                wps = self._window_alert(
                    key=("WPS", src, bssid),
                    ts=ts,
                    frame_no=frame_no,
                    threshold=self.config.wps_threshold,
                    type_="WPS_BRUTE",
                    severity="medium",
                    src=src,
                    dst=dst,
                    bssid=bssid,
                    ssid=None,
                    channel=channel,
                    protected=protected,
                )
                if wps:
                    alerts.append(wps)
            if self.config.detect_mac_rotation:
                rotation = self._mac_rotation_alert(
                    src=src,
                    ssids=_probe_ssids(frame),
                    ts=ts,
                    frame_no=frame_no,
                    channel=channel,
                )
                if rotation:
                    alerts.append(rotation)
            return alerts

        if subtype == 5:  # probe response
            if not (
                self.config.detect_karma
                or self.config.detect_malformed_ie
                or self._ssid_allowlist
                or self.config.detect_pmf_downgrade
            ):
                return []
            ssid = _ssid(frame)
            if not ssid:
                return []
            if self.config.detect_karma and src is not None:
                alert = self._karma_alert(
                    src=src, ssid=ssid, ts=ts, frame_no=frame_no, channel=channel
                )
                if alert:
                    alerts.append(alert)
            if bssid is not None:
                if self._ssid_allowlist:
                    alert = self._evil_twin_alert(
                        bssid=bssid, ssid=ssid, ts=ts, frame_no=frame_no, channel=channel
                    )
                    if alert:
                        alerts.append(alert)
                if self.config.detect_malformed_ie:
                    length = _ssid_len(frame)
                    if length is not None and length > 32:
                        alert = self._malformed_ie_alert(
                            bssid=bssid, ssid=ssid, ts=ts, frame_no=frame_no, channel=channel
                        )
                        if alert:
                            alerts.append(alert)
                if self.config.detect_pmf_downgrade:
                    alert = self._pmf_check(
                        bssid=bssid,
                        ssid=ssid,
                        mfpc=_rsn_mfpc(frame),
                        ts=ts,
                        frame_no=frame_no,
                        channel=channel,
                    )
                    if alert:
                        alerts.append(alert)
            return alerts

        if subtype == 8:  # beacon
            ssid = _ssid(frame)
            seen = self._beacons[src or "unknown"]
            cutoff = ts - self.config.window_seconds
            for old_ssid, old_ts in list(seen.items()):
                if old_ts < cutoff:
                    del seen[old_ssid]
            seen[ssid or ""] = ts
            if bssid is not None:
                channel_alert = self._beacon_bssid_alert(
                    bssid=bssid, ts=ts, frame_no=frame_no, channel=channel
                )
                if channel_alert:
                    alerts.append(channel_alert)

            if bssid is not None:
                if self._ssid_allowlist:
                    alert = self._evil_twin_alert(
                        bssid=bssid, ssid=ssid or "", ts=ts, frame_no=frame_no, channel=channel
                    )
                    if alert:
                        alerts.append(alert)
                if self.config.detect_malformed_ie:
                    length = _ssid_len(frame)
                    if length is not None and length > 32:
                        alert = self._malformed_ie_alert(
                            bssid=bssid, ssid=ssid, ts=ts, frame_no=frame_no, channel=channel
                        )
                        if alert:
                            alerts.append(alert)
                if self.config.detect_pmf_downgrade:
                    alert = self._pmf_check(
                        bssid=bssid,
                        ssid=ssid,
                        mfpc=_rsn_mfpc(frame),
                        ts=ts,
                        frame_no=frame_no,
                        channel=channel,
                    )
                    if alert:
                        alerts.append(alert)
                if self.config.detect_multichannel and channel is not None:
                    alert = self._channel_check(
                        bssid=bssid, channel=channel, ts=ts, frame_no=frame_no
                    )
                    if alert:
                        alerts.append(alert)
                if self.config.detect_csa and _has_ie(frame, 37):
                    alert = self._csa_alert(
                        bssid=bssid, ts=ts, frame_no=frame_no, channel=channel
                    )
                    if alert:
                        alerts.append(alert)
                if self.config.detect_fingerprint_change:
                    alert = self._fingerprint_alert(
                        bssid=bssid,
                        fingerprint=_beacon_fingerprint(
                            frame, self.config.fingerprint_ie_ids
                        ),
                        ts=ts,
                        frame_no=frame_no,
                        channel=channel,
                    )
                    if alert:
                        alerts.append(alert)
                if self.config.detect_vendor_mismatch and ssid:
                    alert = self._vendor_alert(
                        bssid=bssid, ssid=ssid, ts=ts, frame_no=frame_no, channel=channel
                    )
                    if alert:
                        alerts.append(alert)
                digest = _rsn_digest(frame)
                alert = self._security_change_alert(
                    bssid=bssid, digest=digest, ts=ts, frame_no=frame_no,
                    channel=channel, ssid=ssid, summary=_rsn_summary(frame),
                )
                if alert:
                    alerts.append(alert)
                if self.config.detect_security_downgrade:
                    alert = self._security_alert(
                        bssid=bssid,
                        digest=digest,
                        ts=ts,
                        frame_no=frame_no,
                        channel=channel,
                    )
                    if alert:
                        alerts.append(alert)
                if self.config.detect_signal_deviation:
                    signal = _signal_dbm(frame)
                    if signal is not None:
                        alert = self._signal_alert(
                            bssid=bssid,
                            signal=signal,
                            ts=ts,
                            frame_no=frame_no,
                            channel=channel,
                        )
                        if alert:
                            alerts.append(alert)

            if len(seen) >= self.config.beacon_threshold:
                key = ("BEACON", src)
                last = self._last_alert.get(key)
                if last is None or ts - last >= self.config.window_seconds:
                    self._last_alert[key] = ts
                    alerts.append(
                        self._make_alert(
                            type_="BEACON_FLOOD",
                            severity="medium",
                            src=src,
                            dst=dst,
                            bssid=bssid,
                            ssid=None,
                            channel=channel,
                            count=len(seen),
                            first_ts=min(seen.values()),
                            last_ts=ts,
                            frame_start=frame_no,
                            frame_end=frame_no,
                            protected=protected,
                        )
                    )

            self._rogue_ap_alert(
                bssid=bssid,
                src=src,
                dst=dst,
                ssid=ssid,
                ts=ts,
                frame_no=frame_no,
                channel=channel,
                protected=protected,
            )
            return alerts

        return []

    def finish(self) -> list[Alert]:
        for pkey in list(self._pending):
            self._finalize_pending(pkey)
        ready = self._ready
        self._ready = []
        return ready


def learn_authorized_aps(path: str) -> dict[str, list[str]]:
    """Collect beaconed (SSID, BSSID) pairs from a capture for training mode.

    Returns ``{"rogue_ssid_allowlist": [...], "rogue_ap_allowlist": [...]}``,
    ready to merge into the detection config. Only beacon frames with a
    non-empty SSID count; hidden-SSID beacons and probe responses would teach
    the allowlist nothing useful. Unparsable records are skipped.
    """
    names: set[str] = set()
    bssids: set[str] = set()
    for _timestamp, _linktype, record in iter_capture(path):
        try:
            frame = parse_frame(record)
        except WirelessError:
            continue
        if frame.type != 0 or frame.subtype != 8:
            continue
        name = _wireless_ssid(frame)
        bssid = mac_norm(frame.addr3) or mac_norm(frame.addr2)
        if not name or not bssid:
            continue
        names.add(name)
        bssids.add(bssid)
    return {
        "rogue_ssid_allowlist": sorted(names),
        "rogue_ap_allowlist": sorted(bssids),
    }


def detect_packets(
    packets: Iterable,
    config: DetectionConfig,
    *,
    default_channel: int | None = None,
    evidence: str | None = None,
) -> list[Alert]:
    detector = Detector(config, default_channel=default_channel, evidence=evidence)
    alerts: list[Alert] = []
    for frame_no, pkt in enumerate(packets, 1):
        alerts.extend(detector.feed(pkt, frame_no))
    alerts.extend(detector.finish())
    return alerts


def _baseline_alert(
    anomaly: dict,
    *,
    window_seconds: int,
    pcap: str,
) -> Alert:
    """Convert one baseline anomaly into the standard alert shape."""
    details = {
        "pcap": pcap,
        "key": anomaly.get("key"),
        "kind": anomaly.get("kind"),
        "bssid": anomaly.get("bssid"),
        "src_mac": anomaly.get("src_mac"),
        "metric": anomaly.get("metric"),
        "count": anomaly.get("count"),
        "bucket": anomaly.get("bucket"),
        "mean": anomaly.get("mean"),
        "variance": anomaly.get("variance"),
        "z": anomaly.get("z"),
        "samples": anomaly.get("samples"),
        "threshold_z": anomaly.get("threshold_z"),
        "min_count": anomaly.get("min_count"),
    }
    return Alert(
        timestamp=anomaly["last_seen"],
        type=anomaly["type"],
        severity=anomaly.get("severity", "medium"),
        src_mac=anomaly.get("src_mac"),
        dst_mac=None,
        bssid=anomaly.get("bssid"),
        ssid=None,
        channel=None,
        count=int(anomaly.get("count", 0)),
        window_seconds=window_seconds,
        first_seen=anomaly["first_seen"],
        last_seen=anomaly["last_seen"],
        evidence=json.dumps(details, sort_keys=True),
    )


def process_pcap(
    path: str,
    config: DetectionConfig | Config,
    *,
    default_channel: int | None = None,
    state_dir: str | os.PathLike[str] | None = None,
    now: float | None = None,
) -> list[Alert]:
    result = process_pcap_full(
        path,
        config,
        default_channel=default_channel,
        state_dir=state_dir,
        now=now,
        persist_state=False,
    )
    return result["alerts"]


def process_pcap_full(
    path: str,
    config: DetectionConfig | Config,
    *,
    default_channel: int | None = None,
    known_devices: dict | None = None,
    state_dir: str | os.PathLike[str] | None = None,
    now: float | None = None,
    detector: "Detector | None" = None,
    persist_state: bool = True,
) -> dict:
    """Parse one pcap and return alerts, frame count, device observations,
    and per-BSSID activity for behavioral baselines.

    ``known_devices`` seeds the layer-4 state (fingerprints, RSN digests,
    signal baselines) from the persistent device store so detections work
    across pcaps. ``state_dir`` enables behavioral baselines when the
    detection config asks for them; a full Config may be passed instead of a
    DetectionConfig, in which case its ``state_dir`` is used.
    """
    state_directory = state_dir
    if state_directory is None:
        state_directory = getattr(config, "state_dir", None)
    detection = getattr(config, "detection", None)
    if isinstance(detection, DetectionConfig):
        config = detection
    state_path = (
        Path(state_directory) / "detector-state.json"
        if state_directory is not None and persist_state
        else None
    )
    capture_stats: dict[str, int] = {}
    reader = iter_frames(path, stats=capture_stats)
    truncated: str | None = None
    try:
        alerts: list[Alert] = []
        if detector is None:
            detector = Detector(
                config,
                default_channel=default_channel,
                evidence=str(path),
                known_devices=known_devices,
                state_path=state_path,
            )
        else:
            detector.evidence = str(path)
        frames = 0
        try:
            for frame_no, frame in enumerate(reader, 1):
                alerts.extend(detector.feed(frame, frame_no))
                frames = frame_no
        except WirelessError as exc:
            # A capture cut mid-record (power loss, Ctrl-C) still has
            # readable frames before the cut; keep their alerts.
            if "truncated" not in str(exc):
                raise
            truncated = str(exc)
        alerts.extend(detector.finish())
        detector.save_state()
        result = {
            "alerts": alerts,
            "frames": frames,
            "truncated": truncated,
            "skipped": capture_stats.get("skipped", 0),
            "devices": detector.device_summary(),
            "detector": detector,
            "bssid_activity": detector.bssid_activity(),
        }
        if config.detect_behavioral_baselines and state_directory is not None:
            try:
                from .baselines import Baselines

                baselines = Baselines(config, state_dir=state_directory)
                anomalies = baselines.observe_pcap(result, now=now)
                result["alerts"].extend(
                    _baseline_alert(
                        anomaly,
                        window_seconds=config.window_seconds,
                        pcap=str(path),
                    )
                    for anomaly in anomalies
                )
                baselines.save()
            except Exception:
                # Baseline state must never suppress the core IDS alerts.
                LOG.exception("behavioral baseline update failed for %s", path)
        return result
    finally:
        close = getattr(reader, "close", None)
        if close is not None:
            close()
