from __future__ import annotations

from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass
from typing import Iterable, Iterator

from scapy.all import Dot11, Dot11Elt, PcapReader, RadioTap

from .config import DetectionConfig
from .contracts import SCHEMA_VERSION, SOURCE_IDS, alert_identity, stable_id
from .util import freq_to_channel, mac_norm, ts_to_iso


@dataclass
class Alert:
    timestamp: str
    type: str
    severity: str
    src_mac: str | None
    dst_mac: str | None
    bssid: str | None
    ssid: str | None
    channel: int | None
    count: int
    window_seconds: int
    first_seen: str
    last_seen: str
    source: str = SOURCE_IDS
    id: str = ""
    protected: bool | None = None
    evidence: str | None = None
    frame_start: int | None = None
    frame_end: int | None = None
    schema_version: int = SCHEMA_VERSION
    tool: str = "wyrm"

    def __post_init__(self) -> None:
        if not self.source:
            self.source = SOURCE_IDS
        if not self.id:
            self.id = stable_id(self.source, "alert", alert_identity(self))

    def to_dict(self) -> dict:
        return asdict(self)


def _packet_time(pkt) -> float:
    try:
        return float(pkt.time)
    except (TypeError, ValueError):
        return 0.0


def _channel(pkt, default: int | None) -> int | None:
    try:
        rt = pkt.getlayer(RadioTap)
        if rt is not None:
            raw = getattr(rt, "ChannelFrequency", None)
            if raw is None:
                # Older Scapy uses Channel; reading the field dict avoids the
                # deprecation warning that getattr(rt, "Channel") raises.
                raw = getattr(rt, "fields", {}).get("Channel")
            if raw:
                return freq_to_channel(raw) or default
    except Exception:
        pass
    return default


def _ssid(pkt) -> str | None:
    elt = pkt.getlayer(Dot11Elt)
    while elt is not None:
        if getattr(elt, "ID", None) == 0:
            info = getattr(elt, "info", b"")
            if isinstance(info, bytes):
                return info.decode("utf-8", "replace")
            return str(info)
        payload = getattr(elt, "payload", None)
        nxt = payload.getlayer(Dot11Elt) if payload is not None else None
        if nxt is elt:
            break
        elt = nxt
    return None


def _protected(d11) -> bool | None:
    """802.11 Protected Frame flag (used by 802.11w/PMF)."""
    try:
        return bool(getattr(d11, "FCfield").protected)
    except Exception:
        return None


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
    ) -> None:
        self.config = config
        self.default_channel = default_channel
        self.evidence = evidence
        self._windows: dict[tuple, deque] = defaultdict(deque)
        self._last_alert: dict[tuple, float] = {}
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
        self._last_prune = ts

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
            evidence=self.evidence,
            frame_start=frame_start,
            frame_end=frame_end,
        )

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
        dq = self._windows[key]
        dq.append((ts, frame_no))
        cutoff = ts - self.config.window_seconds
        while dq and dq[0][0] < cutoff:
            dq.popleft()

        if len(dq) < threshold:
            if self.config.emit_single and single_type:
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

        last = self._last_alert.get(key)
        if last is not None and ts - last < self.config.window_seconds:
            return None
        self._last_alert[key] = ts

        first_ts, first_frame = dq[0]
        return self._make_alert(
            type_=type_,
            severity=severity,
            src=src,
            dst=dst,
            bssid=bssid,
            ssid=ssid,
            channel=channel,
            count=len(dq),
            first_ts=first_ts,
            last_ts=ts,
            frame_start=first_frame,
            frame_end=frame_no,
            protected=protected,
        )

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
    ) -> Alert | None:
        """Aggregate deauth/disassoc window keyed on BSSID alone.

        Only fires when more than one distinct source contributes, so a
        single-source flood is reported once by the per-(src, bssid) detector
        and never duplicated here. This catches floods with randomised or
        spoofed source MACs, which per-source windows cannot see (CRIT-1).
        """
        key = ("DEAUTH_BSSID", bssid) if subtype == 12 else ("DISASSOC_BSSID", bssid)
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

        last = self._last_alert.get(key)
        if last is not None and ts - last < self.config.window_seconds:
            return None
        self._last_alert[key] = ts

        first_ts, first_frame, _ = dq[0]
        return self._make_alert(
            type_=type_,
            severity="high",
            src=None,
            dst=None,
            bssid=bssid,
            ssid=None,
            channel=channel,
            count=len(dq),
            first_ts=first_ts,
            last_ts=ts,
            frame_start=first_frame,
            frame_end=frame_no,
        )

    def feed(self, pkt, frame_no: int) -> list[Alert]:
        d11 = pkt.getlayer(Dot11)
        if d11 is None or int(getattr(d11, "type", -1)) != 0:
            return []

        subtype = int(getattr(d11, "subtype", -1))
        ts = _packet_time(pkt)
        self._prune_state(ts)
        channel = _channel(pkt, self.default_channel)
        protected = _protected(d11)

        src = mac_norm(getattr(d11, "addr2", None))
        dst = mac_norm(getattr(d11, "addr1", None))
        bssid = mac_norm(getattr(d11, "addr3", None)) or src
        if bssid in {"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"}:
            bssid = src

        alerts: list[Alert] = []

        if subtype in (12, 10):  # deauth / disassoc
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
            return [alert] if alert else []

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
            return [alert] if alert else []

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
            return [alert] if alert else []

        if subtype == 8:  # beacon
            ssid = _ssid(pkt)
            seen = self._beacons[src or "unknown"]
            cutoff = ts - self.config.window_seconds
            for old_ssid, old_ts in list(seen.items()):
                if old_ts < cutoff:
                    del seen[old_ssid]
            seen[ssid or ""] = ts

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

            if self._allowlist and bssid not in self._allowlist:
                key = ("ROGUE", bssid)
                last = self._last_alert.get(key)
                if last is None or ts - last >= self.config.window_seconds:
                    self._last_alert[key] = ts
                    alerts.append(
                        self._make_alert(
                            type_="ROGUE_AP",
                            severity="medium",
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
                    )
            return alerts

        return []

    def finish(self) -> list[Alert]:
        return []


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


def process_pcap(
    path: str,
    config: DetectionConfig,
    *,
    default_channel: int | None = None,
) -> list[Alert]:
    reader = PcapReader(str(path))
    try:
        alerts: list[Alert] = []
        detector = Detector(config, default_channel=default_channel, evidence=str(path))
        for frame_no, pkt in enumerate(reader, 1):
            alerts.extend(detector.feed(pkt, frame_no))
        alerts.extend(detector.finish())
        return alerts
    finally:
        reader.close()


def iter_pcap(path: str) -> Iterator:
    reader = PcapReader(str(path))
    try:
        for pkt in reader:
            yield pkt
    finally:
        reader.close()
