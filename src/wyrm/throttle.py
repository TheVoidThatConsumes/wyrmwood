"""Per-alert-type token buckets (Kismet-style rate/burst limiting).

Applied in the watchdog pipeline so a detection loop can never flood the
local JSONL or the sinks. ``wyrm detect`` stays unfiltered for forensics.
"""
from __future__ import annotations

import threading
import time
from collections import Counter
from typing import Iterable

from .detector import Alert

# (tokens per second, burst) per alert type, modelled on Kismet's
# kismet_alerts.conf (e.g. DEAUTHFLOOD,5/min,2/sec). Anything unlisted uses
# the default bucket.
_BUCKETS = {
    "DEAUTH_FLOOD": (5.0 / 60.0, 2),
    "DISASSOC_FLOOD": (5.0 / 60.0, 2),
    "ASSOC_FLOOD": (10.0 / 60.0, 4),
    "AUTH_FLOOD": (10.0 / 60.0, 4),
    "PROBE_FLOOD": (10.0 / 60.0, 4),
    "BEACON_FLOOD": (5.0 / 60.0, 2),
    "DEAUTH": (20.0 / 60.0, 5),
    "DISASSOC": (20.0 / 60.0, 5),
}
_DEFAULT_BUCKET = (30.0 / 60.0, 10)


class TypeThrottle:
    """One token bucket per (alert type, entity).

    Bucketing per BSSID/victim prevents decoy BSSIDs from exhausting the
    budget for a real target. Allowlisted (owned) BSSIDs bypass the bucket.
    """

    def __init__(
        self, clock=time.monotonic, allow_bssids: Iterable[str] | None = None
    ) -> None:
        self._clock = clock
        self._tokens: dict[tuple[str, str], float] = {}
        self._last: dict[tuple[str, str], float] = {}
        self._allow = {
            str(mac).strip().lower() for mac in (allow_bssids or ()) if mac
        }
        self._lock = threading.Lock()
        self.dropped_by_entity: Counter[str] = Counter()
        self.dropped = 0

    def _bucket(self, alert_type: str) -> tuple[float, float]:
        return _BUCKETS.get(alert_type, _DEFAULT_BUCKET)

    @staticmethod
    def _entity(alert: Alert) -> str:
        # Beacon floods are channel-wide; keep one bucket to bound volume.
        if alert.type == "BEACON_FLOOD":
            return "*"
        for value in (alert.bssid, alert.dst_mac, alert.src_mac):
            if value:
                return str(value).lower()
        return "*"

    def allow(self, alert: Alert) -> bool:
        entity = self._entity(alert)
        if entity in self._allow:
            return True
        rate, burst = self._bucket(alert.type)
        key = (alert.type, entity)
        now = self._clock()
        with self._lock:
            tokens = self._tokens.get(key, burst)
            last = self._last.get(key, now)
            tokens = min(burst, tokens + (now - last) * rate)
            self._last[key] = now
            if tokens >= 1.0:
                self._tokens[key] = tokens - 1.0
                return True
            self._tokens[key] = tokens
            self.dropped += 1
            self.dropped_by_entity[entity] += 1
            return False

    def filter(self, alerts: Iterable[Alert]) -> list[Alert]:
        return [alert for alert in alerts if self.allow(alert)]
