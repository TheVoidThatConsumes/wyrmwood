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
# Global per-type ceiling is a large multiple of the per-entity burst: it
# bounds the TOTAL volume a MAC-rotating attacker can push for one alert type
# without starving a single real target (which the per-entity bucket below
# still isolates from decoy BSSIDs).
_GLOBAL_BURST_MULTIPLE = 64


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
        # Global per-type buckets, independent of the (attacker-spoofable)
        # entity key, so a MAC-rotating attacker cannot get a fresh per-entity
        # burst for every spoofed address.
        self._type_tokens: dict[str, float] = {}
        self._type_last: dict[str, float] = {}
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
        rate, burst = self._bucket(alert.type)
        now = self._clock()
        with self._lock:
            # Global per-type ceiling, independent of the (spoofable) entity
            # key, bounds the total volume a MAC-rotating attacker can push for
            # one alert type. It also applies to allowlisted BSSIDs, so a
            # spoofed owned MAC cannot bypass the bound entirely. The ceiling
            # is a large multiple of the per-entity burst, so the per-entity
            # buckets below still isolate a real target from decoys.
            g_burst = max(1, burst * _GLOBAL_BURST_MULTIPLE)
            g_rate = rate * _GLOBAL_BURST_MULTIPLE
            type_tokens = self._type_tokens.get(alert.type, g_burst)
            type_last = self._type_last.get(alert.type, now)
            type_tokens = min(g_burst, type_tokens + (now - type_last) * g_rate)
            self._type_last[alert.type] = now
            if type_tokens < 1.0:
                self._type_tokens[alert.type] = type_tokens
                self.dropped += 1
                self.dropped_by_entity[self._entity(alert)] += 1
                return False
            self._type_tokens[alert.type] = type_tokens - 1.0

            entity = self._entity(alert)
            if entity in self._allow:
                return True
            key = (alert.type, entity)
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
