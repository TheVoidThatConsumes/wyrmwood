"""Per-alert-type token buckets (Kismet-style rate/burst limiting).

Applied in the watchdog pipeline so a detection loop can never flood the
local JSONL or the sinks. ``wyrm detect`` stays unfiltered for forensics.
"""
from __future__ import annotations

import threading
import time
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
    """One token bucket per alert type; excess alerts are counted, not sent."""

    def __init__(self, clock=time.monotonic) -> None:
        self._clock = clock
        self._tokens: dict[str, float] = {}
        self._last: dict[str, float] = {}
        self._lock = threading.Lock()
        self.dropped = 0

    def _bucket(self, alert_type: str) -> tuple[float, float]:
        return _BUCKETS.get(alert_type, _DEFAULT_BUCKET)

    def allow(self, alert: Alert) -> bool:
        rate, burst = self._bucket(alert.type)
        now = self._clock()
        with self._lock:
            tokens = self._tokens.get(alert.type, burst)
            last = self._last.get(alert.type, now)
            tokens = min(burst, tokens + (now - last) * rate)
            self._last[alert.type] = now
            if tokens >= 1.0:
                self._tokens[alert.type] = tokens - 1.0
                return True
            self._tokens[alert.type] = tokens
            self.dropped += 1
            return False

    def filter(self, alerts: Iterable[Alert]) -> list[Alert]:
        return [alert for alert in alerts if self.allow(alert)]
