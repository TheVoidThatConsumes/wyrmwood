from __future__ import annotations

from wyrm.config import DetectionConfig
from wyrm_ids.detector import Alert, detect_packets
from wyrm_ids.throttle import TypeThrottle


def make_alert(alert_type="DEAUTH_FLOOD") -> Alert:
    return Alert(
        timestamp="2026-12-02T14:00:00Z",
        type=alert_type,
        severity="high",
        src_mac="aa:aa:aa:aa:aa:aa",
        dst_mac=None,
        bssid="bb:bb:bb:bb:bb:bb",
        ssid=None,
        channel=6,
        count=10,
        window_seconds=10,
        first_seen="2026-12-02T13:59:50Z",
        last_seen="2026-12-02T14:00:00Z",
    )


def test_flood_bucket_caps_burst():
    throttle = TypeThrottle(clock=lambda: 1000.0)
    alerts = [make_alert() for _ in range(10)]
    kept = throttle.filter(alerts)
    # DEAUTH_FLOOD bucket: burst 2.
    assert len(kept) == 2
    assert throttle.dropped == 8


def test_bucket_refills_over_time():
    clock = {"now": 1000.0}

    def fake_clock():
        return clock["now"]

    throttle = TypeThrottle(clock=fake_clock)
    assert len(throttle.filter([make_alert() for _ in range(5)])) == 2
    clock["now"] = 1000.0 + 3600.0  # an hour later: refilled to burst
    assert len(throttle.filter([make_alert() for _ in range(3)])) == 2


def test_unlisted_types_use_default_bucket():
    throttle = TypeThrottle(clock=lambda: 1000.0)
    alerts = [make_alert("EVIL_TWIN") for _ in range(15)]
    kept = throttle.filter(alerts)
    assert len(kept) == 10


def test_buckets_are_per_entity_not_global():
    throttle = TypeThrottle(clock=lambda: 1000.0)
    decoys = [make_alert() for _ in range(10)]
    for index, alert in enumerate(decoys):
        alert.bssid = f"bb:bb:bb:bb:bb:{index:02x}"
    real = [make_alert() for _ in range(3)]
    for alert in real:
        alert.bssid = "cc:cc:cc:cc:cc:cc"
    kept = throttle.filter(decoys + real)
    kept_bssids = {alert.bssid for alert in kept}
    assert "cc:cc:cc:cc:cc:cc" in kept_bssids
    assert throttle.dropped == 1
    assert throttle.dropped_by_entity["cc:cc:cc:cc:cc:cc"] == 1


def test_allowlisted_bssid_bypasses_throttle():
    throttle = TypeThrottle(
        clock=lambda: 1000.0, allow_bssids={"BB:BB:BB:BB:BB:BB"}
    )
    assert len(throttle.filter([make_alert() for _ in range(5)])) == 5
    assert throttle.dropped == 0


def test_global_ceiling_bounds_mac_rotation():
    # Rotating the source MAC must not give an attacker a fresh per-entity
    # burst for every spoofed address: the global per-type ceiling bounds the
    # total volume even when each alert names a distinct entity.
    from wyrm_ids.throttle import _GLOBAL_BURST_MULTIPLE

    throttle = TypeThrottle(clock=lambda: 1000.0)
    # DEAUTH_FLOOD per-entity burst is 2; the ceiling is 2 * 64 = 128.
    ceiling = 2 * _GLOBAL_BURST_MULTIPLE
    alerts = [make_alert() for _ in range(500)]
    for index, alert in enumerate(alerts):
        alert.bssid = f"bb:bb:bb:bb:bb:{index:02x}"
    kept = throttle.filter(alerts)
    assert len(kept) <= ceiling
    assert throttle.dropped > 0


def test_global_ceiling_applies_to_allowlisted_spoof():
    # Spoofing an allowlisted BSSID skips the per-entity bucket but not the
    # global ceiling, so the total volume stays bounded.
    from wyrm_ids.throttle import _GLOBAL_BURST_MULTIPLE

    throttle = TypeThrottle(
        clock=lambda: 1000.0, allow_bssids={"BB:BB:BB:BB:BB:BB"}
    )
    ceiling = 2 * _GLOBAL_BURST_MULTIPLE
    alerts = [make_alert() for _ in range(500)]
    kept = throttle.filter(alerts)
    assert len(kept) <= ceiling
