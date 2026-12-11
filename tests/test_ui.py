from __future__ import annotations

import io

from wyrm import ui


STATUS = {
    "interface": "wlan1",
    "interfaces": ["wlan1"],
    "hop_channels": [],
    "type": "monitor",
    "channel": 1,
    "capture_service": "active",
    "detector_service": "active",
    "outbox": {"pending": 0, "accepted": 1, "duplicate": 0, "dead": 0, "blocked": 0},
    "spool": {"count": 1, "bytes": 1024, "newest": None, "newest_age": 0},
    "alerts": {"count": 0, "path": "/tmp/alerts", "last": None},
}
HEALTH = {
    "status": "ok",
    "severity": "info",
    "health": {
        "capture": {
            "state": "active",
            "interface": "wlan1",
            "channel": 1,
            "last_pcap_age_s": 1,
            "drop_pct": 0.0,
            "restarts": 0,
        },
        "detector": {
            "state": "active",
            "frames_processed_1h": 100,
            "devices_tracked": 2,
            "backlog_pcaps": 0,
        },
        "vpn": {
            "state": "configured",
            "applied": True,
            "provider": "strongswan",
            "interface": "xfrmi42",
        },
        "vpn_suricata": {"suricata_active": True},
        "sink": {"pending": 0, "accepted": 1, "dead": 0, "blocked": 0},
        "disk": {"free_bytes": 1024**3, "free_pct": 50.0},
        "reasons": [],
    },
}


def test_ansi_disabled_for_non_tty():
    assert ui.ansi_enabled(io.StringIO()) is False


def test_dashboard_plain_has_panels_and_no_ansi():
    text = ui.render_dashboard(
        STATUS, HEALTH, version="0.1.2", host="sensor", enabled=False, width=90
    )
    assert "WYRMWOOD" in text
    assert "SENSOR" in text
    assert "DETECTION" in text
    assert "VPN" in text
    assert "SINKS / DISK" in text
    assert "\x1b[" not in text


def test_dashboard_ansi_has_color():
    text = ui.render_dashboard(
        STATUS, HEALTH, version="0.1.2", host="sensor", enabled=True, width=90
    )
    assert "WYRMWOOD" in text
    assert "\x1b[" in text


def test_dashboard_compact_banner_fits_narrow_width():
    text = ui.render_dashboard(
        STATUS, HEALTH, version="0.1.2", host="sensor", enabled=False, width=64
    )
    banner = [line for line in text.splitlines() if "█" in line]
    assert banner
    assert max(len(line) for line in banner) <= 64


def test_chip_states():
    assert "●" in ui.chip("active")
    assert "▲" in ui.chip("degraded")
    assert "✖" in ui.chip("critical")


def test_dashboard_blocked_sink_is_not_idle():
    import copy

    health = copy.deepcopy(HEALTH)
    health["health"]["sink"] = {
        "pending": 0,
        "accepted": 0,
        "dead": 0,
        "blocked": 3,
    }
    text = ui.render_dashboard(
        STATUS, health, version="0.1.2", host="sensor", enabled=False, width=90
    )
    assert "ocelli     configured" in text


def test_dashboard_narrow_width_does_not_wrap_panels():
    text = ui.render_dashboard(
        STATUS, HEALTH, version="0.1.2", host="sensor", enabled=False, width=40
    )
    assert max(len(line) for line in text.splitlines()) <= 40


def test_truncate_visible_keeps_ansi_and_counts_visible_text():
    text = "\x1b[31mabcdef\x1b[0m"
    truncated = ui._truncate_visible(text, 4)
    assert truncated.startswith("\x1b[31m")
    assert "…" in truncated
    assert ui._visible_len(truncated) == 4
