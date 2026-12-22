from __future__ import annotations

import os

import pytest

from wyrm.alerts import append_alerts, filter_alerts, iter_alerts
from wyrm_ids.detector import Alert


def make_alert(**overrides) -> Alert:
    data = {
        "timestamp": "2026-12-02T14:00:00Z",
        "type": "DEAUTH_FLOOD",
        "severity": "high",
        "src_mac": "aa:aa:aa:aa:aa:aa",
        "dst_mac": "cc:cc:cc:cc:cc:cc",
        "bssid": "bb:bb:bb:bb:bb:bb",
        "ssid": None,
        "channel": 6,
        "count": 12,
        "window_seconds": 10,
        "first_seen": "2026-12-02T13:59:55Z",
        "last_seen": "2026-12-02T14:00:00Z",
    }
    data.update(overrides)
    return Alert(**data)


def test_append_and_read(tmp_path):
    path = tmp_path / "alerts.jsonl"
    assert append_alerts([make_alert()], path) == 1
    rows = list(iter_alerts(path))
    assert len(rows) == 1
    assert rows[0]["type"] == "DEAUTH_FLOOD"


def test_filter_by_type_and_severity(tmp_path):
    path = tmp_path / "alerts.jsonl"
    append_alerts(
        [
            make_alert(type="DEAUTH_FLOOD", severity="high"),
            make_alert(type="BEACON_FLOOD", severity="medium"),
        ],
        path,
    )
    rows = filter_alerts(iter_alerts(path), type_="deauth_flood")
    assert len(rows) == 1
    assert rows[0]["type"] == "DEAUTH_FLOOD"

    rows = filter_alerts(iter_alerts(path), min_severity="high")
    assert len(rows) == 1
    assert rows[0]["severity"] == "high"


def test_filter_limit(tmp_path):
    path = tmp_path / "alerts.jsonl"
    append_alerts([make_alert(), make_alert(), make_alert()], path)
    rows = filter_alerts(iter_alerts(path), limit=2)
    assert len(rows) == 2


def test_source_filter_accepts_legacy_and_new(tmp_path):
    path = tmp_path / "alerts.jsonl"
    append_alerts(
        [
            make_alert(source="wyrm-ids"),
            make_alert(source="wyrm"),
        ],
        path,
    )
    current = filter_alerts(iter_alerts(path), source="wyrm-ids")
    legacy = filter_alerts(iter_alerts(path), source="wyrm")
    assert len(current) == 2
    assert len(legacy) == 2


@pytest.mark.skipif(
    os.geteuid() == 0, reason="root ignores directory permissions"
)
def test_iter_alerts_does_not_treat_an_unreadable_log_as_empty(tmp_path):
    locked = tmp_path / "locked"
    locked.mkdir()
    path = locked / "alerts.jsonl"
    path.write_text("{}\n", encoding="utf-8")
    locked.chmod(0o000)
    try:
        with pytest.raises(PermissionError):
            list(iter_alerts(path))
    finally:
        locked.chmod(0o700)
