from __future__ import annotations

from wyrm.contracts import (
    ENTITY_FIELDS,
    SOURCE_HEALTH,
    SOURCE_IDS,
    alert_envelope,
    health_event,
)
from wyrm.detector import Alert


def make_alert(count: int = 12) -> Alert:
    return Alert(
        timestamp="2026-12-02T14:00:00Z",
        type="DEAUTH_FLOOD",
        severity="high",
        src_mac="aa:aa:aa:aa:aa:aa",
        dst_mac="ff:ff:ff:ff:ff:ff",
        bssid="bb:bb:bb:bb:bb:bb",
        ssid=None,
        channel=6,
        count=count,
        window_seconds=10,
        first_seen="2026-12-02T13:59:50Z",
        last_seen="2026-12-02T14:00:00Z",
        protected=False,
    )


def test_alert_id_is_stable_and_content_addressed():
    first = make_alert()
    second = make_alert()
    assert first.id == second.id
    assert first.id.startswith(f"{SOURCE_IDS}:")
    assert make_alert(count=13).id != first.id


def test_alert_envelope_entities_and_source():
    alert = make_alert()
    ev = alert_envelope(alert, "sensor-1")
    assert ev["schema_version"] == 1
    assert ev["id"] == alert.id
    assert ev["source"] == SOURCE_IDS
    assert ev["event_type"] == "alert"
    assert ev["host"] == "sensor-1"
    assert ev["entities"]["mac"] == "aa:aa:aa:aa:aa:aa"
    assert ev["entities"]["bssid"] == "bb:bb:bb:bb:bb:bb"
    assert set(ev["entities"]) == set(ENTITY_FIELDS)
    assert ev["data"]["alert"]["signature"] == "WYRM DEAUTH_FLOOD"
    assert ev["data"]["alert"]["severity_label"] == "HIGH"


def test_legacy_source_gets_its_own_id_namespace():
    alert = make_alert()
    legacy = alert_envelope(alert, "sensor-1", source="wyrm")
    assert legacy["source"] == "wyrm"
    assert legacy["id"].startswith("wyrm:")
    assert legacy["id"] != alert.id


def test_health_event_contract():
    health = {
        "capture": {"running": True, "pcap_fresh": True},
        "detector": {"running": True, "backlog_pcaps": 0},
        "disk": {"free_pct": 80},
        "sink": {"pending": 0, "accepted": 1},
    }
    ev = health_event(
        host="sensor-1",
        timestamp="2026-12-02T15:00:00Z",
        interval_start="2026-12-02T15:00:00Z",
        status="ok",
        health=health,
    )
    assert ev["schema_version"] == 1
    assert ev["source"] == SOURCE_HEALTH
    assert ev["event_type"] == "health"
    assert ev["severity"] == "info"
    assert ev["id"].startswith("wyrm-health:")
    assert set(ev["entities"]) == set(ENTITY_FIELDS)
    assert ev["data"]["status"] == "ok"
    assert ev["data"]["health"]["heartbeat_interval_s"] == 60
    assert ev["data"]["health"]["stale_after_seconds"] == 900
    assert ev["data"]["health"]["capture"] == health["capture"]

    again = health_event(
        host="sensor-1",
        timestamp="2026-12-02T15:00:00Z",
        interval_start="2026-12-02T15:00:00Z",
        status="ok",
        health=health,
    )
    assert again["id"] == ev["id"]
    other = health_event(
        host="sensor-1",
        timestamp="2026-12-02T15:01:00Z",
        interval_start="2026-12-02T15:01:00Z",
        status="ok",
        health=health,
    )
    assert other["id"] != ev["id"]
