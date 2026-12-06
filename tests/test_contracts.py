from __future__ import annotations

import base64
import json

import pytest

from wyrm.contracts import (
    ENTITY_FIELDS,
    HONEYPOT_OUTCOMES,
    HONEYPOT_SEVERITY,
    SOURCE_DEVICES,
    SOURCE_HEALTH,
    SOURCE_HONEYPOT,
    SOURCE_IDS,
    SOURCE_VPN,
    VPN_EVENTS,
    VPN_EVENT_SEVERITY,
    alert_envelope,
    device_event,
    health_event,
    honeypot_event,
    public_key_fingerprint,
    validate_honeypot_event,
    vpn_event,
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
    assert ev["id"].startswith("wyrm-ids:")
    assert ev["source"] == SOURCE_IDS
    assert ev["event_type"] == "alert"
    assert ev["host"] == "sensor-1"
    assert ev["sensor_id"] is None
    assert ev["entities"]["mac"] == "aa:aa:aa:aa:aa:aa"
    assert ev["entities"]["bssid"] == "bb:bb:bb:bb:bb:bb"
    assert set(ev["entities"]) == set(ENTITY_FIELDS)
    assert ev["data"]["alert"]["signature"] == "WYRM DEAUTH_FLOOD"
    assert ev["data"]["alert"]["severity_label"] == "HIGH"


def test_alert_envelope_ids_are_sensor_scoped():
    """Ocelli enterprise requirement: the same event on two sensors must
    never collide in per-tenant dedupe."""
    alert = make_alert()
    a = alert_envelope(alert, "sensor-a")
    b = alert_envelope(alert, "sensor-b")
    assert a["id"] != b["id"]

    # A stable sensor_id also participates in the identity.
    c = alert_envelope(alert, "sensor-b", sensor_id="sensor-edge-01")
    assert c["sensor_id"] == "sensor-edge-01"
    assert c["id"] != b["id"]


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


PUBLIC_KEY = base64.b64encode(bytes(range(32))).decode("ascii")


def assert_ocelli_vpn_contract(ev: dict) -> None:
    """Mirror the source contract Ocelli applies to source=wyrm-vpn."""
    assert ev["event_type"] == "alert"
    assert isinstance(ev["id"], str) and ev["id"]
    data = ev["data"]
    assert isinstance(data, dict)
    vpn = data["vpn"]
    assert isinstance(vpn, dict)
    assert isinstance(vpn["event"], str) and vpn["event"]
    alert = data["alert"]
    assert isinstance(alert, dict)
    assert isinstance(alert["signature"], str) and alert["signature"]
    assert isinstance(alert["severity"], int)


def test_vpn_event_contract_matches_ocelli():
    for event in VPN_EVENTS:
        ev = vpn_event(
            host="sensor-1",
            timestamp="2026-12-02T16:00:00Z",
            event=event,
            interface="wg0",
            peer="laptop",
            public_key=PUBLIC_KEY,
            endpoint="vpn.example.com:51820",
            allowed_ips=["10.8.0.2/32"],
            reason="unit test",
            session_id="session-1",
        )
        assert_ocelli_vpn_contract(ev)
        assert ev["schema_version"] == 1
        assert ev["source"] == SOURCE_VPN
        assert ev["id"].startswith(f"{SOURCE_VPN}:")
        assert ev["severity"] == VPN_EVENT_SEVERITY[event]
        assert set(ev["entities"]) == set(ENTITY_FIELDS)
        assert ev["entities"]["peer"] == public_key_fingerprint(PUBLIC_KEY)
        assert ev["data"]["vpn"]["event"] == event
        assert ev["data"]["vpn"]["public_key"] == PUBLIC_KEY
        assert ev["data"]["alert"]["category"] == "vpn"
        assert ev["data"]["alert"]["signature"] == f"WYRM VPN {event.upper()}"
        assert ev["data"]["alert"]["severity_label"] == ev["severity"].upper()
        assert "private" not in json.dumps(ev).lower()


def test_vpn_event_severity_mapping():
    assert vpn_event(
        host="h", timestamp="t", event="auth_success", public_key=PUBLIC_KEY
    )["severity"] == "info"
    assert vpn_event(
        host="h", timestamp="t", event="peer_connected", public_key=PUBLIC_KEY
    )["severity"] == "info"
    failure = vpn_event(
        host="h", timestamp="t", event="auth_failure", public_key=PUBLIC_KEY
    )
    assert failure["severity"] == "high"
    assert failure["data"]["alert"]["severity"] == 2


def test_vpn_event_id_is_stable():
    kwargs = dict(
        host="sensor-1",
        timestamp="2026-12-02T16:00:00Z",
        event="peer_connected",
        peer="laptop",
        public_key=PUBLIC_KEY,
        session_id="session-1",
    )
    first = vpn_event(**kwargs)
    second = vpn_event(**kwargs)
    assert first["id"] == second["id"]
    assert vpn_event(**{**kwargs, "timestamp": "2026-12-02T16:00:01Z"})["id"] != first["id"]


def test_vpn_event_rejects_unknown_event():
    with pytest.raises(ValueError, match="unknown VPN event"):
        vpn_event(host="h", timestamp="t", event="made_up")


def test_honeypot_event_contract():
    for outcome in HONEYPOT_OUTCOMES:
        event = honeypot_event(
            host="sensor-1",
            timestamp="2026-12-02T20:00:00Z",
            listener="ssh",
            service="ssh",
            port=2222,
            protocol="tcp",
            outcome=outcome,
            peer_ip="203.0.113.10",
            peer_port=50000,
            connection_id="connection-1",
            duration_ms=12,
            bytes_in=34,
            bytes_out=0,
            reason=None,
            throttled_count=2 if outcome == "rate_limited" else None,
        )
        assert event["source"] == SOURCE_HONEYPOT
        assert event["event_type"] == "alert"
        assert event["id"].startswith("wyrm-honeypot:")
        assert event["severity"] == HONEYPOT_SEVERITY[outcome]
        assert event["data"]["alert"]["category"] == "honeypot"
        assert isinstance(event["data"]["alert"]["severity"], int)
        assert event["data"]["honeypot"]["outcome"] == outcome
        assert event["data"]["honeypot"]["listener"] == "ssh"
        assert event["entities"]["src_ip"] == "203.0.113.10"
        assert event["entities"]["session_id"] == "connection-1"
        assert "private" not in json.dumps(event).lower()
        validate_honeypot_event(event)


def test_honeypot_event_is_stable_and_rejects_secret_fields():
    kwargs = dict(
        host="sensor-1",
        timestamp="2026-12-02T20:00:00Z",
        listener="ssh",
        service="ssh",
        port=2222,
        protocol="tcp",
        outcome="connected",
        peer_ip="203.0.113.10",
        peer_port=50000,
        connection_id="connection-1",
    )
    first = honeypot_event(**kwargs)
    assert first["id"] == honeypot_event(**kwargs)["id"]
    assert honeypot_event(**{**kwargs, "timestamp": "2026-12-02T20:00:01Z"})["id"] != first["id"]

    for field in ("payload", "password", "credentials", "private_key", "cookie"):
        bad = json.loads(json.dumps(first))
        bad["data"]["honeypot"][field] = "do-not-send"
        with pytest.raises(ValueError, match="forbidden honeypot"):
            validate_honeypot_event(bad)


def test_producer_events_carry_sensor_id():
    from wyrm.contracts import health_event, honeypot_event, vpn_event

    health = health_event(
        host="sensor-1",
        timestamp="2026-12-03T18:00:00Z",
        interval_start="2026-12-03T18:00:00Z",
        status="ok",
        health={},
        sensor_id="sensor-edge-01",
    )
    assert health["sensor_id"] == "sensor-edge-01"

    vpn = vpn_event(
        host="sensor-1",
        timestamp="2026-12-03T18:00:00Z",
        event="peer_connected",
        sensor_id="sensor-edge-01",
    )
    assert vpn["sensor_id"] == "sensor-edge-01"

    hp = honeypot_event(
        host="sensor-1",
        timestamp="2026-12-03T18:00:00Z",
        listener="ssh",
        service="ssh",
        port=2222,
        protocol="tcp",
        outcome="connected",
        peer_ip="127.0.0.1",
        peer_port=50000,
        connection_id="conn-1",
        sensor_id="sensor-edge-01",
    )
    assert hp["sensor_id"] == "sensor-edge-01"


def test_device_event_is_stable_and_entity_scoped():
    kwargs = dict(
        host="sensor-1", timestamp="2026-12-03T14:00:00Z",
        mac="bb:bb:bb:bb:bb:bb", kind="ap", vendor="Example",
        ssids=["HomeNet"], channels=[6], pmf=True,
        first_seen="2026-12-03T13:00:00Z",
        last_seen="2026-12-03T14:00:00Z",
        counters={"frames": 10}, sensor_id="sensor-wifi-01-wifi",
    )
    ev = device_event(**kwargs)
    again = device_event(**kwargs)
    assert ev == again
    assert ev["source"] == SOURCE_DEVICES
    assert ev["event_type"] == "inventory"
    assert ev["id"].startswith("wyrm-devices:")
    assert ev["entities"]["mac"] == kwargs["mac"]
    assert ev["entities"]["bssid"] == kwargs["mac"]
    assert ev["data"]["device"]["ssid"] == "HomeNet"
    changed = device_event(**{**kwargs, "channels": [11]})
    assert changed["id"] != ev["id"]
    with pytest.raises(ValueError):
        device_event(**{**kwargs, "mac": "not-a-mac"})
