"""Versioned event contracts shared by Wyrm producers and the Ocelli sink.

These are the only shapes that cross the Wyrm -> Ocelli boundary. Keep
producer-specific payloads under ``data``; do not move them into the envelope.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

SCHEMA_VERSION = 1

SOURCE_IDS = "wyrm-ids"
SOURCE_VPN = "wyrm-vpn"
SOURCE_HONEYPOT = "wyrm-honeypot"
SOURCE_HEALTH = "wyrm-health"
LEGACY_SOURCE = "wyrm"

HEALTH_INTERVAL_SECONDS = 60
HEALTH_STALE_AFTER_SECONDS = 900

# A migration filter may ask for one source and still receive the other.
SOURCE_ALIASES = {
    SOURCE_IDS: {SOURCE_IDS, LEGACY_SOURCE},
    LEGACY_SOURCE: {LEGACY_SOURCE, SOURCE_IDS},
}

ENTITY_FIELDS = ("user", "peer", "src_ip", "mac", "bssid", "session_id")

SIGNATURE_IDS = {
    "DEAUTH_FLOOD": 910001,
    "DISASSOC_FLOOD": 910002,
    "BEACON_FLOOD": 910003,
    "ROGUE_AP": 910004,
    "DEAUTH": 910005,
    "DISASSOC": 910006,
    "ASSOC_FLOOD": 910007,
    "AUTH_FLOOD": 910008,
    "PROBE_FLOOD": 910009,
    "DEAUTH_UNPROTECTED": 910010,
    "DISASSOC_UNPROTECTED": 910011,
}

SEVERITY_LABEL = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
}

OCELLI_SEVERITY = {"critical": 1, "high": 2, "medium": 3, "low": 4, "info": 5}


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def stable_id(source: str, event_type: str, fields: dict[str, Any]) -> str:
    """Deterministic event id: same event -> same id across retries/replays."""
    payload = {
        "schema_version": SCHEMA_VERSION,
        "source": source,
        "event_type": event_type,
        "fields": fields,
    }
    digest = hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()
    return f"{source}:{digest}"


def alert_identity(alert) -> dict[str, Any]:
    """Fields that define one alert occurrence. Evidence paths are excluded."""
    return {
        "type": alert.type,
        "first_seen": alert.first_seen,
        "last_seen": alert.last_seen,
        "src_mac": alert.src_mac,
        "dst_mac": alert.dst_mac,
        "bssid": alert.bssid,
        "ssid": alert.ssid,
        "channel": alert.channel,
        "count": alert.count,
        "window_seconds": alert.window_seconds,
        "protected": alert.protected,
    }


def alert_event_id(alert, source: str | None = None) -> str:
    source = source or getattr(alert, "source", SOURCE_IDS)
    return stable_id(source, "alert", alert_identity(alert))


def _alert_data(alert) -> dict[str, Any]:
    data = alert.to_dict() if hasattr(alert, "to_dict") else dict(alert)
    return {
        "alert": {
            "signature_id": SIGNATURE_IDS.get(alert.type, 910099),
            "signature": f"WYRM {alert.type}",
            "category": "wireless-ids",
            "severity": OCELLI_SEVERITY.get(alert.severity, 3),
            "severity_label": SEVERITY_LABEL.get(alert.severity, "MEDIUM"),
            "metadata": {
                "signature_severity": [SEVERITY_LABEL.get(alert.severity, "MEDIUM").title()],
                "wyrm_type": [alert.type],
            },
        },
        "wifi": {
            "src_mac": alert.src_mac,
            "dest_mac": alert.dst_mac,
            "bssid": alert.bssid,
            "ssid": alert.ssid,
            "channel": alert.channel,
            "protected": alert.protected,
        },
        "wyrm": data,
    }


def alert_envelope(alert, host: str, source: str | None = None) -> dict[str, Any]:
    """Ocelli envelope for one IDS alert."""
    source = source or getattr(alert, "source", SOURCE_IDS)
    event_id = alert.id if source == getattr(alert, "source", SOURCE_IDS) else alert_event_id(alert, source)
    return {
        "schema_version": SCHEMA_VERSION,
        "id": event_id,
        "source": source,
        "event_type": "alert",
        "timestamp": alert.timestamp,
        "host": host,
        "severity": alert.severity,
        "entities": {
            "user": None,
            "peer": None,
            "src_ip": None,
            "mac": alert.src_mac,
            "bssid": alert.bssid,
            "session_id": None,
        },
        "data": _alert_data(alert),
    }


def health_event(
    *,
    host: str,
    timestamp: str,
    interval_start: str,
    status: str,
    health: dict[str, Any],
    severity: str = "info",
    heartbeat_interval_s: int = HEALTH_INTERVAL_SECONDS,
    stale_after_seconds: int = HEALTH_STALE_AFTER_SECONDS,
) -> dict[str, Any]:
    """Heartbeat envelope. Ocelli requires data.status; details live in data.health."""
    if not isinstance(status, str) or not status:
        raise ValueError("health status must be a non-empty string")
    event_id = stable_id(
        SOURCE_HEALTH,
        "health",
        {"host": host, "interval_start": interval_start},
    )
    health = {
        "heartbeat_interval_s": heartbeat_interval_s,
        "stale_after_seconds": stale_after_seconds,
        **health,
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "id": event_id,
        "source": SOURCE_HEALTH,
        "event_type": "health",
        "timestamp": timestamp,
        "host": host,
        "severity": severity,
        "entities": {field: None for field in ENTITY_FIELDS},
        "data": {"status": status, "health": health},
    }
