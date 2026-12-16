"""Versioned event contracts shared by Wyrm producers and the Ocelli sink.

These are the only shapes that cross the Wyrm -> Ocelli boundary. Keep
producer-specific payloads under ``data``; do not move them into the envelope.
"""
from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

SCHEMA_VERSION = 1

SOURCE_IDS = "wyrm-ids"
SOURCE_NIDS = "wyrm-nids"
SOURCE_NSM = "wyrm-nsm"
SOURCE_VPN = "wyrm-vpn"
SOURCE_HONEYPOT = "wyrm-honeypot"
SOURCE_HEALTH = "wyrm-health"
SOURCE_DEVICES = "wyrm-devices"
SOURCE_CANARY = "wyrm-canary"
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
    "EVIL_TWIN": 910012,
    "KARMA_ACTIVITY": 910013,
    "PMF_DOWNGRADE": 910014,
    "MULTICHANNEL_BSSID": 910015,
    "MALFORMED_IE": 910016,
    "WPS_BRUTE": 910017,
    "CHANNEL_SWITCH_ANNOUNCEMENT": 910018,
    "MAC_ROTATION": 910019,
    "FINGERPRINT_CHANGE": 910020,
    "SIGNAL_DEVIATION": 910021,
    "SECURITY_DOWNGRADE": 910022,
    "VENDOR_MISMATCH": 910023,
    "CLIENT_KICK_LOOP": 910024,
    "BEACON_RATE_ANOMALY": 910025,
    "DEAUTH_RATE_ANOMALY": 910026,
    "PROBE_BEHAVIOR_ANOMALY": 910027,
    "CLIENT_CHURN_ANOMALY": 910028,
}

SEVERITY_LABEL = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
}

OCELLI_SEVERITY = {"critical": 1, "high": 2, "medium": 3, "low": 4, "info": 5}

VPN_EVENTS = (
    "auth_success",
    "auth_failure",
    "peer_connected",
    "peer_disconnected",
    "key_added",
    "key_revoked",
)

# Approved M3 mapping: successful auth/connection is informational, auth
# failures are high, and lifecycle changes are low/info.
VPN_EVENT_SEVERITY = {
    "auth_success": "info",
    "auth_failure": "high",
    "peer_connected": "info",
    "peer_disconnected": "low",
    "key_added": "info",
    "key_revoked": "low",
}

VPN_SIGNATURE_IDS = {
    "auth_success": 911001,
    "auth_failure": 911002,
    "peer_connected": 911003,
    "peer_disconnected": 911004,
    "key_added": 911005,
    "key_revoked": 911006,
}

HONEYPOT_OUTCOMES = (
    "connected",
    "auth_attempt",
    "payload_rejected",
    "timeout",
    "closed",
    "rate_limited",
)

HONEYPOT_SEVERITY = {
    "connected": "info",
    "timeout": "info",
    "closed": "info",
    "auth_attempt": "low",
    "payload_rejected": "medium",
    "rate_limited": "medium",
}

HONEYPOT_SIGNATURE_IDS = {
    "connected": 912001,
    "auth_attempt": 912002,
    "payload_rejected": 912003,
    "timeout": 912004,
    "closed": 912005,
    "rate_limited": 912006,
}

HONEYPOT_FORBIDDEN_FIELDS = {
    "payload",
    "password",
    "passwd",
    "credential",
    "credentials",
    "private_key",
    "secret",
    "auth_token",
    "cookie",
    "session_key",
}

SOURCE_RF = "wyrm-rf"
RF_EVENTS = (
    "channel_congestion",
    "noise_anomaly",
    "frame_visibility_drop",
    "jamming_suspected",
)
RF_EVENT_SEVERITY = {
    "channel_congestion": "low",
    "noise_anomaly": "medium",
    "frame_visibility_drop": "medium",
    "jamming_suspected": "high",
}
RF_SIGNATURE_IDS = {
    "channel_congestion": 913001,
    "noise_anomaly": 913002,
    "frame_visibility_drop": 913003,
    "jamming_suspected": 913004,
}
RF_FORBIDDEN_FIELDS = {
    "mac",
    "bssid",
    "ssid",
    "payload",
    "password",
    "passwd",
    "credential",
    "credentials",
    "private_key",
    "secret",
    "auth_token",
    "cookie",
    "session_key",
}

NIDS_EVENT_TYPES = ("alert", "flow", "dns", "tls", "http")

# Suricata emits alert.severity on the Ocelli 1..5 scale (1 = most severe).
NIDS_SEVERITY_LABEL = {
    1: "critical",
    2: "high",
    3: "medium",
    4: "low",
    5: "info",
}

NIDS_FINGERPRINT_FIELDS = ("ja4", "ja4s", "ja4x", "ja4h")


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


def _baseline_metric(alert) -> str | None:
    if not str(getattr(alert, "type", "")).endswith("_ANOMALY"):
        return None
    evidence = getattr(alert, "evidence", None)
    if not isinstance(evidence, str) or not evidence:
        return None
    try:
        payload = json.loads(evidence)
    except (TypeError, ValueError):
        return None
    metric = payload.get("metric") if isinstance(payload, dict) else None
    return metric if isinstance(metric, str) and metric else None


def alert_identity(alert) -> dict[str, Any]:
    """Fields that define one alert occurrence. Evidence paths are excluded."""
    identity = {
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
    # Baseline anomalies of one alert type can be raised for different
    # metrics in the same pass. The metric is carried in the evidence JSON;
    # fold it into the identity so callers never dedupe two distinct rules.
    metric = _baseline_metric(alert)
    if metric is not None:
        identity["metric"] = metric
    return identity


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
            "vendor": alert.vendor,
        },
        "wyrm": data,
    }


def alert_envelope(alert, host: str, source: str | None = None, sensor_id: str | None = None) -> dict[str, Any]:
    """Ocelli envelope for one IDS alert.

    The event id includes host (and sensor_id when set) so the same semantic
    event observed by two sensors never collides in Ocelli's per-tenant
    dedupe (Ocelli enterprise-topology requirement).
    """
    source = source or getattr(alert, "source", SOURCE_IDS)
    identity = {**alert_identity(alert), "host": host}
    if sensor_id:
        identity["sensor_id"] = sensor_id
    event_id = stable_id(source, "alert", identity)
    return {
        "schema_version": SCHEMA_VERSION,
        "id": event_id,
        "source": source,
        "event_type": "alert",
        "timestamp": alert.timestamp,
        "host": host,
        "sensor_id": sensor_id,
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
    reason_codes: list[str] | None = None,
    heartbeat_interval_s: int = HEALTH_INTERVAL_SECONDS,
    stale_after_seconds: int = HEALTH_STALE_AFTER_SECONDS,
    sensor_id: str | None = None,
    capture_role: str | None = None,
) -> dict[str, Any]:
    """Heartbeat envelope. Ocelli requires data.status; details live in data.health."""
    if not isinstance(status, str) or not status:
        raise ValueError("health status must be a non-empty string")
    identity = {"host": host, "interval_start": interval_start}
    if sensor_id:
        identity["sensor_id"] = sensor_id
    event_id = stable_id(SOURCE_HEALTH, "health", identity)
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
        "sensor_id": sensor_id,
        "severity": severity,
        "entities": {field: None for field in ENTITY_FIELDS},
        "data": {
            "status": status,
            "reason_codes": list(reason_codes or []),
            "capture_role": capture_role,
            "health": health,
        },
    }


def device_event(
    *,
    host: str,
    timestamp: str,
    mac: str,
    kind: str = "ap",
    vendor: str | None = None,
    ssids: list[str] | None = None,
    channels: list[int] | None = None,
    pmf: bool | None = None,
    first_seen: str | None = None,
    last_seen: str | None = None,
    beacon_fingerprint: str | None = None,
    rsn_digest: str | None = None,
    signal_mean_dbm: int | None = None,
    counters: dict[str, int] | None = None,
    stable: bool = True,
    sensor_id: str | None = None,
) -> dict[str, Any]:
    """Ocelli envelope for one persistent device-timeline observation.

    One event per device per changed observation batch. The stable id includes
    the observed state, so retries dedupe while a real device change creates a
    new inventory event.
    """
    if not isinstance(host, str) or not host:
        raise ValueError("device host must be a non-empty string")
    timestamp = str(timestamp or last_seen or "")
    if not timestamp:
        raise ValueError("device timestamp must be a non-empty string")
    mac = str(mac or "").lower()
    if len(mac) != 17 or mac.count(":") != 5:
        raise ValueError("device mac must be a MAC address")
    if kind not in ("ap", "device"):
        raise ValueError("device kind must be ap or device")
    ssids = sorted({str(value) for value in (ssids or []) if value})
    channels = sorted({int(value) for value in (channels or [])})
    if any(channel < 1 or channel > 233 for channel in channels):
        raise ValueError("device channels must be 1..233")
    if pmf is not None and not isinstance(pmf, bool):
        raise ValueError("device pmf must be a boolean or null")
    if signal_mean_dbm is not None and not -120 <= int(signal_mean_dbm) <= 0:
        raise ValueError("device signal_mean_dbm must be -120..0 or null")
    counters = {str(key): int(value) for key, value in (counters or {}).items()}
    for field, value in (
        ("vendor", vendor), ("first_seen", first_seen),
        ("last_seen", last_seen), ("beacon_fingerprint", beacon_fingerprint),
        ("rsn_digest", rsn_digest),
    ):
        if value is not None and (not isinstance(value, str) or not value):
            raise ValueError(f"device {field} must be a non-empty string or null")

    device = {
        "mac": mac,
        "kind": kind,
        "vendor": vendor,
        "ssid": ssids[0] if ssids else None,
        "ssids": ssids,
        "channels": channels,
        "pmf": pmf,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "beacon_fingerprint": beacon_fingerprint,
        "rsn_digest": rsn_digest,
        "signal_mean_dbm": signal_mean_dbm,
        "counters": counters,
        "stable": bool(stable),
    }
    identity = {
        "host": host,
        "sensor_id": sensor_id,
        "mac": mac,
        "kind": kind,
        "last_seen": last_seen,
        "vendor": vendor,
        "ssids": ssids,
        "channels": channels,
        "pmf": pmf,
        "beacon_fingerprint": beacon_fingerprint,
        "rsn_digest": rsn_digest,
        "signal_mean_dbm": signal_mean_dbm,
        "counters": counters,
        "stable": bool(stable),
    }
    entities = {field: None for field in ENTITY_FIELDS}
    entities["mac"] = mac
    if kind == "ap":
        entities["bssid"] = mac
    return {
        "schema_version": SCHEMA_VERSION,
        "id": stable_id(SOURCE_DEVICES, "inventory", identity),
        "source": SOURCE_DEVICES,
        "event_type": "inventory",
        "timestamp": timestamp,
        "host": host,
        "sensor_id": sensor_id,
        "severity": "info",
        "entities": entities,
        "data": {"device": device},
    }


def rf_event(
    *,
    host: str,
    timestamp: str,
    event: str,
    interface: str,
    channel: int,
    band: str,
    window_seconds: int,
    window_start: str,
    frame_count: int,
    baseline_frame_count: int,
    drop_pct: int,
    signal_dbm: int | None = None,
    noise_dbm: int | None = None,
    reason: str | None = None,
    sensor_id: str | None = None,
) -> dict[str, Any]:
    """Ocelli envelope for one aggregate-only RF anomaly observation."""
    if event not in RF_EVENTS:
        raise ValueError(f"unknown RF event: {event}")
    for label, value in (
        ("host", host),
        ("timestamp", timestamp),
        ("interface", interface),
        ("band", band),
        ("window_start", window_start),
    ):
        if not isinstance(value, str) or not value:
            raise ValueError(f"RF {label} must be a non-empty string")
    if not isinstance(channel, int) or isinstance(channel, bool) or not 1 <= channel <= 233:
        raise ValueError("RF channel must be 1..233")
    if (
        not isinstance(window_seconds, int)
        or isinstance(window_seconds, bool)
        or not 1 <= window_seconds <= 3600
    ):
        raise ValueError("RF window_seconds must be 1..3600")
    for label, value in (
        ("frame_count", frame_count),
        ("baseline_frame_count", baseline_frame_count),
    ):
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError(f"RF {label} must be a non-negative integer")
    if not isinstance(drop_pct, int) or isinstance(drop_pct, bool) or not 0 <= drop_pct <= 100:
        raise ValueError("RF drop_pct must be 0..100")
    for label, value in (("signal_dbm", signal_dbm), ("noise_dbm", noise_dbm)):
        if value is not None and (
            not isinstance(value, int)
            or isinstance(value, bool)
            or not -120 <= value <= 0
        ):
            raise ValueError(f"RF {label} must be -120..0 or null")
    if reason is not None and (not isinstance(reason, str) or not reason or len(reason) > 512):
        raise ValueError("RF reason must be a non-empty string up to 512 characters")

    level = RF_EVENT_SEVERITY[event]
    identity = {
        "host": host,
        "event": event,
        "interface": interface,
        "channel": channel,
        "window_start": window_start,
        "window_seconds": window_seconds,
    }
    if sensor_id:
        identity["sensor_id"] = sensor_id
    return {
        "schema_version": SCHEMA_VERSION,
        "id": stable_id(SOURCE_RF, "alert", identity),
        "source": SOURCE_RF,
        "event_type": "alert",
        "timestamp": timestamp,
        "host": host,
        "sensor_id": sensor_id,
        "severity": level,
        "entities": {field: None for field in ENTITY_FIELDS},
        "data": {
            "alert": {
                "signature_id": RF_SIGNATURE_IDS[event],
                "signature": f"WYRM RF {event.upper()}",
                "category": "rf",
                "severity": OCELLI_SEVERITY[level],
                "severity_label": SEVERITY_LABEL[level],
                "metadata": {
                    "signature_severity": [SEVERITY_LABEL[level].title()],
                    "wyrm_type": [f"RF_{event.upper()}"],
                },
            },
            "rf": {
                "event": event,
                "interface": interface,
                "channel": channel,
                "band": band,
                "window_seconds": window_seconds,
                "window_start": window_start,
                "frame_count": frame_count,
                "baseline_frame_count": baseline_frame_count,
                "drop_pct": drop_pct,
                "signal_dbm": signal_dbm,
                "noise_dbm": noise_dbm,
                "reason": reason,
            },
        },
    }


def public_key_fingerprint(public_key: str) -> str:
    """SHA-256 of the raw WireGuard public key bytes, as lowercase hex."""
    try:
        raw = base64.b64decode(public_key, validate=True)
    except (ValueError, TypeError):
        raw = str(public_key).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def vpn_event(
    *,
    host: str,
    timestamp: str,
    event: str,
    provider: str = "wireguard",
    interface: str | None = None,
    peer: str | None = None,
    public_key: str | None = None,
    endpoint: str | None = None,
    allowed_ips: list[str] | None = None,
    reason: str | None = None,
    session_id: str | None = None,
    auth_scope: str | None = None,
    connection: str | None = None,
    ike_sa: str | None = None,
    child_sa: str | None = None,
    remote_gateway: str | None = None,
    initiator: bool | None = None,
    severity: str | None = None,
    sensor_id: str | None = None,
) -> dict[str, Any]:
    """Ocelli envelope for one WireGuard lifecycle/auth event.

    Only *public* peer material is accepted. There is deliberately no private
    key parameter; private keys never cross the Ocelli boundary.
    """
    if event not in VPN_EVENTS:
        raise ValueError(f"unknown VPN event: {event}")
    if provider not in {"wireguard", "strongswan"}:
        raise ValueError(f"unknown VPN provider: {provider}")
    if not isinstance(host, str) or not host:
        raise ValueError("VPN host must be a non-empty string")
    if not isinstance(timestamp, str) or not timestamp:
        raise ValueError("VPN timestamp must be a non-empty string")
    for label, value in (
        ("connection", connection),
        ("ike_sa", ike_sa),
        ("child_sa", child_sa),
        ("remote_gateway", remote_gateway),
    ):
        if value is not None and (not isinstance(value, str) or not value):
            raise ValueError(f"VPN {label} must be a non-empty string or null")
    if initiator is not None and not isinstance(initiator, bool):
        raise ValueError("VPN initiator must be a boolean or null")
    level = severity or VPN_EVENT_SEVERITY[event]
    if level not in SEVERITY_LABEL:
        raise ValueError(f"unknown severity: {level}")
    if public_key is not None and not isinstance(public_key, str):
        raise ValueError("public_key must be a string or null")
    if allowed_ips is not None and (
        not isinstance(allowed_ips, list) or not all(isinstance(ip, str) for ip in allowed_ips)
    ):
        raise ValueError("allowed_ips must be a list of strings")

    fingerprint = public_key_fingerprint(public_key) if public_key else None
    identity = {
        "host": host,
        "event": event,
        "timestamp": timestamp,
        "peer": peer,
        "public_key_fingerprint": fingerprint,
        "session_id": session_id,
    }
    if sensor_id:
        identity["sensor_id"] = sensor_id
    if provider != "wireguard":
        identity.update(
            {
                "provider": provider,
                "connection": connection,
                "ike_sa": ike_sa,
                "child_sa": child_sa,
                "remote_gateway": remote_gateway,
                "initiator": initiator,
            }
        )
    signature = f"WYRM VPN {event.upper()}"
    return {
        "schema_version": SCHEMA_VERSION,
        "id": stable_id(SOURCE_VPN, "alert", identity),
        "source": SOURCE_VPN,
        "event_type": "alert",
        "timestamp": timestamp,
        "host": host,
        "sensor_id": sensor_id,
        "severity": level,
        "entities": {
            "user": None,
            "peer": fingerprint or peer,
            "src_ip": None,
            "mac": None,
            "bssid": None,
            "session_id": session_id,
        },
        "data": {
            "vpn": {
                "provider": provider,
                "event": event,
                "connection": connection,
                "ike_sa": ike_sa,
                "child_sa": child_sa,
                "remote_gateway": remote_gateway,
                "initiator": initiator,
                "interface": interface,
                "peer": peer,
                "public_key": public_key,
                "public_key_fingerprint": fingerprint,
                "endpoint": endpoint,
                "allowed_ips": list(allowed_ips or []),
                "reason": reason,
                "session_id": session_id,
                "auth_scope": auth_scope,
            },
            "alert": {
                "signature_id": VPN_SIGNATURE_IDS[event],
                "signature": signature,
                "category": "vpn",
                "severity": OCELLI_SEVERITY[level],
                "severity_label": SEVERITY_LABEL[level],
                "metadata": {
                    "signature_severity": [SEVERITY_LABEL[level].title()],
                    "wyrm_type": [f"VPN_{event.upper()}"],
                },
            },
        },
    }


STRONGSWAN_EVENT_MAP = {
    "ike_sa_established": "auth_success",
    "ike_auth_failure": "auth_failure",
    "child_sa_up": "peer_connected",
    "child_sa_down": "peer_disconnected",
    "key_added": "key_added",
    "key_revoked": "key_revoked",
}


def strongswan_event(
    *,
    host: str,
    timestamp: str,
    outcome: str,
    connection: str,
    remote_gateway: str,
    ike_sa: str | None = None,
    child_sa: str | None = None,
    initiator: bool | None = None,
    reason: str | None = None,
    peer: str | None = None,
) -> dict[str, Any]:
    """Map a real strongSwan/IKE outcome onto the approved wyrm-vpn v1 types."""
    event = STRONGSWAN_EVENT_MAP.get(outcome)
    if event is None:
        raise ValueError(f"unknown strongSwan outcome: {outcome}")
    return vpn_event(
        host=host,
        timestamp=timestamp,
        event=event,
        provider="strongswan",
        connection=connection,
        remote_gateway=remote_gateway,
        ike_sa=ike_sa,
        child_sa=child_sa,
        initiator=initiator,
        peer=peer,
        reason=reason,
    )


def validate_honeypot_event(event: dict[str, Any]) -> None:
    """Reject any payload/credential/key field Ocelli forbids."""
    data = event.get("data")
    if not isinstance(data, dict):
        raise ValueError("honeypot data must be an object")
    for key in data:
        if str(key).lower() in HONEYPOT_FORBIDDEN_FIELDS:
            raise ValueError(f"forbidden honeypot data field: {key}")
    honeypot = data.get("honeypot")
    if not isinstance(honeypot, dict):
        raise ValueError("data.honeypot must be an object")
    for key in honeypot:
        if str(key).lower() in HONEYPOT_FORBIDDEN_FIELDS:
            raise ValueError(f"forbidden honeypot field: {key}")


def honeypot_event(
    *,
    host: str,
    timestamp: str,
    listener: str,
    service: str,
    port: int,
    protocol: str,
    outcome: str,
    peer_ip: str,
    peer_port: int,
    connection_id: str,
    duration_ms: int = 0,
    bytes_in: int = 0,
    bytes_out: int = 0,
    reason: str | None = None,
    throttled_count: int | None = None,
    sensor_id: str | None = None,
) -> dict[str, Any]:
    """Ocelli envelope for one passive honeypot observation.

    Only metadata is accepted. There is deliberately no payload, credential,
    password, cookie, or key parameter.
    """
    if not isinstance(host, str) or not host:
        raise ValueError("honeypot host must be a non-empty string")
    if not isinstance(timestamp, str) or not timestamp:
        raise ValueError("honeypot timestamp must be a non-empty string")
    for label, value in (
        ("listener", listener),
        ("service", service),
        ("peer_ip", peer_ip),
        ("connection_id", connection_id),
    ):
        if not isinstance(value, str) or not value:
            raise ValueError(f"honeypot {label} must be a non-empty string")
    if protocol not in {"tcp", "udp"}:
        raise ValueError("honeypot protocol must be tcp or udp")
    if outcome not in HONEYPOT_OUTCOMES:
        raise ValueError(f"unknown honeypot outcome: {outcome}")
    for label, value, low, high in (
        ("port", port, 1, 65535),
        ("peer_port", peer_port, 1, 65535),
        ("duration_ms", duration_ms, 0, None),
        ("bytes_in", bytes_in, 0, None),
        ("bytes_out", bytes_out, 0, None),
    ):
        if not isinstance(value, int) or isinstance(value, bool):
            raise ValueError(f"honeypot {label} must be an integer")
        if value < low or (high is not None and value > high):
            raise ValueError(f"honeypot {label} out of range")
    if reason is not None and not isinstance(reason, str):
        raise ValueError("honeypot reason must be a string or null")
    if throttled_count is not None and (
        not isinstance(throttled_count, int)
        or isinstance(throttled_count, bool)
        or throttled_count < 0
    ):
        raise ValueError("honeypot throttled_count must be a non-negative integer")

    level = HONEYPOT_SEVERITY[outcome]
    identity = {
        "host": host,
        "listener": listener,
        "service": service,
        "port": port,
        "protocol": protocol,
        "outcome": outcome,
        "peer_ip": peer_ip,
        "peer_port": peer_port,
        "connection_id": connection_id,
        "timestamp": timestamp,
    }
    if sensor_id:
        identity["sensor_id"] = sensor_id
    data_honeypot: dict[str, Any] = {
        "listener": listener,
        "service": service,
        "port": port,
        "protocol": protocol,
        "outcome": outcome,
        "peer_ip": peer_ip,
        "peer_port": peer_port,
        "connection_id": connection_id,
        "duration_ms": duration_ms,
        "bytes_in": bytes_in,
        "bytes_out": bytes_out,
        "reason": reason,
    }
    if throttled_count is not None:
        data_honeypot["throttled_count"] = throttled_count
    signature = f"WYRM HONEYPOT {outcome.upper()}"
    event = {
        "schema_version": SCHEMA_VERSION,
        "id": stable_id(SOURCE_HONEYPOT, "alert", identity),
        "source": SOURCE_HONEYPOT,
        "event_type": "alert",
        "timestamp": timestamp,
        "host": host,
        "sensor_id": sensor_id,
        "severity": level,
        "entities": {
            "user": None,
            "peer": None,
            "src_ip": peer_ip,
            "mac": None,
            "bssid": None,
            "session_id": connection_id,
        },
        "data": {
            "honeypot": data_honeypot,
            "alert": {
                "signature_id": HONEYPOT_SIGNATURE_IDS[outcome],
                "signature": signature,
                "category": "honeypot",
                "severity": OCELLI_SEVERITY[level],
                "severity_label": SEVERITY_LABEL[level],
                "metadata": {
                    "signature_severity": [SEVERITY_LABEL[level].title()],
                    "wyrm_type": [f"HONEYPOT_{outcome.upper()}"],
                },
            },
        },
    }
    validate_honeypot_event(event)
    return event


CANARY_KINDS = ("url", "dns", "file")
CANARY_OUTCOMES = ("tripped",)
CANARY_SEVERITY = {"tripped": "high"}
CANARY_SIGNATURE_IDS = {"tripped": 913001}
CANARY_FORBIDDEN_FIELDS = HONEYPOT_FORBIDDEN_FIELDS | {
    "query",
    "body",
    "headers",
    "cookie",
    "authorization",
}


def _canary_text(value: Any, limit: int) -> str | None:
    if value is None:
        return None
    text = "".join(
        ch for ch in str(value) if ord(ch) >= 32 and not 127 <= ord(ch) <= 159
    )
    return text[:limit]


def validate_canary_event(event: dict[str, Any]) -> None:
    """Reject payload, credential or header material in a canary event."""
    data = event.get("data")
    if not isinstance(data, dict):
        raise ValueError("canary data must be an object")
    for key in data:
        if str(key).lower() in CANARY_FORBIDDEN_FIELDS:
            raise ValueError(f"forbidden canary data field: {key}")
    canary = data.get("canary")
    if not isinstance(canary, dict):
        raise ValueError("data.canary must be an object")
    for key in canary:
        if str(key).lower() in CANARY_FORBIDDEN_FIELDS:
            raise ValueError(f"forbidden canary field: {key}")


def canary_event(
    *,
    host: str,
    timestamp: str,
    canary_id: str,
    kind: str,
    protocol: str,
    peer_ip: str,
    peer_port: int,
    port: int | None = None,
    outcome: str = "tripped",
    http_method: str | None = None,
    http_path: str | None = None,
    user_agent: str | None = None,
    sensor_id: str | None = None,
) -> dict[str, Any]:
    """Ocelli envelope for a tripwire artifact being touched.

    Metadata only: the token id, artifact kind, peer address and a bounded
    request path/user agent. Query strings, headers, bodies and credentials
    are deliberately not accepted.
    """
    if not isinstance(host, str) or not host:
        raise ValueError("canary host must be a non-empty string")
    if not isinstance(timestamp, str) or not timestamp:
        raise ValueError("canary timestamp must be a non-empty string")
    if not isinstance(canary_id, str) or not canary_id:
        raise ValueError("canary_id must be a non-empty string")
    if kind not in CANARY_KINDS:
        raise ValueError(f"unknown canary kind: {kind}")
    if protocol not in {"tcp", "udp"}:
        raise ValueError("canary protocol must be tcp or udp")
    if not isinstance(peer_ip, str) or not peer_ip:
        raise ValueError("canary peer_ip must be a non-empty string")
    if outcome not in CANARY_OUTCOMES:
        raise ValueError(f"unknown canary outcome: {outcome}")
    for label, value, low, high in (
        ("peer_port", peer_port, 1, 65535),
        ("port", port, 1, 65535),
    ):
        if value is None and label == "port":
            continue
        if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
            raise ValueError(f"canary {label} out of range")
    path = _canary_text(http_path, 200)
    if path and "?" in path:
        path = path.split("?", 1)[0]
    method = _canary_text(http_method, 12)
    agent = _canary_text(user_agent, 120)
    identity = {
        "host": host,
        "canary_id": canary_id,
        "peer_ip": peer_ip,
        "peer_port": peer_port,
        "outcome": outcome,
        "timestamp": timestamp,
    }
    if sensor_id:
        identity["sensor_id"] = sensor_id
    level = CANARY_SEVERITY[outcome]
    event = {
        "schema_version": SCHEMA_VERSION,
        "id": stable_id(SOURCE_CANARY, "alert", identity),
        "source": SOURCE_CANARY,
        "event_type": "alert",
        "timestamp": timestamp,
        "host": host,
        "sensor_id": sensor_id,
        "severity": level,
        "entities": {
            "user": None,
            "peer": None,
            "src_ip": peer_ip,
            "mac": None,
            "bssid": None,
            "session_id": canary_id,
        },
        "data": {
            "canary": {
                "canary_id": canary_id,
                "kind": kind,
                "protocol": protocol,
                "peer_ip": peer_ip,
                "peer_port": peer_port,
                "port": port,
                "outcome": outcome,
                "http_method": method,
                "http_path": path,
                "user_agent": agent,
            },
            "alert": {
                "signature_id": CANARY_SIGNATURE_IDS[outcome],
                "signature": "WYRM CANARY TRIPPED",
                "category": "canary",
                "severity": OCELLI_SEVERITY[level],
                "severity_label": SEVERITY_LABEL[level],
                "metadata": {
                    "signature_severity": [SEVERITY_LABEL[level].title()],
                    "wyrm_type": [f"CANARY_{outcome.upper()}"],
                },
            },
        },
    }
    validate_canary_event(event)
    return event


def _nids_text(value: Any, label: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"NIDS {label} must be a string or null")
    return value[:512]


def _nids_required_text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"NIDS {label} must be a non-empty string")
    return value[:512]


def _nids_port(value: Any, label: str) -> int | None:
    if value is None:
        return None
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not 0 <= value <= 65535
    ):
        raise ValueError(f"NIDS {label} must be 0..65535 or null")
    return value


def _nids_bytes(value: Any, label: str) -> int | None:
    if value is None:
        return None
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError(f"NIDS {label} must be a non-negative integer or null")
    return value


def _nids_flow_id(value: Any) -> int | str | None:
    if value is None:
        return None
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    if isinstance(value, str) and value:
        return value[:512]
    raise ValueError("NIDS flow_id must be a non-negative integer, string, or null")


def _nids_part(value: Any) -> str:
    return "" if value is None else str(value)


def _nids_stable_id(source: str, engine: str, sensor: str, stable_key: str) -> str:
    material = "|".join((source, engine, sensor, stable_key))
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()
    return f"{source}:{digest}"


def _nids_envelope(
    source: str,
    *,
    host: str,
    timestamp: str,
    event_type: str,
    engine: str,
    sensor_id: str | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    src_port: int | None = None,
    dst_port: int | None = None,
    proto: str | None = None,
    app_proto: str | None = None,
    community_id: str | None = None,
    flow_id: int | str | None = None,
    eve_event_type: str | None = None,
    signature: str | None = None,
    signature_id: int | None = None,
    category: str | None = None,
    severity: int | None = None,
    ja4: str | None = None,
    ja4s: str | None = None,
    ja4x: str | None = None,
    ja4h: str | None = None,
    bytes_toserver: int | None = None,
    bytes_toclient: int | None = None,
    stable_key: str | None = None,
) -> dict[str, Any]:
    """Shared wyrm-nids / wyrm-nsm envelope builder.

    Only flow metadata is accepted. There are deliberately no payload, HTTP
    body, header, credential, or key parameters: those bytes never cross the
    Ocelli boundary.
    """
    if event_type not in NIDS_EVENT_TYPES:
        raise ValueError(f"unknown NIDS event_type: {event_type}")
    host = _nids_required_text(host, "host")
    timestamp = _nids_required_text(timestamp, "timestamp")
    engine = _nids_required_text(engine, "engine")
    if sensor_id is not None:
        sensor_id = _nids_required_text(sensor_id, "sensor_id")

    src_ip = _nids_text(src_ip, "src_ip")
    dst_ip = _nids_text(dst_ip, "dst_ip")
    src_port = _nids_port(src_port, "src_port")
    dst_port = _nids_port(dst_port, "dst_port")
    proto = _nids_text(proto, "proto")
    app_proto = _nids_text(app_proto, "app_proto")
    community_id = _nids_text(community_id, "community_id")
    flow_id = _nids_flow_id(flow_id)
    eve_event_type = _nids_text(eve_event_type or event_type, "eve_event_type")

    if event_type == "alert":
        signature = _nids_required_text(signature, "signature")
        category = _nids_required_text(category, "category")
        if (
            not isinstance(signature_id, int)
            or isinstance(signature_id, bool)
            or signature_id < 0
        ):
            raise ValueError("NIDS signature_id must be a non-negative integer")
        if (
            not isinstance(severity, int)
            or isinstance(severity, bool)
            or severity not in NIDS_SEVERITY_LABEL
        ):
            raise ValueError("NIDS alert severity must be an integer 1..5")
        level = NIDS_SEVERITY_LABEL[severity]
    else:
        level = "info"

    if stable_key is None:
        if event_type == "alert":
            stable_key = f"{_nids_part(community_id or flow_id)}|{timestamp}"
        else:
            stable_key = f"{_nids_part(flow_id)}|{event_type}|{timestamp}"
    stable_key = _nids_required_text(stable_key, "stable_key")

    fingerprint: dict[str, str] = {}
    for field, value in zip(
        NIDS_FINGERPRINT_FIELDS, (ja4, ja4s, ja4x, ja4h)
    ):
        text = _nids_text(value, field)
        if text is not None:
            fingerprint[field] = text

    entities = {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
    }
    data: dict[str, Any] = {
        "nids": {
            "engine": engine,
            "eve_event_type": eve_event_type,
            "community_id": community_id,
            "flow_id": flow_id,
            "app_proto": app_proto,
            "proto": proto,
        }
    }
    if event_type == "alert":
        data["alert"] = {
            "signature": signature,
            "signature_id": signature_id,
            "category": category,
            "severity": severity,
        }
    else:
        data["flow"] = {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "proto": proto,
            "app_proto": app_proto,
            "bytes_toserver": _nids_bytes(bytes_toserver, "bytes_toserver"),
            "bytes_toclient": _nids_bytes(bytes_toclient, "bytes_toclient"),
        }
    if fingerprint:
        data["fingerprint"] = fingerprint

    sensor = sensor_id or host
    return {
        "schema_version": SCHEMA_VERSION,
        "id": _nids_stable_id(source, engine, sensor, stable_key),
        "source": source,
        "event_type": event_type,
        "timestamp": timestamp,
        "host": host,
        "sensor_id": sensor_id,
        "severity": level,
        "entities": entities,
        "data": data,
    }


def nids_event(
    *,
    host: str,
    timestamp: str,
    event_type: str,
    engine: str = "suricata",
    sensor_id: str | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    src_port: int | None = None,
    dst_port: int | None = None,
    proto: str | None = None,
    app_proto: str | None = None,
    community_id: str | None = None,
    flow_id: int | str | None = None,
    eve_event_type: str | None = None,
    signature: str | None = None,
    signature_id: int | None = None,
    category: str | None = None,
    severity: int | None = None,
    ja4: str | None = None,
    ja4s: str | None = None,
    ja4x: str | None = None,
    ja4h: str | None = None,
    bytes_toserver: int | None = None,
    bytes_toclient: int | None = None,
    stable_key: str | None = None,
) -> dict[str, Any]:
    """Ocelli envelope for one normalized Suricata observation."""
    return _nids_envelope(
        SOURCE_NIDS,
        host=host,
        timestamp=timestamp,
        event_type=event_type,
        engine=engine,
        sensor_id=sensor_id,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        proto=proto,
        app_proto=app_proto,
        community_id=community_id,
        flow_id=flow_id,
        eve_event_type=eve_event_type,
        signature=signature,
        signature_id=signature_id,
        category=category,
        severity=severity,
        ja4=ja4,
        ja4s=ja4s,
        ja4x=ja4x,
        ja4h=ja4h,
        bytes_toserver=bytes_toserver,
        bytes_toclient=bytes_toclient,
        stable_key=stable_key,
    )


def nsm_event(**kwargs: Any) -> dict[str, Any]:
    """Ocelli envelope for one normalized Zeek observation (source wyrm-nsm)."""
    kwargs.setdefault("engine", "zeek")
    return _nids_envelope(SOURCE_NSM, **kwargs)
