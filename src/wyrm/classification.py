"""MITRE ATT&CK classification for Wyrm alert types.

A lookup only: it does not modify the event envelope or the Alert dataclass,
so the Ocelli contract stays unchanged. Reports and the suite adapter use it
for human-readable context.
"""
from __future__ import annotations

_CLASSIFICATION = {
    "DEAUTH_FLOOD": ("T1498", "Network Denial of Service"),
    "DISASSOC_FLOOD": ("T1498", "Network Denial of Service"),
    "BEACON_FLOOD": ("T1498", "Network Denial of Service"),
    "DEAUTH": ("T1498", "Network Denial of Service"),
    "DISASSOC": ("T1498", "Network Denial of Service"),
    "DEAUTH_RATE_ANOMALY": ("T1498", "Network Denial of Service"),
    "BEACON_RATE_ANOMALY": ("T1498", "Network Denial of Service"),
    "CLIENT_CHURN_ANOMALY": ("T1498", "Network Denial of Service"),
    "CLIENT_KICK_LOOP": ("T1498", "Network Denial of Service"),
    "DEAUTH_UNPROTECTED": ("T1498", "Network Denial of Service"),
    "DISASSOC_UNPROTECTED": ("T1498", "Network Denial of Service"),
    "AUTH_FLOOD": ("T1110", "Brute Force"),
    "ASSOC_FLOOD": ("T1110", "Brute Force"),
    "WPS_BRUTE": ("T1110", "Brute Force"),
    "PROBE_FLOOD": ("T1595", "Active Scanning"),
    "PROBE_BEHAVIOR_ANOMALY": ("T1595", "Active Scanning"),
    "ROGUE_AP": ("T1557", "Adversary-in-the-Middle"),
    "EVIL_TWIN": ("T1557", "Adversary-in-the-Middle"),
    "KARMA_ACTIVITY": ("T1557", "Adversary-in-the-Middle"),
    "MULTICHANNEL_BSSID": ("T1557", "Adversary-in-the-Middle"),
    "CHANNEL_SWITCH_ANNOUNCEMENT": ("T1557", "Adversary-in-the-Middle"),
    "SIGNAL_DEVIATION": ("T1557", "Adversary-in-the-Middle"),
    "MAC_ROTATION": ("T1036", "Masquerading"),
    "FINGERPRINT_CHANGE": ("T1036", "Masquerading"),
    "VENDOR_MISMATCH": ("T1036", "Masquerading"),
    "PMF_DOWNGRADE": ("T1562", "Impair Defenses"),
    "SECURITY_DOWNGRADE": ("T1562", "Impair Defenses"),
    "MALFORMED_IE": ("T1499", "Endpoint Denial of Service"),
    "WEIRD": ("T1499", "Endpoint Denial of Service"),
}


def classify(alert_type: str | None) -> dict | None:
    """Return ``{"attack_id", "attack_technique"}`` or None if unknown."""
    entry = _CLASSIFICATION.get(str(alert_type or "").upper())
    if entry is None:
        return None
    return {"attack_id": entry[0], "attack_technique": entry[1]}


def label(alert_type: str | None) -> str:
    """Compact display label, e.g. ``T1498 Network Denial of Service``."""
    result = classify(alert_type)
    if result is None:
        return ""
    return f"{result['attack_id']} {result['attack_technique']}"
