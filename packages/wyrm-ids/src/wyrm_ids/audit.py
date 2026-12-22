"""Gossamer Suite audit adapter.

Maps Wyrmwood's wireless findings onto the suite's shared finding envelope so
``gossamer audit`` can aggregate them. This is an adapter only: it does not
start the sensor, touch systemd, or emit secrets. Health, inventory and VPN
events stay in Wyrmwood's native event envelope.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from wyrm import __version__
from .classification import label as attack_label

TOOL_NAME = "wyrm"
ENVELOPE_SCHEMA_VERSION = "1.0"
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
GATE_THRESHOLD = "HIGH"

_SEVERITY_MAP = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "warning": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
}

# Existing suite taxonomy slugs. Wireless-specific slugs are proposed to the
# suite controller rather than invented here (categories.json is suite-owned).
_CATEGORY_BY_TYPE = {
    "MAC_ROTATION": "network-scan",
    "PROBE_BEHAVIOR_ANOMALY": "network-scan",
    "CHANNEL_SWITCH_ANNOUNCEMENT": "config-drift",
}


def _category(alert_type: str) -> str:
    return _CATEGORY_BY_TYPE.get((alert_type or "").upper(), "network-threat")


def _severity(value: Any) -> str:
    return _SEVERITY_MAP.get(str(value or "").lower(), "INFO")


def _value(alert: Any, key: str, default: Any = None) -> Any:
    if isinstance(alert, dict):
        return alert.get(key, default)
    return getattr(alert, key, default)


def _slug(alert_type: str) -> str:
    slug = re.sub(r"[^A-Z0-9]", "", (alert_type or "ALERT").upper())
    return (slug or "ALERT")[:16]


def _finding_id(alert: Any) -> str:
    alert_type = str(_value(alert, "type") or "ALERT").upper()
    identity = "|".join(
        str(_value(alert, key) or "")
        for key in ("type", "bssid", "ssid", "src_mac", "first_seen", "timestamp")
    )
    digest = int(hashlib.sha256(identity.encode("utf-8")).hexdigest()[:8], 16)
    return f"WW-{_slug(alert_type)}-{digest % 1_000_000:06d}"


def _location(alert: Any, interface: str | None) -> str:
    anchor = (
        _value(alert, "bssid")
        or _value(alert, "src_mac")
        or _value(alert, "dst_mac")
        or "-"
    )
    when = _value(alert, "first_seen") or _value(alert, "timestamp") or "-"
    return f"{interface or '-'}/{anchor}/{_value(alert, 'type') or 'ALERT'}@{when}"


def finding(alert: Any, *, interface: str | None = None) -> dict:
    """One suite-envelope finding for a Wyrm alert (object or stored row)."""
    alert_type = str(_value(alert, "type") or "ALERT")
    bssid = _value(alert, "bssid")
    ssid = _value(alert, "ssid")
    count = _value(alert, "count")
    window = _value(alert, "window_seconds")
    evidence = _value(alert, "evidence")
    if not evidence:
        parts = []
        if count is not None:
            parts.append(f"{count} frame(s)")
        if window:
            parts.append(f"in {window}s")
        evidence = " ".join(parts) or None
    return {
        "id": _finding_id(alert),
        "severity": _severity(_value(alert, "severity")),
        "category": _category(alert_type),
        "title": f"{alert_type} on {bssid or _value(alert, 'src_mac') or 'unknown'}",
        "description": (
            f"Wireless IDS alert {alert_type}"
            + (f" for SSID {ssid!r}" if ssid else "")
            + (
                f" ATT&CK: {attack_label(alert_type)}."
                if attack_label(alert_type)
                else "."
            )
        ),
        "location": _location(alert, interface),
        "evidence": evidence,
    }


def coverage_gap(reason: str, *, interface: str | None = None) -> dict:
    """A non-scored finding: detection could not run for this scope."""
    digest = int(hashlib.sha256(reason.encode("utf-8")).hexdigest()[:8], 16)
    return {
        "id": f"WW-COVERAGEGAP-{digest % 1_000_000:06d}",
        "severity": "INFO",
        "category": "coverage-gap",
        "title": "Wireless detection coverage gap",
        "description": reason,
        "location": f"{interface or '-'}/scan",
        "evidence": reason,
        "non_scored": True,
    }


def summary(findings: Iterable[dict]) -> dict:
    rows = list(findings)
    counts = {severity: 0 for severity in SEVERITIES}
    for row in rows:
        severity = row.get("severity")
        if severity in counts:
            counts[severity] += 1
    counts["total"] = len(rows)
    counts["non_scored_count"] = sum(1 for row in rows if row.get("non_scored") is True)
    return counts


def envelope(
    findings: Iterable[dict],
    *,
    repo: str | None = None,
    warnings: Iterable[str] = (),
    timestamp: str | None = None,
) -> dict:
    rows = list(findings)
    return {
        "schema_version": ENVELOPE_SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "timestamp": timestamp
        or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "repo": str(Path(repo or ".").resolve()),
        "findings": rows,
        "summary": summary(rows),
        "warnings": list(warnings),
    }


def gate_passed(report: dict, threshold: str = GATE_THRESHOLD) -> bool:
    """Mirror the suite gate: no findings at/above the threshold and none
    non-scored (a non-scored finding means meaningful evaluation did not
    happen for that scope)."""
    index = SEVERITIES.index(threshold)
    blocking = SEVERITIES[: index + 1]
    severity_ok = all(report["summary"].get(item, 0) == 0 for item in blocking)
    return severity_ok and report["summary"].get("non_scored_count", 0) == 0


def collect(config, *, pcap: str | None = None, since: str | None = None,
            limit: int | None = None) -> tuple[list[dict], list[str]]:
    """Gather findings from a pcap, recent alerts, or a live scan."""
    from .scan import scan_once

    interface = getattr(config, "interface", None)
    warnings: list[str] = []
    findings: list[dict] = []

    if pcap:
        from wyrmtap import WirelessError

        from .detector import process_pcap_full

        try:
            result = process_pcap_full(
                pcap,
                config.detection,
                default_channel=config.channel,
                state_dir=config.state_dir,
                persist_state=False,
            )
        except (WirelessError, OSError) as exc:
            reason = f"cannot read capture {pcap}: {exc}"
            return [coverage_gap(reason, interface=interface)], [reason]
        findings = [finding(alert, interface=interface) for alert in result["alerts"]]
        if not result["frames"]:
            detail = "unsupported linktype or header-only capture"
            if result.get("truncated"):
                detail += f"; capture is truncated ({result['truncated']})"
            if result.get("skipped"):
                detail += f"; {result['skipped']} record(s) were skipped"
            reason = f"no frames parsed from {pcap}: {detail}"
            findings.append(coverage_gap(reason, interface=interface))
            warnings.append(reason)
        else:
            if result.get("skipped"):
                reason = (
                    f"{result['skipped']} record(s) in {pcap} were skipped as "
                    "unparsable; findings may be incomplete"
                )
                findings.append(coverage_gap(reason, interface=interface))
                warnings.append(reason)
            if result.get("truncated"):
                reason = (
                    f"capture {pcap} is truncated ({result['truncated']}); "
                    "findings cover only the readable frames"
                )
                findings.append(coverage_gap(reason, interface=interface))
                warnings.append(reason)
        return findings, warnings

    if since:
        from wyrm.alerts import load_alerts

        try:
            rows = load_alerts(config.alert_file, since=since, limit=limit)
        except OSError as exc:
            reason = f"cannot read alert log {config.alert_file}: {exc}"
            return [coverage_gap(reason, interface=interface)], [reason]
        findings = [finding(row, interface=interface) for row in rows]
        return findings, warnings

    try:
        result = scan_once(config, interface=interface)
    except Exception as exc:  # ScanError, or a platform command failing
        reason = f"wireless scan failed: {exc}"
        return [coverage_gap(reason, interface=interface)], [reason]
    findings = [finding(alert, interface=interface) for alert in result.alerts]
    if result.capability.tier != "full":
        warnings.append(
            "scan-only mode: raw-frame flood detection is unavailable on this host"
        )
    if not result.observations:
        findings.append(
            coverage_gap(
                "the OS scan returned no access points; Wi-Fi, permissions or "
                "the adapter may be unavailable",
                interface=interface,
            )
        )
    return findings, warnings
