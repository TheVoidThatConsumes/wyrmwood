"""Scan-only AP inventory and rogue/evil-twin heuristics.

This is the cross-platform base mode.  It uses the OS WLAN scan API rather
than raw monitor capture, so it runs without Npcap/BPF monitor support.  It
cannot see management-frame floods; those remain full-monitor detections.
"""
from __future__ import annotations

import socket
from dataclasses import dataclass, field

from wyrm.contracts import SOURCE_IDS
from .detector import Alert
from wyrm.platform import Capability, ScanObservation, probe, scan
from wyrm.util import mac_norm, now_iso, safe_text

_SEVERITY = {"EVIL_TWIN": "high", "ROGUE_AP": "medium"}


@dataclass
class ScanResult:
    capability: Capability
    observations: list[ScanObservation]
    alerts: list[Alert]
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "capability": self.capability.to_dict(),
            "observations": [o.to_dict() for o in self.observations],
            "alerts": [a.to_dict() for a in self.alerts],
            "notes": self.notes,
        }


def _scan_alert(
    *,
    alert_type: str,
    observation: ScanObservation,
    bssid: str,
    ssid: str,
    timestamp: str,
) -> Alert:
    return Alert(
        timestamp=timestamp,
        type=alert_type,
        severity=_SEVERITY[alert_type],
        src_mac=bssid,
        dst_mac=None,
        bssid=bssid,
        ssid=ssid,
        channel=observation.channel,
        count=1,
        window_seconds=0,
        first_seen=timestamp,
        last_seen=timestamp,
        source=SOURCE_IDS,
        evidence=f"scan:{observation.security or 'unknown'}",
        protected=None,
        vendor=None,
    )


def evaluate(observations, config) -> list[Alert]:
    """Rogue/evil-twin checks with the same SSID normalization as the detector.

    The OS scan API gives BSSID/SSID/security but not full IEs, so a clone that
    reuses both the authorized BSSID and SSID is indistinguishable here; the
    monitor-mode fingerprint path covers that case.
    """
    from .detector import _normalize_ssid

    det = config.detection
    authorized_bssids = {
        value for value in (mac_norm(item) for item in det.rogue_ap_allowlist) if value
    }
    authorized_ssids = {
        _normalize_ssid(item): item
        for item in det.rogue_ssid_allowlist
        if item
    }
    if not authorized_ssids:
        return []

    timestamp = now_iso()
    alerts: list[Alert] = []
    seen: set[tuple[str, str, str]] = set()

    authorized_seen: set[tuple[str, str]] = set()
    for observation in observations:
        bssid = mac_norm(observation.bssid)
        ssid = _normalize_ssid((observation.ssid or "").strip())
        if bssid and ssid and bssid in authorized_bssids and ssid in authorized_ssids:
            authorized_seen.add((bssid, ssid))

    for observation in observations:
        bssid = mac_norm(observation.bssid)
        raw_ssid = (observation.ssid or "").strip()
        ssid = _normalize_ssid(raw_ssid)
        if not bssid or not ssid or ssid not in authorized_ssids:
            continue
        if bssid in authorized_bssids and authorized_ssids.get(ssid) == raw_ssid:
            continue

        twin = (
            # Same authorized BSSID, but a lookalike/renamed SSID: a clone
            # cannot be told apart by BSSID alone in scan mode.
            bssid in authorized_bssids and authorized_ssids[ssid] != raw_ssid
        ) or any(
            authorized_bssid != bssid and authorized_ssid == ssid
            for authorized_bssid, authorized_ssid in authorized_seen
        )
        if twin and det.detect_evil_twin:
            alert_type = "EVIL_TWIN"
        elif det.detect_rogue_ap:
            alert_type = "ROGUE_AP"
        else:
            continue

        key = (alert_type, bssid, ssid)
        if key in seen:
            continue
        seen.add(key)
        alerts.append(
            _scan_alert(
                alert_type=alert_type,
                observation=observation,
                bssid=bssid,
                ssid=raw_ssid,
                timestamp=timestamp,
            )
        )
    return alerts


def scan_once(config, interface: str | None = None) -> ScanResult:
    capability = probe()
    observations = scan(interface)
    alerts = evaluate(observations, config)
    notes: list[str] = []
    if not config.detection.rogue_ssid_allowlist:
        notes.append(
            "rogue/evil-twin classification needs detection.rogue_ssid_allowlist "
            "and detection.rogue_ap_allowlist"
        )
    if capability.tier != "full":
        notes.append(
            "scan-only mode: AP inventory and allowlist checks; raw-frame floods "
            "need a supported monitor adapter"
        )
    if not observations:
        notes.append("the OS scan returned no APs; check Wi-Fi, permissions, or adapter")
    return ScanResult(
        capability=capability,
        observations=observations,
        alerts=alerts,
        notes=notes,
    )


def deliver(alerts: list[Alert], config) -> dict[str, int]:
    """Write local JSONL and fan out to configured sinks, including Oculi."""
    if not alerts:
        return {}
    from wyrm.alerts import append_alerts
    from .sinks import emit, oculi_event

    results: dict[str, int] = {"local": append_alerts(alerts, config.alert_file)}
    results.update(emit(alerts, config))

    if config.outputs.oculi_url:
        from .outbox import Outbox

        host = config.outputs.oculi_host or socket.gethostname()
        source = config.outputs.oculi_source or SOURCE_IDS
        outbox = Outbox.from_config(config)
        try:
            queued = outbox.enqueue_events(
                [oculi_event(alert, host, source=source) for alert in alerts], config
            )
            results["oculi_queued"] = queued
            # Respect the outbox retry backoff: newly queued rows are due
            # immediately, failed rows stay pending for the next pass.
            for _ in range(5):
                if not outbox.run_once(config, force=False):
                    break
        finally:
            outbox.close()
    return results


def scan_health_event(
    result: ScanResult | None,
    config,
    *,
    error: str | None = None,
    consecutive_failures: int = 0,
    interval_start: str | None = None,
    heartbeat_interval_s: int = 60,
) -> dict:
    """Heartbeat for scan-only hosts, which have no systemd watchdog.

    A successful scan with no APs is degraded, not healthy: on macOS/Windows
    that usually means Wi-Fi permissions or the adapter failed. A dead scan
    therefore produces a visible heartbeat with an error rather than silence.
    """
    from wyrm.contracts import health_event

    timestamp = now_iso()
    host = config.outputs.oculi_host or socket.gethostname()
    if error:
        status, severity, reason_codes = "degraded", "warning", ["scan.error"]
    elif result is None or not result.observations:
        status, severity, reason_codes = (
            "degraded",
            "warning",
            ["scan.no_access_points"],
        )
    else:
        status, severity, reason_codes = "ok", "info", []
    health = {
        "scan": {
            "state": "error" if error else "ok",
            "tier": result.capability.tier if result else "unknown",
            "service_manager": result.capability.service_manager if result else None,
            "access_points": len(result.observations) if result else 0,
            "consecutive_failures": consecutive_failures,
            "last_error": error,
            "checked_at": timestamp,
        }
    }
    return health_event(
        host=host,
        timestamp=timestamp,
        interval_start=interval_start or timestamp,
        status=status,
        health=health,
        severity=severity,
        reason_codes=reason_codes,
        heartbeat_interval_s=max(15, int(heartbeat_interval_s)),
        stale_after_seconds=max(300, int(heartbeat_interval_s) * 3),
        sensor_id=config.outputs.sensor_id,
    )


def deliver_health(event: dict, config) -> bool:
    """Queue one scan heartbeat when Oculi delivery is configured."""
    if not config.outputs.oculi_url:
        return False
    from .outbox import Outbox

    outbox = Outbox.from_config(config)
    try:
        queued = outbox.enqueue_events([event], config)
        for _ in range(3):
            if not outbox.run_once(config, force=False):
                break
        return bool(queued)
    finally:
        outbox.close()


def format_text(result: ScanResult) -> str:
    cap = result.capability
    lines = [
        f"platform   {cap.os_name}  tier={cap.tier}  adapter={cap.adapter or '-'}",
        f"capture    {cap.capture_backend}  service={cap.service_manager}",
        f"monitor    {'yes' if cap.monitor_mode else 'no'}  scan={'yes' if cap.scan_mode else 'no'}",
        "",
        f"access points ({len(result.observations)})",
    ]
    for observation in sorted(
        result.observations,
        key=lambda item: (item.rssi is None, -(item.rssi or -999)),
    ):
        lines.append(
            "  {ssid:<32} {bssid}  ch={channel:<3} rssi={rssi:<5} {security}".format(
                ssid=safe_text(observation.ssid or "<hidden>", 32),
                bssid=observation.bssid,
                channel=str(observation.channel or "-"),
                rssi=str(observation.rssi if observation.rssi is not None else "-"),
                security=safe_text(observation.security or "", 64),
            ).rstrip()
        )
    if result.alerts:
        lines.append("")
        lines.append(f"alerts ({len(result.alerts)})")
        for alert in result.alerts:
            lines.append(
                f"  {alert.type:<10} {alert.severity:<6} {safe_text(alert.ssid or '-', 24):<24} "
                f"{alert.bssid} ch={alert.channel or '-'}"
            )
    for note in result.notes:
        lines.append(f"note: {note}")
    return "\n".join(lines)
