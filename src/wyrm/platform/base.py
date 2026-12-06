"""Platform-neutral capability and scan types.

The Wi-Fi IDS has one cross-platform base mode (scan-only) and one
platform-specific full mode (raw monitor capture).  This package keeps the
OS-specific command parsing out of the detector and CLI.
"""
from __future__ import annotations

from dataclasses import dataclass, field


class ScanError(RuntimeError):
    """Raised when the OS scan backend cannot run; the message is actionable."""


@dataclass(frozen=True)
class ScanObservation:
    """One access point seen by an OS scan.

    ``ssid`` is ``None`` for hidden networks.  ``rssi`` is dBm when the OS
    reports dBm, otherwise ``None``.
    """

    bssid: str
    ssid: str | None = None
    channel: int | None = None
    rssi: int | None = None
    security: str | None = None

    def to_dict(self) -> dict:
        return {
            "bssid": self.bssid,
            "ssid": self.ssid,
            "channel": self.channel,
            "rssi": self.rssi,
            "security": self.security,
        }


@dataclass
class Capability:
    """What this machine can do right now."""

    os_name: str
    adapter: str | None
    adapter_type: str | None
    monitor_mode: bool
    scan_mode: bool
    capture_backend: str
    service_manager: str
    tier: str
    notes: list[str] = field(default_factory=list)
    supported_adapters: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "os": self.os_name,
            "adapter": self.adapter,
            "adapter_type": self.adapter_type,
            "monitor_mode": self.monitor_mode,
            "scan_mode": self.scan_mode,
            "capture_backend": self.capture_backend,
            "service_manager": self.service_manager,
            "tier": self.tier,
            "notes": self.notes,
            "supported_adapters": self.supported_adapters,
        }
