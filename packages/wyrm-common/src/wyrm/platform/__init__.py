"""Cross-platform capability probe and scan backend selection."""
from __future__ import annotations

import platform as _platform

from .base import Capability, ScanError, ScanObservation

__all__ = ["Capability", "ScanError", "ScanObservation", "probe", "scan"]


def probe() -> Capability:
    system = _platform.system()
    if system == "Linux":
        from . import linux

        return linux.probe()
    if system == "Windows":
        from . import windows

        return windows.probe()
    if system == "Darwin":
        from . import macos

        return macos.probe()
    return Capability(
        os_name=system.lower() or "unknown",
        adapter=None,
        adapter_type=None,
        monitor_mode=False,
        scan_mode=False,
        capture_backend="none",
        service_manager="none",
        tier="remote",
        notes=["no local wireless backend; use a remote Linux sensor"],
    )


def scan(interface: str | None = None) -> list[ScanObservation]:
    system = _platform.system()
    if system == "Linux":
        from . import linux

        return linux.scan(interface)
    if system == "Windows":
        from . import windows

        return windows.scan(interface)
    if system == "Darwin":
        from . import macos

        return macos.scan(interface)
    raise ScanError(f"no wireless scan backend for {system or 'this OS'}")
