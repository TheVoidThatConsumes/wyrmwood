"""Windows wireless backend: native WLAN scan, Npcap capability hints."""
from __future__ import annotations

import re
import shutil
import subprocess

from .base import Capability, ScanError, ScanObservation

_IFACE_NAME_RE = re.compile(r"^\s*Name\s*:\s*(.+?)\s*$", re.I)
_IFACE_STATE_RE = re.compile(r"^\s*State\s*:\s*(.+?)\s*$", re.I)
_IFACE_SSID_RE = re.compile(r"^\s*SSID\s*:\s*(.*?)\s*$", re.I)
_IFACE_BSSID_RE = re.compile(r"^\s*BSSID\s*:\s*([0-9a-fA-F:]{17})\s*$", re.I)
_IFACE_SIGNAL_RE = re.compile(r"^\s*Signal\s*:\s*(\d+)%", re.I)
_IFACE_CHANNEL_RE = re.compile(r"^\s*Channel\s*:\s*(\d+)", re.I)
_SSID_RE = re.compile(r"^\s*SSID\s+\d+\s*:\s*(.*?)\s*$", re.I)
_BSSID_RE = re.compile(r"^\s*BSSID\s+\d+\s*:\s*([0-9a-fA-F:]{17})\s*$", re.I)
_SIGNAL_RE = re.compile(r"^\s*Signal\s*:\s*(\d+)%", re.I)
_CHANNEL_RE = re.compile(r"^\s*Channel\s*:\s*(\d+)", re.I)


def _percent_to_dbm(percent: int) -> int:
    # Common Windows-to-dBm approximation; the UI treats it as an estimate.
    return round(percent / 2.0 - 100.0)


def parse_netsh_interfaces(text: str) -> tuple[str | None, str | None, str | None, str | None]:
    name = state = ssid = bssid = None
    for line in text.splitlines():
        m = _IFACE_NAME_RE.match(line)
        if m and name is None:
            name = m.group(1).strip()
            continue
        m = _IFACE_STATE_RE.match(line)
        if m and state is None:
            state = m.group(1).strip()
            continue
        m = _IFACE_SSID_RE.match(line)
        if m and ssid is None:
            value = m.group(1).strip()
            ssid = value or None
            continue
        m = _IFACE_BSSID_RE.match(line)
        if m and bssid is None:
            bssid = m.group(1).lower()
    return name, state, ssid, bssid


def parse_netsh_networks(text: str) -> list[ScanObservation]:
    observations: list[ScanObservation] = []
    ssid: str | None = None
    current: dict[str, object] | None = None

    def flush() -> None:
        nonlocal current
        if not current:
            return
        bssid = str(current["bssid"])
        signal = current.get("signal")
        observations.append(
            ScanObservation(
                bssid=bssid,
                ssid=ssid or None,
                channel=current.get("channel"),  # type: ignore[arg-type]
                rssi=_percent_to_dbm(int(signal)) if signal is not None else None,
            )
        )
        current = None

    for line in text.splitlines():
        m = _SSID_RE.match(line)
        if m:
            flush()
            ssid = m.group(1).strip() or None
            continue
        m = _BSSID_RE.match(line)
        if m:
            flush()
            current = {"bssid": m.group(1).lower()}
            continue
        if current is None:
            continue
        m = _SIGNAL_RE.match(line)
        if m:
            current["signal"] = int(m.group(1))
            continue
        m = _CHANNEL_RE.match(line)
        if m:
            current["channel"] = int(m.group(1))
    flush()
    return observations


def scan(interface: str | None = None) -> list[ScanObservation]:
    netsh = shutil.which("netsh")
    if not netsh:
        raise ScanError("netsh is not available; this is not a Windows host")
    try:
        proc = subprocess.run(
            [netsh, "wlan", "show", "networks", "mode=bssid"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ScanError(f"netsh scan failed: {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip().splitlines()
        message = detail[-1] if detail else f"netsh exited {proc.returncode}"
        raise ScanError(f"Windows WLAN scan failed: {message}")
    return parse_netsh_networks(proc.stdout)


def probe() -> Capability:
    netsh = shutil.which("netsh")
    name = state = ssid = bssid = None
    if netsh:
        try:
            proc = subprocess.run(
                [netsh, "wlan", "show", "interfaces"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            name, state, ssid, bssid = parse_netsh_interfaces(proc.stdout)
        except (OSError, subprocess.SubprocessError):
            pass
    tshark = shutil.which("tshark")
    backend = "npcap" if tshark else "none"
    notes = [
        "base mode uses the native Windows WLAN scan; no admin required",
        "full monitor mode requires Npcap with raw 802.11 support and a supported adapter",
        "check `tshark -D` and the adapter matrix before enabling monitor capture",
    ]
    if not netsh:
        notes.insert(0, "netsh is unavailable; this is not a Windows host")
    return Capability(
        os_name="windows",
        adapter=name,
        adapter_type="managed" if name else None,
        monitor_mode=False,
        scan_mode=bool(netsh),
        capture_backend=backend,
        service_manager="windows-service",
        tier="scan" if netsh else "remote",
        notes=notes,
        supported_adapters=[
            "Npcap monitor-capable USB adapters (validated matrix per release)",
            "AR9271-based USB adapters where the Windows driver exposes monitor mode",
        ],
    )
