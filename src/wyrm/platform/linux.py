"""Linux wireless backend: iw-based scan and capability probe."""
from __future__ import annotations

import re
import shutil
import subprocess

from .base import Capability, ScanError, ScanObservation

_BSS_RE = re.compile(r"^BSS ([0-9a-fA-F:]{17})")
_IFACE_RE = re.compile(r"^\s*Interface\s+(\S+)")
_TYPE_RE = re.compile(r"^\s*type\s+(\S+)")
_CHANNEL_RE = re.compile(r"^\s*channel\s+(\d+)")
_SSID_RE = re.compile(r"^\s*SSID:\s*(.*)$")
_DS_RE = re.compile(r"^\s*DS Parameter set:\s*channel\s+(\d+)")
_SIGNAL_RE = re.compile(r"^\s*signal:\s*(-?\d+)")


def parse_iw_dev(text: str) -> tuple[str | None, str | None, int | None]:
    """Return the first interface, its type and channel from ``iw dev``."""
    iface = None
    itype = None
    channel = None
    for line in text.splitlines():
        m = _IFACE_RE.match(line)
        if m:
            if iface is not None:
                break
            iface = m.group(1)
            continue
        if iface is None:
            continue
        m = _TYPE_RE.match(line)
        if m:
            itype = m.group(1).lower()
        m = _CHANNEL_RE.match(line)
        if m:
            channel = int(m.group(1))
    return iface, itype, channel


def parse_iw_scan(text: str) -> list[ScanObservation]:
    """Parse ``iw dev <iface> scan`` output into observations."""
    observations: list[ScanObservation] = []
    current: dict[str, object] | None = None

    def flush() -> None:
        if not current:
            return
        bssid = str(current["bssid"])
        ssid = current.get("ssid")
        observations.append(
            ScanObservation(
                bssid=bssid,
                ssid=str(ssid) if ssid not in (None, "") else None,
                channel=current.get("channel"),  # type: ignore[arg-type]
                rssi=current.get("rssi"),  # type: ignore[arg-type]
            )
        )

    for line in text.splitlines():
        m = _BSS_RE.match(line)
        if m:
            flush()
            current = {"bssid": m.group(1).lower()}
            continue
        if current is None:
            continue
        m = _SSID_RE.match(line)
        if m:
            current["ssid"] = m.group(1).strip().strip('"')
            continue
        m = _DS_RE.match(line)
        if m:
            current["channel"] = int(m.group(1))
            continue
        m = _SIGNAL_RE.match(line)
        if m:
            current["rssi"] = int(m.group(1))
    flush()
    return observations


def _interfaces(text: str) -> list[tuple[str, str | None, int | None]]:
    entries: list[tuple[str, str | None, int | None]] = []
    name: str | None = None
    itype: str | None = None
    channel: int | None = None
    for line in text.splitlines():
        m = _IFACE_RE.match(line)
        if m:
            if name:
                entries.append((name, itype, channel))
            name, itype, channel = m.group(1), None, None
            continue
        if name is None:
            continue
        m = _TYPE_RE.match(line)
        if m:
            itype = m.group(1).lower()
        m = _CHANNEL_RE.match(line)
        if m:
            channel = int(m.group(1))
    if name:
        entries.append((name, itype, channel))
    return entries


def default_interface() -> str | None:
    iw = shutil.which("iw")
    if not iw:
        return None
    try:
        proc = subprocess.run(
            [iw, "dev"], capture_output=True, text=True, timeout=5, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None
    entries = _interfaces(proc.stdout)
    for name, itype, _ in entries:
        if itype == "managed":
            return name
    return entries[0][0] if entries else None


def scan(interface: str | None = None) -> list[ScanObservation]:
    iw = shutil.which("iw")
    if not iw:
        raise ScanError("iw is not installed; install the 'iw' package")
    iface = interface or default_interface()
    if not iface:
        raise ScanError("no wireless interface found; run `iw dev`")
    try:
        proc = subprocess.run(
            [iw, "dev", iface, "scan"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ScanError(f"iw scan failed: {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip().splitlines()
        message = detail[-1] if detail else f"iw exited {proc.returncode}"
        raise ScanError(
            f"scan on {iface} failed: {message}; run as root or grant CAP_NET_ADMIN"
        )
    return parse_iw_scan(proc.stdout)


def probe() -> Capability:
    iw = shutil.which("iw")
    iface = None
    itype = None
    channel = None
    if iw:
        try:
            proc = subprocess.run(
                [iw, "dev"], capture_output=True, text=True, timeout=5, check=False
            )
            iface, itype, channel = parse_iw_dev(proc.stdout)
        except (OSError, subprocess.SubprocessError):
            pass
    monitor = itype == "monitor"
    notes = []
    if not iw:
        notes.append("iw is missing; install the 'iw' package to enable scan mode")
    if monitor:
        notes.append(f"{iface} is already in monitor mode")
    else:
        notes.append("use a dedicated monitor adapter for full-frame detection")
    return Capability(
        os_name="linux",
        adapter=iface,
        adapter_type=itype,
        monitor_mode=monitor,
        scan_mode=bool(iw),
        capture_backend="af_packet",
        service_manager="systemd" if shutil.which("systemctl") else "none",
        tier="full" if monitor else ("scan" if iw else "remote"),
        notes=notes,
        supported_adapters=[
            "AR9271 / Atheros USB monitor adapters",
            "MediaTek MT76 monitor adapters",
            "any adapter whose driver exposes monitor mode in `iw phy`",
        ],
    )
