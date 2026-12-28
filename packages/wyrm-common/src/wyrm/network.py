"""Shared IPv4 LAN path helpers that ignore policy-routed VPN uplinks.

``ip route get`` follows the active policy routing rules, so when an outbound
uplink is applied it returns the tunnel interface/address.  Product code that
needs the *LAN* endpoint (VPN profiles, health, mDNS, firewall reconciliation,
monitor-channel following) must read the main table's default route instead.
"""
from __future__ import annotations

import ipaddress
import shutil
import subprocess


def _ip_bin() -> str | None:
    return shutil.which("ip")


def _run_ip(args: list[str]) -> subprocess.CompletedProcess[str] | None:
    binary = _ip_bin()
    if not binary:
        return None
    try:
        return subprocess.run(
            [binary, *args], capture_output=True, text=True, timeout=10
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def _parse_dev_src(text: str) -> tuple[str | None, str | None]:
    for line in text.splitlines():
        parts = line.split()
        dev = src = None
        if "dev" in parts:
            index = parts.index("dev")
            if index + 1 < len(parts):
                dev = parts[index + 1]
        if "src" in parts:
            index = parts.index("src")
            if index + 1 < len(parts):
                src = parts[index + 1]
        if dev:
            return dev, src
    return None, None


def main_default_route() -> tuple[str | None, str | None]:
    """Return ``(interface, source_ip)`` for the IPv4 main-table default route.

    Policy rules installed by an uplink suppress the main default for
    *lookups*, but the main table entry itself remains the physical/LAN path.
    """
    proc = _run_ip(["-4", "route", "show", "table", "main", "default"])
    if proc is not None and proc.returncode == 0:
        dev, src = _parse_dev_src(proc.stdout or "")
        if dev:
            if not src:
                src = _address_on(dev)
            return dev, src
    # Compatibility/fallback: older mocked or unusual environments may only
    # provide `route get`.  This is only reached when the main table had no
    # default route line.
    proc = _run_ip(["-4", "route", "get", "1.1.1.1"])
    if proc is not None and proc.returncode == 0:
        dev, src = _parse_dev_src(proc.stdout or "")
        if dev:
            return dev, src
    return None, None


def _address_on(interface: str) -> str | None:
    proc = _run_ip(["-4", "-o", "addr", "show", "dev", interface])
    if proc is None or proc.returncode != 0:
        return None
    for line in (proc.stdout or "").splitlines():
        for token in line.split():
            if "/" not in token:
                continue
            try:
                iface = ipaddress.ip_interface(token)
            except ValueError:
                continue
            if iface.version == 4:
                return str(iface.ip)
    return None


def lan_interface() -> str | None:
    return main_default_route()[0]


def lan_ip() -> str | None:
    return main_default_route()[1]


def lan_cidr() -> str | None:
    address = lan_ip()
    if not address:
        return None
    proc = _run_ip(["-4", "-o", "addr", "show"])
    if proc is None or proc.returncode != 0:
        return None
    for line in (proc.stdout or "").splitlines():
        for token in line.split():
            if not token.startswith(address + "/"):
                continue
            try:
                return str(ipaddress.ip_interface(token).network)
            except ValueError:
                continue
    return None
