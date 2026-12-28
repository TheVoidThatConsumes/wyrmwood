"""Non-interactive VPN runtime bootstrap (WireGuard / OpenVPN).

Used by ``wyrm uplink up`` and the downstream WireGuard provider so a fresh
host can go from no VPN tooling to a working interface in one command.
Probes an existing working runtime first; only installs via the detected
package manager when something is missing.  Fixed argv only (no shell),
non-interactive package manager flags, bounded timeouts.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

MODULE_LOAD_PATH = Path("/etc/modules-load.d/wyrm-wireguard.conf")
PROBE_IFACE = "wyrmwgprobe"


class WireguardRuntimeError(RuntimeError):
    """The VPN runtime cannot be made available on this host."""


def _run(cmd: list[str], *, timeout: int = 600, env: dict[str, str] | None = None):
    try:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return subprocess.CompletedProcess(cmd, 1, "", str(exc))


def _package_commands(package: str) -> list[list[str]] | None:
    if shutil.which("apt-get"):
        return [
            ["apt-get", "update", "-y"],
            ["apt-get", "install", "-y", package],
        ]
    if shutil.which("dnf"):
        return [["dnf", "install", "-y", package]]
    if shutil.which("pacman"):
        return [["pacman", "-Sy", "--noconfirm", package]]
    return None


def _install_package(package: str) -> list[str]:
    """Install one package non-interactively; returns executed command strings."""
    cmds = _package_commands(package)
    if not cmds:
        return []
    actions: list[str] = []
    env = dict(os.environ)
    if shutil.which("apt-get"):
        env["DEBIAN_FRONTEND"] = "noninteractive"
    for cmd in cmds:
        _run(cmd, env=env)
        actions.append(" ".join(cmd))
    return actions


def probe_kernel_wireguard() -> bool:
    """True when a kernel WireGuard interface can actually be created.

    Creates a short-lived probe interface and deletes it in ``finally``; never
    leaves a device behind.  Requires CAP_NET_ADMIN (normally root).
    """
    ip = shutil.which("ip")
    if not ip:
        return False
    try:
        proc = _run(
            [ip, "link", "add", "dev", PROBE_IFACE, "type", "wireguard"],
            timeout=30,
        )
    except Exception:
        return False
    if proc.returncode != 0:
        return False
    try:
        return True
    finally:
        _run([ip, "link", "del", "dev", PROBE_IFACE], timeout=30)


def ensure_wireguard(*, install: bool = True) -> dict:
    """Ensure a usable WireGuard runtime; probe first, install only if missing.

    Returns ``{"available": bool, "backend": "kernel"|"userspace"|None,
    "wg": path|None, "wireguard_go": path|None, "installed": [...],
    "module_loaded": bool}``.  Raises :class:`WireguardRuntimeError` when
    installation is requested and cannot produce a working runtime.
    """
    wg = shutil.which("wg")
    ip = shutil.which("ip")
    installed: list[str] = []

    if wg and ip and probe_kernel_wireguard():
        return {
            "available": True,
            "backend": "kernel",
            "wg": wg,
            "wireguard_go": shutil.which("wireguard-go"),
            "installed": installed,
            "module_loaded": True,
        }
    wg_go = shutil.which("wireguard-go")
    if wg and ip and wg_go:
        return {
            "available": True,
            "backend": "userspace",
            "wg": wg,
            "wireguard_go": wg_go,
            "installed": installed,
            "module_loaded": False,
        }
    if not install:
        return {
            "available": False,
            "backend": None,
            "wg": wg,
            "wireguard_go": wg_go,
            "installed": installed,
            "module_loaded": False,
        }
    if os.geteuid() != 0:
        raise WireguardRuntimeError(
            "installing WireGuard requires root; run with sudo"
        )

    if not wg or not ip:
        installed.extend(_install_package("wireguard-tools"))
        if not ip:
            installed.extend(_install_package("iproute2"))
        wg = shutil.which("wg")
        ip = shutil.which("ip")

    module_loaded = False
    if wg and ip:
        modprobe = shutil.which("modprobe")
        if modprobe:
            proc = _run([modprobe, "wireguard"], timeout=60)
            module_loaded = proc.returncode == 0
        if module_loaded:
            try:
                MODULE_LOAD_PATH.parent.mkdir(parents=True, exist_ok=True)
                MODULE_LOAD_PATH.write_text("wireguard\n", encoding="ascii")
                os.chmod(MODULE_LOAD_PATH, 0o644)
                installed.append(f"wrote {MODULE_LOAD_PATH}")
            except OSError:
                pass

    if wg and ip and probe_kernel_wireguard():
        return {
            "available": True,
            "backend": "kernel",
            "wg": wg,
            "wireguard_go": shutil.which("wireguard-go"),
            "installed": installed,
            "module_loaded": True,
        }

    wg_go = shutil.which("wireguard-go")
    if not wg_go:
        installed.extend(_install_package("wireguard-go"))
        wg_go = shutil.which("wireguard-go")

    if wg and ip and wg_go:
        return {
            "available": True,
            "backend": "userspace",
            "wg": wg,
            "wireguard_go": wg_go,
            "installed": installed,
            "module_loaded": module_loaded,
        }
    raise WireguardRuntimeError(
        "WireGuard runtime is unavailable and could not be installed "
        "(need wireguard-tools + kernel module or wireguard-go)"
    )


def ensure_openvpn(*, install: bool = True) -> str:
    """Return the openvpn binary path, installing it non-interactively if needed."""
    binary = shutil.which("openvpn")
    if binary:
        return binary
    if not install:
        raise WireguardRuntimeError("openvpn is not installed")
    if os.geteuid() != 0:
        raise WireguardRuntimeError("installing OpenVPN requires root; run with sudo")
    _install_package("openvpn")
    binary = shutil.which("openvpn")
    if not binary:
        raise WireguardRuntimeError(
            "OpenVPN is unavailable and could not be installed"
        )
    return binary
