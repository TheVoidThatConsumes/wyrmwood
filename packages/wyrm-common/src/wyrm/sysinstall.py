"""Host setup for installs without a packaging/ checkout (wheel/PyPI).

The .deb and the source installer own the full systemd layout. This module
gives ``wyrm install`` the same outcome from an installed wheel: the service
user and directories, the bundled unit files (identical to ``packaging/``),
and the supervisor. It needs root and systemd.
"""
from __future__ import annotations

import grp
import os
import pwd
import shutil
import subprocess
from importlib.resources import files
from pathlib import Path

SERVICE_USER = "wyrm"
SERVICE_GROUP = "wyrm"
UNIT_DIR = Path("/etc/systemd/system")
CONFIG_DIR = Path("/etc/wyrm")
STATE_ROOT = Path("/var/lib/wyrm")
LOG_DIR = Path("/var/log/wyrm")


class HostInstallError(Exception):
    """An operator-fixable host setup failure."""


def bundled_units() -> dict[str, bytes]:
    """Unit files shipped inside the wheel, keyed by filename."""
    root = files("wyrm") / "assets" / "units"
    return {
        entry.name: entry.read_bytes()
        for entry in sorted(root.iterdir(), key=lambda item: item.name)
        if entry.is_file()
    }


def _run(command: list[str]) -> None:
    proc = subprocess.run(command, capture_output=True, text=True, check=False)
    if proc.returncode:
        lines = (proc.stderr or proc.stdout).strip().splitlines()
        detail = lines[-1] if lines else f"exit {proc.returncode}"
        raise HostInstallError(f"{' '.join(command)} failed: {detail}")


def ensure_service_user() -> list[str]:
    actions: list[str] = []
    try:
        grp.getgrnam(SERVICE_GROUP)
    except KeyError:
        _run(["groupadd", "--system", SERVICE_GROUP])
        actions.append(f"created group {SERVICE_GROUP}")
    try:
        pwd.getpwnam(SERVICE_USER)
    except KeyError:
        _run(
            [
                "useradd",
                "--system",
                "--gid",
                SERVICE_GROUP,
                "--home-dir",
                str(STATE_ROOT),
                "--no-create-home",
                "--shell",
                "/usr/sbin/nologin",
                SERVICE_USER,
            ]
        )
        actions.append(f"created user {SERVICE_USER}")
    return actions


def ensure_directories() -> list[str]:
    """Match packaging/install.sh's ownership and modes."""
    user = pwd.getpwnam(SERVICE_USER)
    group = grp.getgrnam(SERVICE_GROUP)
    specs = (
        (CONFIG_DIR, 0o750, 0, group.gr_gid),
        (Path("/etc/wireguard"), 0o700, 0, 0),
        (Path("/etc/swanctl"), 0o755, 0, 0),
        (STATE_ROOT, 0o750, user.pw_uid, group.gr_gid),
        (STATE_ROOT / "spool", 0o750, user.pw_uid, group.gr_gid),
        (STATE_ROOT / "alerts", 0o750, user.pw_uid, group.gr_gid),
        (STATE_ROOT / "mirror", 0o750, user.pw_uid, group.gr_gid),
        (STATE_ROOT / "state", 0o2770, user.pw_uid, group.gr_gid),
        (LOG_DIR, 0o750, user.pw_uid, group.gr_gid),
    )
    actions: list[str] = []
    for path, mode, uid, gid in specs:
        if not path.exists():
            path.mkdir(parents=True, exist_ok=True)
            actions.append(f"created {path}")
        os.chmod(path, mode)
        try:
            os.chown(path, uid, gid)
        except PermissionError:
            pass
    return actions


def install_units() -> list[str]:
    UNIT_DIR.mkdir(parents=True, exist_ok=True)
    actions: list[str] = []
    for name, data in bundled_units().items():
        target = UNIT_DIR / name
        try:
            if target.read_bytes() == data:
                continue
        except OSError:
            pass
        target.write_bytes(data)
        os.chmod(target, 0o644)
        actions.append(f"installed {target}")
    return actions


def install_host(config_path: Path) -> list[str]:
    """Create the host layout and start the supervisor. Root + systemd only."""
    if os.geteuid() != 0:
        raise HostInstallError("host setup needs root; run: sudo wyrm install")
    if not shutil.which("systemctl"):
        raise HostInstallError(
            "systemctl not found; install the .deb or run packaging/install.sh "
            "on a systemd host"
        )
    if not bundled_units():
        raise HostInstallError("the wheel has no bundled systemd units")
    actions = ensure_service_user()
    actions += ensure_directories()
    try:
        os.chown(config_path, 0, grp.getgrnam(SERVICE_GROUP).gr_gid)
        os.chmod(config_path, 0o640)
    except (OSError, KeyError):
        pass
    actions += install_units()
    _run(["systemctl", "daemon-reload"])
    _run(["systemctl", "enable", "--now", "wyrmd.service"])
    actions.append("enabled and started wyrmd.service")
    return actions
