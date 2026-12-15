"""Automatic LAN name for profiles (mDNS).

Default is ``<sensor_id>.local`` (or ``wyrm.local``), served by a built-in
A-record responder when no Avahi/systemd-resolved mDNS responder is active.
No router DNS, no user configuration, no extra system dependency. An explicit
``vpn.endpoint_name`` still wins; ``auto`` selects the mDNS name.
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import socket
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path

from wyrm.config import Config
from .mdnsd import Responder

LOG = logging.getLogger("wyrm_vpn.mdns")

_responder: Responder | None = None
_lock = threading.Lock()


def auto_name() -> str:
    return "wyrm.local"


def _sanitize(value: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9-]", "-", value).strip("-")
    return safe or "wyrm"


def local_name(config: Config) -> str:
    value = (config.vpn.endpoint_name or "").strip()
    if value and value != "auto":
        return value.rstrip(".")
    sensor = (config.outputs.sensor_id or "").strip()
    if sensor and config.fleet.enabled:
        return f"{_sanitize(sensor)}.local"
    return auto_name()


def avahi_active() -> bool:
    if not shutil.which("systemctl"):
        return False
    try:
        proc = subprocess.run(
            ["systemctl", "is-active", "avahi-daemon"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return proc.stdout.strip() == "active"
    except (OSError, subprocess.TimeoutExpired):
        return False


def resolved_active() -> bool:
    """systemd-resolved is active and configured as a full mDNS responder."""
    if not shutil.which("systemctl") or not shutil.which("resolvectl"):
        return False
    try:
        active = subprocess.run(
            ["systemctl", "is-active", "systemd-resolved"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if active.stdout.strip() != "active":
            return False
        status = subprocess.run(
            ["resolvectl", "status"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return "MulticastDNS setting: yes" in status.stdout
    except (OSError, subprocess.TimeoutExpired):
        return False


def resolves(name: str) -> bool:
    try:
        socket.getaddrinfo(name, None)
        return True
    except OSError:
        return False


def _state_path(config: Config) -> Path:
    return Path(config.state_dir) / "mdns.json"


def _read_state(config: Config) -> dict | None:
    try:
        data = json.loads(_state_path(config).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    pid = data.get("pid")
    if not isinstance(pid, int):
        return None
    try:
        os.kill(pid, 0)
    except OSError:
        return None
    return data


def _write_state(config: Config, name: str) -> None:
    path = _state_path(config)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(
        json.dumps(
            {
                "name": name,
                "backend": "builtin",
                "pid": os.getpid(),
                "started_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def _clear_state(config: Config) -> None:
    try:
        _state_path(config).unlink()
    except OSError:
        pass


def _builtin_active(config: Config | None = None) -> bool:
    if _responder is not None and _responder.running:
        return True
    if config is not None:
        state = _read_state(config)
        return bool(state and state.get("backend") == "builtin")
    return False


def status(config: Config) -> dict:
    name = local_name(config)
    avahi = avahi_active()
    resolved = resolved_active()
    builtin = _builtin_active(config)
    backend = (
        "avahi" if avahi else "systemd-resolved" if resolved else "builtin"
        if builtin else None
    )
    return {
        "name": name,
        "auto": not config.vpn.endpoint_name
        or config.vpn.endpoint_name == "auto",
        "backend": backend,
        "advertising": backend is not None and name.endswith(".local"),
        "avahi_active": avahi,
        "resolved_active": resolved,
        "builtin_active": builtin,
        "resolves_on_host": resolves(name),
    }


def ensure(config: Config) -> dict:
    """Ensure the configured LAN name is being advertised.

    Uses an already-running Avahi/systemd-resolved responder; otherwise starts
    the in-process responder. Explicit non-.local names bypass mDNS.
    """
    global _responder
    name = local_name(config)
    if not name.endswith(".local"):
        with _lock:
            if _responder is not None:
                _responder.stop()
                _responder = None
        return status(config)
    if avahi_active() or resolved_active():
        with _lock:
            if _responder is not None:
                _responder.stop()
                _responder = None
        _clear_state(config)
        return status(config)
    with _lock:
        if _responder is not None and _responder.name == name.lower():
            return status(config)
        if _responder is not None:
            _responder.stop()
            _responder = None
        from .vpn import lan_ip

        responder = Responder(name, lan_ip)
        try:
            responder.start()
            _responder = responder
            _write_state(config, name)
        except Exception as exc:
            LOG.warning("built-in mDNS responder failed to start: %s", exc)
            _responder = None
    return status(config)


def stop(config: Config | None = None) -> None:
    global _responder
    with _lock:
        if _responder is not None:
            _responder.stop()
            _responder = None
        if config is not None:
            _clear_state(config)
