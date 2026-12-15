"""Platform-specific config/state/log paths.

Linux keeps the hardened root-owned layout.  Windows and macOS use user
paths so the scan-only base mode works without a service or elevation.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path


def _home_override() -> Path | None:
    """Shared service/CLI root, e.g. WYRM_HOME=%ProgramData%\\Wyrm."""
    value = os.environ.get("WYRM_HOME")
    return Path(value).expanduser() if value else None


def _windows_base() -> Path:
    root = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
    if root:
        return Path(root) / "Wyrm"
    return Path.home() / "AppData" / "Local" / "Wyrm"


def _macos_base() -> Path:
    return Path.home() / "Library" / "Application Support" / "Wyrm"


def config_path() -> Path:
    override = _home_override()
    if override is not None:
        return override / "config.json"
    if os.name == "nt":
        root = os.environ.get("APPDATA")
        return (Path(root) if root else Path.home() / "AppData" / "Roaming") / "Wyrm" / "config.json"
    if sys.platform == "darwin":
        return _macos_base() / "config.json"
    return Path("/etc/wyrm/config.json")


def data_dir() -> Path:
    override = _home_override()
    if override is not None:
        return override
    if os.name == "nt":
        return _windows_base()
    if sys.platform == "darwin":
        return _macos_base()
    return Path("/var/lib/wyrm")


def log_dir() -> Path:
    override = _home_override()
    if override is not None:
        return override / "logs"
    if os.name == "nt":
        return _windows_base() / "logs"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Logs" / "Wyrm"
    return Path("/var/log/wyrm")


def spool_dir() -> Path:
    return data_dir() / "spool"


def alert_file() -> Path:
    return data_dir() / "alerts" / "alerts.jsonl"


def state_dir() -> Path:
    return data_dir() / "state"


def mirror_spool_dir() -> Path:
    return data_dir() / "mirror"
