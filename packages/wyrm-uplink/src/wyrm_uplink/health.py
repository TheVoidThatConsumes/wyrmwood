"""Read-only uplink health snapshot for wyrm-health/Iron health events.

The health heartbeat runs as the unprivileged ``wyrm`` user, while private
uplink state lives in a root-only directory.  The root service writes a small
non-secret snapshot next to the state root; this module never touches private
keys or WARP tokens.
"""
from __future__ import annotations

import json
from pathlib import Path

from wyrm.config import Config


def _interface_state(name: str) -> tuple[bool, bool]:
    base = Path("/sys/class/net") / name
    try:
        if not base.exists():
            return False, False
        flags = int((base / "flags").read_text(encoding="ascii").strip(), 16)
    except OSError:
        return True, False
    return True, bool(flags & 1)


def status_path(config: Config) -> Path:
    return Path(config.state_dir).parent / "uplink-status.json"


def collect_uplink_health(config: Config) -> dict:
    cfg = config.uplink
    if not cfg.enabled:
        return {
            "enabled": False,
            "state": "disabled",
            "kind": None,
            "name": None,
            "interface": None,
            "present": False,
            "up": False,
            "handshake_age_s": None,
            "kill_switch": bool(cfg.kill_switch),
            "dns_policy": cfg.dns_policy,
            "dns_servers": [],
        }
    snapshot: dict = {}
    try:
        data = json.loads(status_path(config).read_text(encoding="utf-8"))
        if isinstance(data, dict):
            snapshot = data
    except (OSError, ValueError):
        snapshot = {}
    interface = str(snapshot.get("interface") or cfg.interface)
    present, up = _interface_state(interface)
    state = str(snapshot.get("state") or "unknown")
    if state == "applied":
        state = "up" if present and up else "down"
    elif state in {"up", "degraded", "applied"} and not present:
        state = "down"
    return {
        "enabled": True,
        "state": state,
        "kind": snapshot.get("kind"),
        "name": snapshot.get("name"),
        "interface": interface,
        "present": present,
        "up": up,
        "handshake_age_s": snapshot.get("handshake_age_s"),
        "rx_bytes": snapshot.get("rx_bytes"),
        "tx_bytes": snapshot.get("tx_bytes"),
        "kill_switch": bool(cfg.kill_switch),
        "dns_policy": snapshot.get("dns_policy") or cfg.dns_policy,
        "dns_servers": snapshot.get("dns_servers") or [],
        "updated_at": snapshot.get("updated_at"),
    }
