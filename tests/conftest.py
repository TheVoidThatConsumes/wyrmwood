"""Test isolation from a live Wyrmwood deployment.

Self-hosted CI runs on the sensor host, where production paths such as
/var/lib/wyrm and /etc/wireguard exist but are not readable by the test
user. Tests must behave exactly as on a clean machine, so every Config()
that keeps a production default is redirected to a per-test temp tree.
Explicitly configured paths are respected.
"""
from __future__ import annotations

import pytest

from wyrm.config import (
    DEFAULT_ALERT_FILE,
    DEFAULT_LOG_DIR,
    DEFAULT_MIRROR_SPOOL_DIR,
    DEFAULT_SPOOL_DIR,
    DEFAULT_STATE_DIR,
    Config,
)

WIREGUARD_PEERS = "/etc/wireguard/peers"
SWANCTL_CONF = "/etc/swanctl/conf.d"


@pytest.fixture(autouse=True)
def _isolate_production_paths(tmp_path, monkeypatch):
    root = tmp_path / "wyrm-paths"
    original_init = Config.__init__

    def isolated_init(self, *args, **kwargs):
        original_init(self, *args, **kwargs)
        defaults = {
            "spool_dir": (DEFAULT_SPOOL_DIR, root / "spool"),
            "alert_file": (DEFAULT_ALERT_FILE, root / "alerts" / "alerts.jsonl"),
            "state_dir": (DEFAULT_STATE_DIR, root / "state"),
            "log_dir": (DEFAULT_LOG_DIR, root / "log"),
        }
        for attribute, (default, replacement) in defaults.items():
            if getattr(self, attribute) == default:
                setattr(self, attribute, str(replacement))
        if self.mirror.spool_dir == DEFAULT_MIRROR_SPOOL_DIR:
            self.mirror.spool_dir = str(root / "mirror")
        if self.vpn.peer_dir == WIREGUARD_PEERS:
            self.vpn.peer_dir = str(root / "wireguard-peers")
        if self.vpn.private_key_file == "/etc/wireguard/wg0.key":
            self.vpn.private_key_file = str(root / "wireguard" / "wg0.key")
        if self.vpn.strongswan.config_dir == SWANCTL_CONF:
            self.vpn.strongswan.config_dir = str(root / "swanctl")

    monkeypatch.setattr(Config, "__init__", isolated_init)
