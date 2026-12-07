"""Reconcile local VPN state with the current uplink network.

Wyrmd calls :meth:`NetworkReconciler.reconcile` periodically. This is a
portable poll (no netlink or NetworkManager dependency): the firewall itself
accepts RFC1918 ranges, so there is no unreachable window while a poll is
pending, and the exact observed LAN is recorded for health/doctor drift.
"""
from __future__ import annotations

import logging

from .config import Config
from .mdns import ensure as ensure_mdns
from .vpn import (
    _apply_vpn_firewall,
    _apply_wireguard_firewall,
    _now_iso,
    lan_cidr,
    lan_interface,
    lan_ip,
    network_state,
    record_network_state,
)

LOG = logging.getLogger("wyrm.netwatch")


class NetworkReconciler:
    """Keep the VPN firewall in sync with the interface carrying the uplink."""

    def __init__(self, config: Config) -> None:
        self.config = config

    def snapshot(self) -> dict[str, str | None]:
        return {
            "interface": lan_interface(),
            "lan_ip": lan_ip(),
            "lan_cidr": lan_cidr(),
        }

    def reconcile(self, *, force: bool = False) -> dict:
        if not self.config.vpn.enabled:
            return {"status": "disabled"}
        current = self.snapshot()
        previous = network_state(self.config) or {}
        unchanged = all(
            previous.get(key) == current.get(key)
            for key in ("interface", "lan_ip", "lan_cidr")
        )
        if unchanged and not force:
            return {"status": "unchanged", **current}
        provider = self.config.vpn.provider
        if provider == "strongswan":
            firewall = _apply_vpn_firewall(self.config)
        elif provider == "wireguard":
            firewall = _apply_wireguard_firewall(self.config)
        else:
            firewall = None
        mdns = None
        try:
            mdns = ensure_mdns(self.config)
        except Exception:
            LOG.exception("mDNS ensure failed; continuing")
        payload = {
            **current,
            "provider": provider,
            "firewall": firewall,
            "mdns": mdns,
            "reconciled_at": _now_iso(),
        }
        record_network_state(self.config, payload)
        LOG.info(
            "VPN network reconciled: interface=%s cidr=%s firewall=%s",
            current.get("interface"),
            current.get("lan_cidr"),
            firewall,
        )
        return {"status": "reconciled", **payload}
