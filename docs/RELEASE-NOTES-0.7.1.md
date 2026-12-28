# Wyrmwood 0.7.1 release notes

Status: patch release for the 0.7 train.

## Fixes

- **IPv6 full-tunnel bypass fixed.** Generated WireGuard full-tunnel client
  profiles now use `AllowedIPs = 0.0.0.0/0, ::/0`. Because the downstream
  `vpn.nat` path is IPv4-only, IPv6 is deliberately fail-closed (blackholed)
  instead of bypassing the tunnel over a native IPv6 route. Split-tunnel
  profiles keep their existing per-peer allowed IPs.
- **Opt-in DNS leak protection for the uplink.** Added
  `uplink.dns_policy="tunnel"` and `uplink.dns_servers`. In tunnel mode the
  selected resolver IPs must route through the uplink interface; the resolver
  is configured through systemd-resolved per-link settings when available or
  by backing up and rewriting a regular `/etc/resolv.conf` with restoration on
  down/failure/stop/uninstall. The owned nftables output chain drops
  non-loopback/non-tunnel UDP/TCP port 53 and 853 even when the general kill
  switch is off. Default remains `unchanged`.
- OpenVPN profile import now captures `dhcp-option DNS` as DNS metadata without
  rendering server-pushed options.
- README-pypi package table corrects the stale `wyrm-uplink` description
  (Cloudflare WARP default plus WireGuard/OpenVPN imports).

## Versioning

- Product and changed components move to 0.7.1: `wyrmwood`, `wyrm-common`,
  `wyrm-ids`, `wyrm-vpn`.
- `wyrm-uplink` moves to 0.2.1. `wyrm-pot`, `wyrm-canary` and `wyrmtap` remain
  at their previous versions.
