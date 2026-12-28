# Wyrmwood 0.8.0 release notes

Status: minor release for the 0.8 train. This is the breaking consolidation
release for the VPN tools.

## Highlights

- **One VPN tool: `wyrm-vpn`.** The outbound uplink implementation and the
  standalone `wyrm-uplink` distribution are merged into `wyrm-vpn`. The
  `wyrm-uplink` package and top-level `wyrm uplink` command are removed.
  Outbound upstream management remains available as advanced controls under
  `wyrm vpn uplink ...` (`import`, `up`, `apply`, `down`, `verify`,
  `reconcile`, `status`, `list`, `use`, `rm`, `warp`).
- **One first-run command for both directions.** `sudo wyrm vpn up` enables
  the downstream device-facing VPN and `uplink.enabled`, enables `vpn.nat`,
  provisions Cloudflare WARP as the zero-input upstream when no profile is
  selected, creates a default `phone` WireGuard peer when no active peer
  exists, applies both directions once, and prints the peer config/QR.
  `sudo wyrm vpn down` tears both directions down. Advanced options:
  `--peer NAME`, `--public-key`, `--uplink-profile FILE`, `--auth-file PATH`,
  `--refresh-warp`, `--l7`, `--interface`, `--json`.
- **Oculi-managed enrollment.** `wyrm vpn up --oculi` brings up the uplink
  and downstream server with no local peer/QR, pairs the control API with
  Oculi, and directs the operator to issue the device profile from the Oculi
  VPN panel. Per-device IKEv2 identities are created on profile issue and
  synced into strongSwan by the root timer; `--peer`/`--public-key` are
  rejected in this mode.
- **Safe profile revocation with duplicate device names.** Revoking an old
  or rotated profile no longer removes the active WireGuard peer/IKEv2
  identity when another unrevoked profile with the same name remains.
- **Merged systemd lifecycle.** `wyrm-vpn.service` (ExecStart `vpn apply`,
  ExecStop `vpn down`) and `wyrm-vpn-watch.service` (handshake watch plus
  uplink reconcile every interval) replace the separate uplink apply/watch
  units. Installers and deploys stop/remove legacy `wyrm-uplink*` units on
  upgrade. Unit hardening permits OpenVPN capng privilege drop, nft/routing
  changes, root-private uplink state, `/etc/resolv.conf` DNS-mode edits, and
  VPN/strongSwan paths.
- **Unified status, verification and health.** `wyrm vpn status --json`,
  `wyrm vpn verify --json`, health and doctor report the downstream VPN and
  uplink together; doctor's uplink service check references the merged
  `wyrm-vpn.service`.
- **Includes the 0.7.1 fixes.** Full-tunnel WireGuard client profiles use
  `AllowedIPs = 0.0.0.0/0, ::/0` (IPv6 fail-closed) and the opt-in
  `uplink.dns_policy="tunnel"` DNS leak protection remains available.

## Compatibility

- Configuration schema 2 is unchanged. All existing `uplink.*` keys and
  semantics are preserved, including `uplink.dns_policy`,
  `uplink.dns_servers`, `uplink.kill_switch` and `uplink.nft_table`.
- The uplink state directory stays at `/var/lib/wyrm/wyrm-uplink` and the
  logrotate path is unchanged, so existing WARP/OpenVPN/WireGuard profiles and
  backups survive the upgrade.
- No country switcher and no automatic failover were added; selection remains
  manual.
- `wyrm vpn up` no longer requires a separate `wyrm uplink up` step. Existing
  scripts using `wyrm uplink ...` must switch to `wyrm vpn uplink ...` or the
  unified `wyrm vpn up|down|apply`.

## Versioning

- Product train moves to **0.8.0** in lockstep: `wyrmwood`, `wyrm-common`,
  `wyrm-ids`, `wyrm-vpn`, `wyrm-pot`, `wyrm-canary`.
- `wyrm-uplink` is **removed** in 0.8.0 (its code now ships in `wyrm-vpn`).
- Meta-package bounds require `>=0.8.0,<0.9` for the product-train components;
  `wyrmtap` stays on its independent `0.1.x` train.

## Upgrade

- Install the 0.8.0 package/installer; it stops and removes the legacy
  `wyrm-uplink.service`, `wyrm-uplink-watch.service` and
  `wyrm-uplink-watch.timer`, cleans up leftover uplink state, and installs the
  merged `wyrm-vpn` units.
- Run `sudo wyrm vpn up` to bring up both directions (or use
  `sudo wyrm vpn uplink ...` to manage the upstream separately).
