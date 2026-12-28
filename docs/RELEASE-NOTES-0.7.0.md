# Wyrmwood 0.7.0 release notes

Status: content summary for the 0.7.0 train.

## Highlights

- **Outbound VPN uplink (`wyrm-uplink`).** Opt-in host egress through
  Cloudflare WARP (the zero-input default, using its unofficial client API) or
  imported WireGuard/OpenVPN profiles. Downstream `wyrm-vpn` clients can exit
  through the uplink while Oculi, Suricata and NIDS paths stay unchanged.
- **Hardened uplink lifecycle.** Root-only `0700` state under
  `/var/lib/wyrm/wyrm-uplink`, symlink-safe key/config handling, OpenVPN
  allowlist/hash revalidation and `wyrm-openvpn` privilege drop, PID/status
  verification, single-apply systemd ownership, and safe cleanup before TUN
  deletion.
- **Optional kill switch and reconciliation.** `uplink.kill_switch=true` adds
  fail-closed nftables rules; `wyrm-uplink-watch.timer` reconciles unhealthy
  uplinks; `wyrm-health`/`wyrm doctor` report uplink state. Selection remains
  manual (no automatic failover or country switcher).
- **WireGuard PresharedKey support.** PSKs are stored in the root-only key file
  over stdin and never exposed in metadata or argv.
- **Packaging and supply-chain hardening.** SBOM generation in releases/CI,
  `pip-audit` in CI, deterministic SBOM/fuzz/reproducibility tests, and clean
  `.deb` purge of service users, config and artifacts.

## Versioning

- Product train (`wyrmwood`, `wyrm-common`, `wyrm-ids`, `wyrm-vpn`,
  `wyrm-pot`, `wyrm-canary`) moves to **0.7.0**.
- `wyrm-uplink` moves to **0.2.0** (new WARP/OpenVPN/PSK feature set; country
  selector removed and state moved to `/var/lib/wyrm/wyrm-uplink`).
- `wyrmtap` remains on its independent **0.1.3** train.
- Meta-package bounds require `wyrm-common`/`wyrm-ids`/`wyrm-vpn`/`wyrm-pot`/
  `wyrm-canary` `>=0.7.0,<0.8` and `wyrm-uplink>=0.2.0,<0.3`.

## Upgrade

- Configuration schema is unchanged; uplink remains disabled by default
  (`uplink.enabled=false`).
- Existing deployments that used the pre-0.7 uplink profile store under the
  service state directory should re-import profiles into the new root-only
  `/var/lib/wyrm/wyrm-uplink` store.
- `sudo wyrm uplink up` provisions or reapplies the selected upstream and
  enables its systemd units. Host DNS is not modified; WARP is best-effort
  egress, not an anonymity or availability guarantee.
