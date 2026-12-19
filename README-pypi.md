# Wyrmwood

Wyrmwood is an intrusion detection system that runs on a small Linux box or SBC and watches 802.11 management traffic for attacks that ordinary network monitoring may miss: deauthentication and disassociation floods, rogue access points, evil twins, beacon floods, PMF downgrades, WPS brute force, malformed frames and more. Alerts stay local and can be shown in a console.

Basic Features:

- same-LAN and offline-first: no public relay, no cross-network forwarding
- a Wi-Fi sensor that is detection-only by design
- optional VPN and honeypot add-ons
- signed releases, installable without internet access
- one `wyrm` command and one supervisor, `wyrmd`

## Packages

| Package | Role |
|---|---|
| `wyrmtap` | zero-dependency 802.11 / radiotap / pcap / pcapng parser, usable standalone |
| `wyrm-common` | shared contracts, configuration and the `wyrm` CLI dispatcher |
| `wyrm-ids` | capture, detection, outbox, health, device timelines and local control API |
| `wyrm-vpn` | optional same-LAN WireGuard / IKEv2 endpoint with per-device profiles |
| `wyrm-pot` | optional passive honeypot listeners with connection and rate caps |
| `wyrm-canary` | URL/DNS/file tripwires with a local callback listener |
| `wyrm-uplink` | outbound WireGuard uplink profiles with sticky country selection |
| `wyrmwood` | this meta-package: all of the above |

## Install

```bash
sudo wyrm install          # guided first run on a Linux sensor
sudo wyrm doctor           # what works, what doesn't
```

If `wyrm` is not installed yet, use the signed `.deb` or run
`sudo bash packaging/install.sh` from a release checkout. Existing installs
update with `sudo wyrm update`.

## Platforms

- Linux x86_64 and ARM64 SBC/mini PC: full sensor (monitor-mode capture).
- macOS and Windows: scan-only base mode.
- Android: VPN client / browser console only, not a sensor.

Not live-validated: 5 GHz/dual-band capture, split-LAN roaming, and the macOS backend. See the project README and limitations before relying on them.

## Documentation

The full manual, hardware matrix, configuration reference and limitations live in the [project README](https://github.com/TheVoidThatConsumes/wyrmwood#readme). Apache-2.0. “Wyrmwood” is a trademark; see `TRADEMARK.md`.
