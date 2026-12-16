# Wyrmwood

Wireless intrusion detection for your own LAN, without a cloud account.

Wyrmwood runs on a small Linux box or SBC and watches 802.11 management
traffic for attacks ordinary network monitoring misses: deauthentication and
disassociation floods, rogue access points, evil twins, beacon floods, PMF
downgrades, WPS brute force, malformed frames and more. Alerts stay local and
can be shown in a local console.

Designed for the opposite of a cloud SIEM:

- same-LAN and offline-first: no public relay, no cross-network forwarding,
- signed releases that install without internet access,
- a Wi-Fi sensor that is detection-only by design,
- optional VPN and honeypot add-ons,
- one `wyrm` command and one supervisor, `wyrmd`.

## Install

```bash
sudo bash packaging/deploy-host.sh          # signed release or local checkout
sudo wyrm install --interface wlan1         # guided first run
sudo wyrm doctor                           # what works, what doesn't
```

## What gets installed

This meta-package pulls in:

| Package | Role |
|---|---|
| `wyrmtap` | 802.11 / radiotap / pcap / pcapng parsing |
| `wyrm-common` | shared contracts, configuration and the `wyrm` CLI |
| `wyrm-ids` | capture, detection, outbox, health and local control |
| `wyrm-vpn` | optional WireGuard / IKEv2 add-on |
| `wyrm-pot` | optional honeypot add-on |

## Platforms

- Linux x86_64 and ARM64 SBC/mini PC: full sensor (monitor-mode capture).
- macOS and Windows: scan-only base mode.
- Android: VPN client / browser console only, not a sensor.

Not live-validated: 5 GHz/dual-band capture, split-LAN roaming, and the macOS
backend. See the project README and limitations before relying on them.

## Documentation

The full manual, hardware matrix, configuration reference and limitations
live in the [project README](https://github.com/TheVoidThatConsumes/wyrmwood#readme).
Apache-2.0. “Wyrmwood” is a trademark; see `TRADEMARK.md`.
