# Wyrmwood

Wyrmwood is an intrusion detection system that runs on a small Linux box or SBC and watches 802.11 management traffic for attacks that ordinary network monitoring may miss: deauthentication and disassociation floods, rogue access points, evil twins, beacon floods, PMF downgrades, WPS brute force, malformed frames and more. Alerts stay local and can be exported in various formats (JSONL, EVE, Markdown or CSV) or forwarded to Oculi (SIEM).

**Requires Python 3.11 or newer.**

Basic Features:

- same-LAN and offline-first: no public relay, no cross-network forwarding.
- passive 802.11 detection with opt-in local response (`wyrm respond` host blocks are off and dry-run by default) and an Oculi-driven router enforcement agent.
- optional VPN, honeypot and canary add-ons
- signed releases, installable without internet access.
- one `wyrm` command and one supervisor, `wyrmd`.

Some detections are opt-in and off by default (`detect_wps`, `detect_malformed_ie`, `detect_weird`, `detect_karma`, `detect_csa`, and others); see the project README for the full table. Wyrmwood ships no web UI; Oculi/Gossamer Web is the separate console.

## Packages

| Package | Role |
|---|---|
| `wyrmtap` | zero-dependency 802.11 / radiotap / pcap / pcapng parser, usable standalone ([repo](https://github.com/TheVoidThatConsumes/wyrmtap)) |
| `wyrm-common` | shared contracts, configuration and the `wyrm` CLI dispatcher |
| `wyrm-ids` | capture, detection, outbox, health, device timelines, local control API and enforcer |
| `wyrm-vpn` | optional same-LAN WireGuard / IKEv2 endpoint with per-device profiles |
| `wyrm-pot` | optional passive honeypot listeners with connection and rate caps |
| `wyrm-canary` | URL/DNS/file tripwires with a local callback listener |
| `wyrm-uplink` | outbound VPN uplink manager: Cloudflare WARP default plus WireGuard/OpenVPN profile imports |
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
- Android: VPN client only (the Oculi web console is separate), not a sensor.

Not live-validated: 5 GHz/dual-band capture, split-LAN roaming, and the macOS backend. See the project README and limitations before relying on them.

## Documentation

The full manual, hardware matrix, configuration reference and limitations live in the [project README](https://github.com/TheVoidThatConsumes/wyrmwood#readme). Apache-2.0. “Wyrmwood” is a trademark; see `TRADEMARK.md`.
