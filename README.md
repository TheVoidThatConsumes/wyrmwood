<p align="center"><img src="docs/assets/wyrmwood-logo.png" alt="Wyrmwood" width="434"></p>

# Wyrmwood

[![CI](https://github.com/TheVoidThatConsumes/wyrmwood/actions/workflows/ci.yml/badge.svg)](https://github.com/TheVoidThatConsumes/wyrmwood/actions)

**A small, installable 802.11 intrusion detection sensor for Linux.**

Wyrmwood puts a wireless adapter into monitor mode and watches 802.11
management traffic for deauthentication floods, rogue access points, evil
twins, PMF downgrades, WPS brute force, malformed frames and more. It is
same-LAN and offline-first: alerts stay local as JSONL, or go to a local SIEM
such as Oculi - no public relay, cloud dependency or cross-network forwarding.

## Requirements

- Python 3.11 or newer
- Linux with systemd (macOS/Windows get the scan-only base mode)
- a wireless adapter that supports monitor mode (check with `iw phy`)
- root for install and monitor-mode changes

## Install

```bash
# Debian/Kali/Ubuntu
sudo apt install ./wyrmwood_<version>_all.deb

# isolated Python install
pipx install wyrmwood            # or: uv tool install wyrmwood
# sudo resets PATH (secure_path), so call the shim by absolute path:
sudo ~/.local/bin/wyrm install
# ...or use the .deb above, which puts wyrm in /usr/local/bin.

# from a source checkout
sudo bash packaging/install.sh --interface wlan1 --channel 6

# already installed
sudo wyrm update                 # newest signed release (published bundle)
# ...or, from a source checkout, deploy this tree (unsigned):
sudo ./upgrade --unsigned-ref
```

`wyrm install` discovers the adapter and config, starts the `wyrmd`
supervisor and can wire a SIEM in one step. Nothing in the default path needs
internet access.

## Quick start

```bash
sudo wyrm install      # pipx/uv tool install: sudo ~/.local/bin/wyrm install
sudo wyrm doctor
wyrm status
sudo wyrm control               # optional: pair a local Oculi
```

## What it detects

Management-frame floods (deauth, disassoc, auth, assoc, probe, beacon),
rogue APs and evil twins once allowlists are set, always-on RSN/security
changes, and opt-in checks such as PMF downgrade, WPS brute force, malformed
information elements, channel-switch announcements and MAC rotation. The full
table - defaults, thresholds and known false-positive cases - is in
[docs/REFERENCE.md](docs/REFERENCE.md).

Deauth and disassoc frames are unencrypted by design, so the sensor never
needs your Wi-Fi password.

## Safety and limits

- Active response is **opt-in and off/dry-run by default**. Oculi owns the
  approval UI; the narrow root enforcer (host or OpenWrt router) executes
  typed actions only.
- Same-LAN only: no public relay, no cloud dependency.
- Not live-validated for 5 GHz/dual-band capture, cross-radio dedupe,
  split-LAN roaming or every adapter/driver. See
  [docs/VERIFICATION.md](docs/VERIFICATION.md) - unverified is not working.
- No over-the-air containment: an nftables block only affects traffic that
  crosses the host.

## Documentation

- [docs/REFERENCE.md](docs/REFERENCE.md) - complete command, config and feature reference
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) - package layout and data flow
- [docs/VERIFICATION.md](docs/VERIFICATION.md) - what has been proven, and what hasn't
- [SECURITY.md](SECURITY.md) - reporting and supported versions
- [SUPPORT.md](SUPPORT.md), [RELEASING.md](RELEASING.md), [docs/QOL-CONTRACT.md](docs/QOL-CONTRACT.md)

## Development

```bash
uv pip install -e packages/wyrmtap -e packages/wyrm-common -e packages/wyrm-ids \
  -e packages/wyrm-vpn -e packages/wyrm-pot -e packages/wyrm-canary \
  -e packages/wyrm-uplink -e ".[test]"
.venv/bin/python -m pytest -q
```

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). "Wyrmwood" is a
trademark; see [TRADEMARK.md](TRADEMARK.md).
