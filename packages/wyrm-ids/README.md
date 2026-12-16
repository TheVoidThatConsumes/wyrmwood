# wyrm-ids

The Wyrmwood sensor core: 802.11 intrusion detection for Linux.

`wyrmd` is the supervisor. It keeps four jobs running and reports their
health:

- **capture** - `tcpdump` in monitor mode, writing rotating pcap files,
- **detector** - parses each pcap and runs the detection rules,
- **outbox** - durable store-and-forward delivery with retry and dedupe,
- **health** - heartbeats and subsystem state for the local control API.

The package also owns the local control API (loopback by default, bearer
token), the device-timeline store, retention, scan-only mode for
macOS/Windows, the Markdown/CSV reports, and the `wyrm` IDS subcommands.

```bash
sudo wyrm install --interface wlan1 --channel 6
sudo wyrm doctor
sudo wyrm status
```

Requires Linux with systemd and a monitor-mode adapter for full capture;
scan-only base mode works on macOS and Windows. `wyrmtap` is required for
parsing. The VPN and honeypot add-ons are optional.

Same-LAN, offline-first: no public relay or cloud dependency. Apache-2.0.
