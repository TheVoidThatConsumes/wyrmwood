# wyrm-ids

The Wyrmwood sensor core. `wyrmd` keeps four jobs running and reports their
health:

- **capture** - `tcpdump` in monitor mode, writing rotating pcap files,
- **detector** - parses each pcap and runs the detection rules,
- **outbox** - durable store-and-forward delivery with retry and dedupe,
- **health** - heartbeats and subsystem state for the local control API.

The package also owns the local control API (loopback by default, bearer
token; runs in its own `wyrm-control.service` unit as the unprivileged `wyrm`
user), the root `wyrm-enforcer.service` it calls over a peer-credential-gated
Unix socket, opt-in host active response (`wyrm respond`, off and dry-run by
default), the device-timeline store, retention, scan-only mode for
macOS/Windows, the Markdown/CSV reports, and the `wyrm` IDS subcommands.

```bash
sudo wyrm install --interface wlan1 --channel 6
sudo wyrm doctor
sudo wyrm status
```

Requires Linux with systemd and a monitor-mode adapter for full capture;
scan-only base mode works on macOS and Windows. `wyrmtap` is required for
parsing. The VPN and honeypot add-ons are optional.

Apache-2.0.
