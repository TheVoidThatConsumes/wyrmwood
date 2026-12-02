# Wyrm

**A small, installable 802.11 intrusion detection sensor for Linux.** It puts a
wireless adapter into monitor mode, captures raw radiotap/802.11 frames, and
detects deauthentication, disassociation and beacon-flood activity with a
sliding-window detector.

Designed for people who want a working wireless IDS in minutes, not a pile of
hand-edited systemd units.

## What it detects

| Alert | Meaning | Default trigger |
|---|---|---|
| `DEAUTH_FLOOD` | Many deauth frames from one source/BSSID | 10 in 10s |
| `DISASSOC_FLOOD` | Many disassociation frames from one source/BSSID | 10 in 10s |
| `BEACON_FLOOD` | Many unique SSIDs from one source | 50 in 10s |
| `ROGUE_AP` | Beacon from a BSSID outside the allowlist | optional |
| `DEAUTH` / `DISASSOC` | Single-frame visibility | optional (`emit_single`) |

Deauth and disassoc management frames are unencrypted by design, so the sensor
does **not** need your Wi-Fi password.

## Quick start

Requirements:

- Linux with systemd
- a wireless adapter that supports monitor mode (e.g. AR9271, Atheros,
  MediaTek; check with `iw phy`)
- root for install and monitor-mode changes

```bash
git clone <your-repo-url> wyrm
cd wyrm
sudo ./packaging/install.sh --interface wlan1 --channel 6
```

The installer creates a `wyrm` service user, installs dependencies into
`/opt/wyrm/venv`, writes `/etc/wyrm/config.json`, installs systemd
units, and starts capture + detection.

Check it:

```bash
sudo wyrm doctor
sudo wyrm status
```

## Prove it works

### On a pcap (no hardware, no risk)

```bash
wyrm test --pcap tests/fixtures/deauth-flood.pcap
```

### Against your own AP

Only do this on an AP you own or have written permission to test. A deauth
frame will briefly disconnect clients.

```bash
sudo wyrm test --bssid <YOUR-AP-BSSID> --i-own-this-ap
```

The command starts a short capture, sends one deauth frame with `aireplay-ng`,
runs the detector over the capture, and prints PASS/FAIL with the evidence path.

## CLI

```text
wyrm init            write a config file
wyrm doctor          check interface, monitor mode, services, capture, alerts
wyrm ensure-monitor  put the interface into monitor mode
wyrm capture         exec tcpdump (used by systemd)
wyrm watchdog        process new pcaps and write alerts
wyrm detect PCAP     run the detector on an existing pcap
wyrm alerts          query the alert log (--since 24h --type DEAUTH_FLOOD)
wyrm report          Markdown/CSV report (--since 24h --redact-macs)
wyrm status          interface, services, spool, alerts
wyrm test            pcap test or live own-AP deauth test
wyrm retention       delete old pcaps/alerts
wyrm start|stop|restart
```

Examples:

```bash
wyrm alerts --since 1h --severity high
wyrm report --since 24h --format markdown > report.md
wyrm report --since 7d --format csv --redact-macs > report.csv
wyrm detect /var/lib/wyrm/spool/live-20261202-140000.pcap --json
```

## How it works

```text
adapter in monitor mode
        │
        ▼
tcpdump -y IEEE802_11_RADIO  →  rotating pcap spool
        │
        ▼
Scapy parser  →  sliding-window detector  →  alerts.jsonl
        │
        ├── wyrm alerts / report
        └── JSONL consumers (jq, SIEM shipper, etc.)
```

- **Capture** runs as the `wyrm` user with `CAP_NET_RAW` + `CAP_NET_ADMIN`.
  `tcpdump` rotates a new pcap every 5 minutes.
- **Detector** watches the spool, skips the file currently being written, parses
  completed pcaps, and appends JSONL alerts.
- **Monitor watchdog** re-applies monitor mode every 30 seconds, because USB
  adapters and NetworkManager love to reset it.
- **Retention** deletes pcaps after 7 days and alerts after 30 days by default.

## Config

`/etc/wyrm/config.json`:

```json
{
  "interface": "wlan1",
  "channel": 6,
  "spool_dir": "/var/lib/wyrm/spool",
  "alert_file": "/var/lib/wyrm/alerts/alerts.jsonl",
  "capture": { "rotate_seconds": 300, "snaplen": 0, "settle_seconds": 8 },
  "detection": {
    "window_seconds": 10,
    "deauth_threshold": 10,
    "disassoc_threshold": 10,
    "beacon_threshold": 50,
    "emit_single": false,
    "rogue_ap_allowlist": []
  },
  "retention": { "pcap_days": 7, "alert_days": 30 }
}
```

After editing, restart:

```bash
sudo systemctl restart wyrm-capture.service wyrm-detector.service
sudo wyrm doctor
```

## Why not Suricata for this?

Suricata is excellent for IP traffic, but 802.11 management-frame detection is
not its core strength. A common failure mode is pointing Suricata at the wrong
interface, appending hand-written JSON to its live `eve.json`, and never
producing a deauth alert. This project keeps the 802.11 sensor separate and
uses a detector built for management frames. If you want IP-level alerts too,
run Suricata in a separate instance with its own output directory.

## Troubleshooting

Run:

```bash
sudo wyrm doctor
sudo wyrm status
journalctl -u wyrm-capture -u wyrm-detector -n 50 --no-pager
```

Common causes:

| Symptom | Cause | Fix |
|---|---|---|
| `interface is not in monitor mode` | adapter reset or NM grabbed it | `sudo wyrm ensure-monitor`; keep it unmanaged |
| `no pcap files in spool` | capture service failed | `systemctl status wyrm-capture` |
| `alerts: no alert file yet` | no traffic or no findings | run `wyrm test` |
| `capture is empty` | wrong channel/interface | check `iw dev <if> info` |
| adapter disappears | USB power saving | use a powered hub / disable USB autosuspend |

## Development

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[test]'
.venv/bin/pytest -q
```

Tests use synthetic Scapy frames only; no hardware or root required.

## Legal and ethical use

This tool is for monitoring networks you own or are explicitly authorised to
test. Sending deauth frames disrupts service. The live test refuses to run
unless you pass `--i-own-this-ap`. Do not use it to attack networks you do not
control.

## Limitations

- 802.11 management frames only; no IP-level IDS.
- One adapter / one channel at a time unless you add channel hopping.
- No 802.11w/PMF bypass or decryption.
- Alert quality depends on thresholds and your environment; tune them.
- The live test requires `aireplay-ng` and root.
- No built-in webhook/SIEM forwarding or web UI yet; alerts are JSONL.

## Roadmap

- channel hopping / multi-adapter support
- EVE-compatible output and optional EveBox dashboard
- webhook / syslog / Elastic forwarding
- richer detection: PMF/802.11w, rogue-AP allowlists by SSID, association floods
- packaged `.deb` / container image for the parser

## License

MIT. See [LICENSE](LICENSE).
