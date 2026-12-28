# Wyrmwood reference

Long-form reference moved out of the project README: commands, configuration, VPN/honeypot/canary details, integrations and troubleshooting. The short README.md is the front page.

[![CI](https://github.com/TheVoidThatConsumes/wyrmwood/actions/workflows/ci.yml/badge.svg)](https://github.com/TheVoidThatConsumes/wyrmwood/actions)

**A small, installable 802.11 intrusion detection sensor.** The full sensor
runs on Linux by putting one or more wireless adapters into monitor mode to
capture raw radiotap/802.11 frames and detects deauthentication,
disassociation, association, authentication, probe and beacon-flood activity
with a sliding-window detector. macOS and Windows get the scan-only base mode.

It can hop channels, supervise multiple adapters, and forward alerts to JSONL,
EVE, webhook, syslog, Elastic, or the **Oculi** SIEM. Designed for people who want a working wireless IDS in minutes, not
a pile of hand-edited systemd units.

## What it detects

| Alert | Meaning | Default trigger |
|---|---|---|
| `DEAUTH_FLOOD` | Many deauth frames from one source/BSSID | 10 in 10s |
| `DISASSOC_FLOOD` | Many disassociation frames from one source/BSSID | 10 in 10s |
| `ASSOC_FLOOD` | Many association/reassociation requests | 20 in 10s |
| `AUTH_FLOOD` | Many authentication frames | 20 in 10s |
| `PROBE_FLOOD` | Many probe requests | 50 in 10s |
| `BEACON_FLOOD` | Many unique SSIDs from one source | 50 in 10s |
| `ROGUE_AP` | Beacon from a BSSID outside the allowlist | on when `rogue_ap_allowlist` is populated |
| `EVIL_TWIN` | Your SSID from a BSSID outside the allowlist | on when `rogue_ssid_allowlist` is populated; lookalike SSIDs matched within `evil_twin_lookalike_distance` (default 1); a BSSID within `evil_twin_adjacent_octet_span` (default 4) of an allowlisted one on the same NIC is treated as the router's other band |
| `KARMA_ACTIVITY` | Probe response for an SSID the BSSID never beaconed | optional (`detect_karma`) |
| `PMF_DOWNGRADE` | BSSID beaconed MFPC and later dropped it | optional (`detect_pmf_downgrade`) |
| `MULTICHANNEL_BSSID` | Same BSSID on multiple channels in one window | optional (`detect_multichannel`) |
| `MALFORMED_IE` | SSID element longer than 32 octets | optional (`detect_malformed_ie`) |
| `WEIRD` | Structured IE anomalies: truncated/oversized elements, malformed RSN/WPS | optional (`detect_weird`) |
| `WPS_BRUTE` | WPS-IE authentication/association/probe storm from one source | optional (`detect_wps`, `wps_threshold`) |
| `SECURITY_CHANGE` | A known BSSID's RSN element changed (cipher/AKM/PMF/version); evidence lists the changed fields | always on |
| `CHANNEL_SWITCH_ANNOUNCEMENT` | Beacon carries a CSA element | optional (`detect_csa`) |
| `MAC_ROTATION` | Many MACs share one multi-SSID probe fingerprint | optional (`detect_mac_rotation`, `mac_rotation_threshold`) |
| `FINGERPRINT_CHANGE` | BSSID's beacon IE fingerprint changed | optional (`detect_fingerprint_change`) |
| `SIGNAL_DEVIATION` | Beacon power deviates sharply from the BSSID baseline | optional (`detect_signal_deviation`, `signal_deviation_db`) |
| `BEACON_RATE_ANOMALY` | Beacon rate far above the BSSID's own time-of-day baseline | optional (`detect_behavioral_baselines`) |
| `DEAUTH_RATE_ANOMALY` | Deauth/disassoc rate far above the BSSID's baseline | optional (`detect_behavioral_baselines`) |
| `PROBE_BEHAVIOR_ANOMALY` | Probe volume far above the source's baseline | optional (`detect_behavioral_baselines`) |
| `CLIENT_CHURN_ANOMALY` | Client churn far above the BSSID's baseline | optional (`detect_behavioral_baselines`) |
| `SECURITY_DOWNGRADE` | BSSID dropped its RSN element (WPA→open) | optional (`detect_security_downgrade`) |
| `VENDOR_MISMATCH` | Allowlisted SSID from a BSSID whose OUI vendor is not allowlisted | optional (`detect_vendor_mismatch`, `allowed_vendors`) |
| `CLIENT_KICK_LOOP` | Client repeatedly associates and is deauthed/disassociated | optional (`detect_kick_loop`, `kick_loop_threshold`) |
| `FORGED_DEAUTH` | Deauth sent by the BSSID whose 802.11 sequence number is behind the AP's own recent counter | optional (`detect_forged_deauth`) |
| `RF_DOS` | RTS/CTS flood or forged long NAV duration in control frames | optional (`detect_rf_dos`, `rf_dos_threshold`, `nav_duration_threshold`, `nav_abuse_threshold`) |
| `DEAUTH_UNPROTECTED` / `DISASSOC_UNPROTECTED` | Unprotected management frame when PMF is required | optional (`require_pmf`) |
| `DEAUTH` / `DISASSOC` | Single-frame visibility | optional (`emit_single`) |

Deauth and disassoc management frames are unencrypted by design, so the sensor
does **not** need your Wi-Fi password.

`ROGUE_AP` and `EVIL_TWIN` are enabled by default but stay inert until the
BSSID/SSID allowlists are populated — an empty allowlist never fires. Rogue
beacons are aggregated into one alert per channel per window, with a summary
of distinct BSSIDs in the evidence. `SECURITY_CHANGE` is always on and lists
the changed RSN fields (`group_cipher`, `pairwise_ciphers`, `akm_suites`,
`mfpc`, `mfpr`, `version`). The opt-in detections (`detect_karma`,
`detect_multichannel`, `detect_pmf_downgrade`, `detect_malformed_ie`,
`detect_weird`) are off by default. Caveats: KARMA can false-positive on
hidden-SSID networks (they answer directed probes without beaconing);
multichannel detection can false-positive on hopping captures when frames
arrive mid-retune; PMF downgrade only compares RSN-present beacons (MFPC=1 →
MFPC=0), not a drop to an open network. The M8 roadmap detections
(`detect_wps`, `detect_csa`, `detect_mac_rotation`, `detect_forged_deauth`)
are likewise off by default: CSA is noisy on DFS channels (radar-driven channel switches are
legitimate), and MAC rotation groups sources by *multi-SSID* probe
fingerprints (two or more SSIDs in one probe request is itself anomalous) to
avoid flagging everyone who probes the same popular SSID. The layer-4
detections (`detect_fingerprint_change`, `detect_signal_deviation`,
`detect_security_downgrade`) compare against the persistent device store:
a fingerprint change usually means AP replacement or an evil twin, a signal
deviation means a same-BSSID beacon from a different location/power (hopping
captures can misattribute mid-retune frames), and a security downgrade means
a WPA BSSID started beaconing open. Flood detection keys on the BSSID in
addition to the source for deauth, disassoc, auth, assoc and probe frames, so
floods with randomised or spoofed source MACs still alert.

Per-entity throttle buckets (Kismet-style rate/burst limits, e.g.
`DEAUTH_FLOOD` burst 2 per processed pcap) cap the production pipeline;
throttled alerts are counted in the watchdog status but are not written to
`alerts.jsonl`. `wyrm detect` stays unfiltered for forensics. The watchdog also maintains a bounded
device-timeline store (`/var/lib/wyrm/state/devices.json`, 0600): per-BSSID
SSIDs, channels and PMF state, pruned by retention and exposed in the health
heartbeat as `devices_tracked`. Vendor names use the packaged IEEE OUI table
when `ieee-data` is installed; set `detection.oui_file` to override it.

## Quick start

Five-minute path on a Linux sensor with a dedicated monitor adapter:

```bash
sudo wyrm install          # fresh host: guided install and first run
sudo wyrm update           # existing install: newest signed release
sudo wyrm doctor           # what works, what doesn't
sudo wyrm status
sudo wyrm control          # optional console pairing
sudo wyrm vpn android tablet   # optional Android IKEv2 sheet
sudo wyrm vpn ios tablet       # optional Apple IKEv2 profile
```

If `wyrm` is not installed yet, install the signed `.deb`, or from a release
checkout run the installer once:

```bash
sudo bash packaging/install.sh   # add --interface wlan1 --channel 6 if needed
```

`deploy-host.sh` (and `sudo ./upgrade`, which execs it) upgrades an existing
install; it refuses when `/opt/wyrm` is absent. Once `wyrm` exists,
`wyrm update` is the path.

`wyrm install` discovers the adapter and config, starts the `wyrmd`
supervisor, and can wire a local or remote SIEM in one step. The control API
is loopback-only unless a bearer token is configured. Nothing in the default
path needs the internet.

Requirements:

- Python 3.11 or newer (3.10 is end-of-life and not supported)
- Linux with systemd
- a wireless adapter that supports monitor mode (e.g. AR9271, Atheros,
  MediaTek; check with `iw phy`)
- root for install and monitor-mode changes

```bash
git clone https://github.com/TheVoidThatConsumes/wyrmwood.git
cd wyrmwood
```

### Updating an existing install

```bash
sudo wyrm update      # find, verify and install the newest signed release
wyrm update --check   # check only; no root, no install
```

The Ed25519 release key is pinned at install time under `/etc/wyrm/`; the
update command discovers the signed tarball, verifies the manifest and tarball
hash, and installs it. No paths, key flags or version arguments are required.
The bundled offline wheelhouse covers CPython 3.11-3.14 on x86_64
manylinux and is verified by installing from it on each interpreter. Other
architectures need their own wheel set built with
`scripts/build-wheelhouse.sh` for that target.

An offline USB release is discovered automatically; `--release <path>` is an
advanced override. The update helper ships inside the release tarball.

Operator verification, bootstrap and rollback details are in
[RELEASING.md](RELEASING.md). **Upgrading from 0.2.x:** run the bootstrap once:

```bash
sudo bash packaging/deploy-host.sh
```

It discovers the newest signed release in `dist/`, the update directory or a
mounted USB, verifies it with the pinned/repo key, and installs it. No flags or
paths to type. After that, `wyrm update` is the normal path.

### Package install (Debian/Kali/Ubuntu)

```bash
sudo apt install ./wyrmwood_<version>_all.deb   # from dist/ or the release USB
```

The `.deb` postinst runs the same installer and refuses to put the default
uplink into monitor mode. Use a dedicated monitor adapter (`wlan1`).

### Source checkout install

```bash
# One command: installs, wires the Oculi sink and sensor identity, starts the
# supervisor. Omit the --oculi-* flags to wire Oculi later with
# `wyrm config oculi`.
sudo bash packaging/install.sh --interface wlan1 --channel 6 \
  --oculi-url https://oculi.example:8443 --oculi-token-stdin \
  --sensor-id sensor-wifi-01
# paste the Oculi token at the prompt; it never enters argv or history
```

If `sudo` says `command not found`, your checkout lost the executable bit;
`sudo bash packaging/install.sh ...` works regardless.

If `wlan1` is your only/default connection, the installer refuses because
monitor mode will disconnect it. Use a second adapter, or pass
`--allow-default-interface` if you accept the disconnect.

The installer creates a `wyrm` service user, installs dependencies into
`/opt/wyrm/venv`, writes `/etc/wyrm/config.json`, installs systemd units, and
starts the **wyrmd supervisor** (capture, detector, outbox and health as one
supervised service). Pass `--component-units` to opt into the split
capture/detector/outbox/health component mode for debugging: the installer
creates `/etc/wyrm/component-mode`, disables `wyrmd`, and enables the
individual units. Those units carry `ConditionPathExists=/etc/wyrm/component-mode`
and `Conflicts=wyrmd.service`, so without the marker they stay inert and they
can never run beside the supervisor. The Oculi control plane
(`wyrm-control.service` plus the root `wyrm-enforcer.service`) is independent
of the split and keeps running in either mode once `control.enabled` is set.
Pass `--with-live-test` to also install aircrack-ng for the own-AP live test.

Check it:

```bash
sudo wyrm doctor
sudo wyrm status
```

### Docker (optional)

```bash
docker compose up --build
```

The compose file runs `capture` with host networking and only `NET_ADMIN` +
`NET_RAW` (needed for monitor mode and raw capture) with everything else
dropped (`cap_drop: [ALL]`, `no-new-privileges`); `detector` and `outbox` run
as the non-root `wyrm` user (uid 10001) with **no** capabilities and a
read-only root filesystem. Edit `packaging/config.example.json` first; the
example uses `wlan1` and `/var/lib/wyrm`. If your adapter needs USB
passthrough, add a `devices:` entry.

## Platforms

- **Linux x86_64** — full sensor: monitor-mode capture and all frame-level
  detections (the live-validated reference).
- **Linux ARM64 (SBC/mini PC)** — supported target for the home-server role:
  the bundled wheelhouse resolves and installs on CPython 3.11-3.14, but there
  is no live capture soak on ARM yet. Raspberry Pi 5 / N100-class hardware.
- **Windows** — base scan mode: AP inventory, rogue AP/evil-twin checks, alerts,
  reports, and Oculi delivery. Full monitor mode is adapter/driver-dependent
  and requires Npcap with raw 802.11 support, `tshark`, and a tested adapter.
- **macOS** — base scan mode on the built-in Wi-Fi. Full monitor mode requires a
  tested USB adapter with a BPF monitor driver; Apple Silicon built-in Wi-Fi is
  scan-only. Base mode is the supported cross-platform path in this release.

`wyrm capabilities` reports the active tier, adapter, capture backend, and the
exact missing piece.

### Hardware compatibility

Live validation is per adapter and per operating system; absence from this
table means "not validated", not "supported".

| Adapter / driver | Band | Monitor capture | Status |
|---|---|---|---|
| AR9271 (`ath9k_htc`) | 2.4 GHz | yes | **live-validated** on the reference sensor |
| MediaTek mt7612u / mt7610u (`mt76`) | 2.4/5 GHz | yes | supported in code; **not** live-validated |
| Realtek rtw88 / 8812au | 2.4/5 GHz | driver-dependent | supported in code; **not** live-validated |
| Built-in laptop/PC Wi-Fi | varies | often no | scan-only unless the driver allows monitor mode |
| Linux ARM64 SBC (built-in or USB adapter) | 2.4/5 GHz | driver-dependent | target supported; **not** live-validated yet |
| macOS built-in Wi-Fi | 2.4/5 GHz | no | scan-only (base mode) |
| Windows Wi-Fi + Npcap | varies | adapter-dependent | scan-only unless Npcap exposes raw 802.11 |

Use one adapter for the uplink and a separate one for monitor capture; the
installer refuses to take your only connection into monitor mode. `wyrm scan` gives the cross-platform base check;
`wyrm scan --loop --interval 60` runs it continuously. Each scan cycle queues a
`wyrm-health` heartbeat, so a failed scan or a host with no APs is visible in
Oculi instead of looking like silence; `--loop` keeps retrying after a scan
error rather than exiting into a service restart loop.

Install the scan loop as a per-user service:

- **macOS:** `packaging/macos/install-scan-agent.sh` resolves the actual
  Homebrew/Intel `wyrm` path, creates `~/Library/Logs/Wyrm`, and loads the
  `com.wyrm.scan` LaunchAgent. It runs as the logged-in user, matching the CLI
  config/data paths.
- **Windows:** install WinSW, put `packaging/windows/wyrm-scan-service.xml`
  next to `wyrm.exe` in the Python `Scripts` directory, then `winsw install`
  and `winsw start`. The service and CLI must share `WYRM_HOME`; the template
  sets `C:\ProgramData\Wyrm`, so run the CLI with
  `set WYRM_HOME=C:\ProgramData\Wyrm` when inspecting the same state.

## Prove it works

### On a pcap (no hardware, no risk)

```bash
wyrm test --pcap tests/fixtures/deauth-flood.pcap
```

### Against your own AP

Only do this on an AP you own or have written permission to test. A deauth
frame will briefly disconnect clients.

```bash
# BSSID is the AP's MAC, not its SSID. Get it from the connected interface:
iw dev wlan0 link | awk '/Connected to/ {print $3}'
sudo wyrm test --bssid <YOUR-AP-BSSID> --i-own-this-ap
```

The command starts a short capture, sends one deauth frame with `aireplay-ng`,
runs the detector over the capture, and prints PASS/FAIL with the evidence path.
`--bssid` is a MAC address such as `AA:BB:CC:DD:EE:FF`; passing an SSID such as
`the-site-SSID` is rejected/never matches.

## CLI

```text
wyrm init            write a config file
wyrm install         one-command install + first-run wizard
wyrm doctor          check interface, monitor mode, services, capture, alerts
wyrm ensure-monitor  put the interface into monitor mode
wyrm capture         supervise tcpdump on one or more interfaces
wyrm watchdog        process new pcaps and write alerts
wyrm detect PCAP     run the detector on an existing pcap
                     (--learn-aps [--write] trains the allowlists from it)
wyrm audit           Gossamer finding envelope (--json, --pcap, --since)
wyrm alerts          query the alert log (--since 24h --type DEAUTH_FLOOD)
wyrm report          Markdown/CSV report (--since 24h --redact-macs)
wyrm status          interface, services, spool, alerts
wyrm capabilities    report platform tier, adapter and missing piece
wyrm test            pcap test or live own-AP deauth test
wyrm retention       delete old pcaps/alerts
wyrm vpn             unified bidirectional VPN: default up provisions WARP
                    upstream + device-facing WireGuard/IKEv2 + phone peer/QR,
                    down tears both down; advanced uplink controls under
                    `vpn uplink ...` (import/up/apply/down/verify/reconcile/
                    status/list/use/rm/warp), plus watch/QR/IKEv2 profiles
wyrm honeypot        opt-in passive SSH/generic TCP listeners
wyrm nids            ingest Suricata/Zeek logs as outbox producers (opt-in)
wyrm config-migrate  migrate config schema (--check, --rollback)
wyrm location        multi-sensor trilateration (export/solve)
wyrm devices         inspect the device-timeline store
wyrm mirror          AP mirror-port / SPAN capture (status/capture/check)
wyrm scan            cross-platform base scan (--json / --loop)
wyrm health          inspect or emit a wyrm-health heartbeat
wyrm outbox          outbox status and replay
wyrm replay          replay retained pcaps through the detector
wyrm config          get/set validated config values
wyrm fleet           fleet config-agent (opt-in)
wyrm control         enable the local control API and pair Oculi
wyrm enforcer        verify the HMAC-chained enforcement audit
wyrm tpm             opt-in TPM 2.0 sealing of the audit key (best-effort)
wyrm update          find, verify and install the newest signed release
wyrm start|stop|restart
```

Examples:

```bash
wyrm alerts --since 1h --severity high
wyrm report --since 24h --format markdown > report.md
wyrm report --since 7d --format csv --redact-macs > report.csv
wyrm detect /var/lib/wyrm/spool/live-20261202-140000.pcap --json
```

## Local control API and Oculi pairing

The control API is off by default. Pair it with a local Oculi in one action:

```bash
sudo wyrm control
```

This generates a random bearer token without printing it, uses the loopback
control port `6666` by default (falling back to a free port if `6666` is
taken), writes Oculi's `wyrm` block and a `0600` token file, and enables/starts
`wyrm-enforcer.service` and `wyrm-control.service` (it does not restart
`wyrmd`). Oculi keeps its own listen ports; Wyrmwood only adds the loopback
control endpoint. Restart Oculi once to load the token; the command reports
that as the remaining action.

The optional OpenWrt router enforcer is paired the same way:

```bash
wyrm router pair                      # discovers the default gateway
wyrm router pair --host root@192.168.1.1
wyrm router status                         # capabilities and lockout guard
```

`router pair` reads the bearer token and the router CA over SSH, writes both
into Oculi's configuration (token file `0600`), and verifies the capabilities
endpoint with the pinned CA. The token is never printed.

For a non-Oculi integration, `control.enabled=true` runs the authenticated
HTTP API in `wyrm-control.service` (unprivileged `wyrm` user, primary group
`wyrm-control`, supplementary group `wyrm`). The root `wyrm-enforcer.service`
accepts actions only from a peer with that uid and gid (`SO_PEERCRED` check,
fail closed), so the UI holds no root. It binds loopback by default; a private
LAN address is allowed only with a bearer token. There is no public ingress,
relay or cloud dependency. The token is write-only and redacted from
`wyrm config show`; every request needs `Authorization: Bearer <token>`.

Each IKEv2 PSK profile gets its own identity and secret. A root timer syncs
the identities into strongSwan; revoking or rotating a profile removes/rotates
that identity and terminates its SA. The server-side PSK map lives at
`/var/lib/wyrm/state/ikev2-peers.json` (0600) and is not delivered to Oculi.

Profile endpoints:

- `POST /api/v1/vpn/profiles` — issue a one-time profile (metadata returned).
  `rotate_secret` defaults to false: an Android sheet reuses the existing
  identity secret; set it true to rotate deliberately.
- `GET /api/v1/vpn/profiles` — list metadata; no secrets.
- `GET /api/v1/vpn/profiles/{id}/artifact` — one-time artifact download; then
  `410` and the server copy is deleted.
- `POST /api/v1/vpn/profiles/{id}/rotate` — revoke the old profile and issue a
  new artifact. The response carries `rotated_from` (old id) and `rotated_to`
  (new id); the old profile's metadata records `rotated_to`.
- `DELETE /api/v1/vpn/profiles/{id}` — revoke.
- `POST /api/v1/vpn/verify` — live VPN liveness, metadata only:
  `state`, `live_state`, `provider`, `peer_count`, `connected_peer_count`,
  `sa_count`, `checked_at`, `error`. Served from a root-run
  `wyrm-vpn-verify.timer` snapshot because the control API runs as `wyrm`;
  missing/stale verification is `501`/`unknown`, never green.
- `GET /api/v1/health`, `GET /api/v1/version` — status.

Metadata carries `id`, `name`, `kind`, `endpoint`, an opaque non-secret
revision, timestamps and revocation state. It never carries a PSK, private key
or artifact bytes. The artifact is the only secret carrier; Oculi/Gossamer must
stream it once and never persist or log it.

## Fleet config-agent (optional)

Oculi owns fleet state. Wyrm ships only the config-agent: it polls a signed
config envelope, verifies Ed25519, caches the last-good copy, and runs offline.
It is off by default.

```json
"fleet": {
  "enabled": true,
  "manager_url": "http://oculi.lan:8443",
  "sensor_id": "sensor-wifi-01",
  "token_file": "/etc/wyrm/fleet-token",
  "public_key_file": "/etc/wyrm/fleet-ed25519.pub",
  "interval_seconds": 60,
  "timeout_seconds": 10,
  "ca_file": "/etc/oculi/ca.crt",
  "verify_tls": true
}
```

Envelope contract (`GET /api/v1/fleet/sensors/<id>/config`):

```json
{
  "sensor_id": "sensor-wifi-01",
  "revision": "sha256 of canonical config",
  "config": {"beacon_threshold": 50},
  "issued_at": "2026-12-07T12:00:00Z",
  "expires_at": "2026-12-07T13:00:00Z",
  "algorithm": "ed25519",
  "signature": "base64 Ed25519 over canonical {sensor_id,revision,config,issued_at,expires_at}"
}
```

The agent rejects a bad signature, a revision mismatch, an expired envelope or
a sensor-id mismatch. It writes `state_dir/fleet-config.json` and
`state_dir/fleet-status.json` (0600), never the token or signature. If Oculi is
unreachable, the last-good config stays cached; `wyrm fleet status`,
`wyrm doctor`, and the health heartbeat report stale/error state.

```bash
sudo wyrm fleet sync     # one fetch/verify/cache
wyrm fleet status        # non-secret cache/status JSON
```

`wyrmd` starts the agent when `fleet.enabled=true`. No public ingress and no
credential material in health, status or logs.

## How it works

```text
adapter(s) in monitor mode (optional channel hopping)
        │
        ▼
tcpdump -y IEEE802_11_RADIO  →  rotating pcap spool
        │
        ▼
radiotap/802.11 parser  →  sliding-window detector  →  alerts.jsonl
        │
        ├── wyrm alerts / report
        └── EVE / webhook / syslog / Elastic / Oculi
```

- **Capture** runs as the `wyrm` user with `CAP_NET_RAW` + `CAP_NET_ADMIN`.
  It supervises one `tcpdump` per configured interface, rotates a new pcap every
  5 minutes, and can hop channels (one channel at a time per adapter).
- **Detector** watches the spool, skips the file currently being written, parses
  completed pcaps, and appends JSONL alerts.
- **Sinks** fan out the same alerts to EVE, webhook, syslog, Elastic or Oculi.
  A broken sink never drops the local alert.
- **Monitor watchdog** re-applies monitor mode every 30 seconds, because USB
  adapters and NetworkManager love to reset it.
- **Retention** deletes pcaps after 7 days and alerts after 30 days by default.

## Config

`/etc/wyrm/config.json`:

```json
{
  "schema_version": 2,
  "interface": "wlan1",
  "channel": 6,
  "spool_dir": "/var/lib/wyrm/spool",
  "alert_file": "/var/lib/wyrm/alerts/alerts.jsonl",
  "state_dir": "/var/lib/wyrm/state",
  "log_dir": "/var/log/wyrm",
  "capture": {
    "rotate_seconds": 300,
    "snaplen": 0,
    "settle_seconds": 8,
    "interfaces": [],
    "hop_channels": [],
    "hop_seconds": 5,
    "channel_plans": {},
    "follow_uplink": false,
    "buffer_kib": 131072
  },
  "detection": {
    "window_seconds": 10,
    "deauth_threshold": 10,
    "disassoc_threshold": 10,
    "assoc_threshold": 20,
    "auth_threshold": 20,
    "probe_threshold": 50,
    "beacon_threshold": 50,
    "emit_single": false,
    "require_pmf": false,
    "rogue_ap_allowlist": [],
    "detect_rogue_ap": true,
    "rogue_ssid_allowlist": [],
    "detect_evil_twin": true,
    "evil_twin_lookalike_distance": 1,
    "evil_twin_adjacent_octet_span": 4,
    "detect_karma": false,
    "detect_multichannel": false,
    "detect_pmf_downgrade": false,
    "detect_malformed_ie": false,
    "detect_wps": false,
    "wps_threshold": 10,
    "detect_csa": false,
    "detect_mac_rotation": false,
    "mac_rotation_threshold": 8,
    "detect_fingerprint_change": false,
    "detect_forged_deauth": false,
    "detect_rf_dos": false,
    "rf_dos_threshold": 50,
    "nav_duration_threshold": 10000,
    "nav_abuse_threshold": 5,
    "detect_signal_deviation": false,
    "signal_deviation_db": 20,
    "detect_security_downgrade": false,
    "fingerprint_ie_ids": [
      48,
      50,
      74
    ],
    "detect_vendor_mismatch": false,
    "allowed_vendors": [],
    "oui_file": null,
    "detect_kick_loop": false,
    "kick_loop_threshold": 3,
    "detect_behavioral_baselines": false,
    "baseline_threshold_z": 4.0,
    "baseline_min_observations": 30,
    "baseline_buckets": 6,
    "baseline_max_entries": 50000,
    "cross_radio_dedupe_seconds": 2.0
  },
  "rf": {
    "enabled": false,
    "window_seconds": 60,
    "baseline_windows": 15,
    "min_baseline_frames": 100,
    "visibility_drop_pct": 80,
    "noise_delta_db": 15,
    "congestion_frames": 2000,
    "rate_limit_seconds": 60
  },
  "nids": {
    "enabled": false,
    "suricata_eve_paths": [],
    "zeek_log_dir": "",
    "include_flows": false,
    "max_events_per_pass": 200,
    "offset_file": null
  },
  "retention": {
    "pcap_days": 7,
    "alert_days": 30,
    "outbox_days": 30,
    "dead_letter_days": 90,
    "outbox_max_rows": 100000,
    "outbox_max_pending": 100000,
    "outbox_replay_max_days": 90,
    "watcher_state_days": 30,
    "watcher_state_max_peers": 1000,
    "devices_days": 30,
    "devices_max": 10000,
    "mirror_days": 7,
    "mirror_max_gb": 20
  },
  "outputs": {
    "eve_file": null,
    "webhook_url": null,
    "webhook_timeout": 5.0,
    "syslog_address": null,
    "syslog_port": 514,
    "syslog_protocol": "udp",
    "elastic_url": null,
    "elastic_index": "wyrm-alerts",
    "elastic_api_key": null,
    "oculi_url": null,
    "oculi_token": null,
    "oculi_token_file": null,
    "oculi_source": "wyrm-ids",
    "oculi_verify_tls": true,
    "oculi_ca": null,
    "oculi_ca_sha256": null,
    "oculi_cert": null,
    "oculi_key": null,
    "oculi_host": null,
    "sensor_id": null
  },
  "vpn": {
    "enabled": false,
    "provider": "wireguard",
    "interface": "wg0",
    "listen_port": 42069,
    "address": "10.8.0.1/24",
    "private_key_file": "/etc/wireguard/wg0.key",
    "peer_dir": "/etc/wireguard/peers",
    "public_endpoint": null,
    "endpoint_name": null,
    "android_endpoint": null,
    "endpoint_mode": "lan",
    "suricata_interface": null,
    "nat": false,
    "strongswan": {
      "connection": "wyrm",
      "config_dir": "/etc/swanctl/conf.d",
      "remote_gateway": null,
      "local_ts": [],
      "remote_ts": [],
      "certificate_file": null,
      "ca_file": null,
      "private_key_file": null,
      "psk_file": null,
      "psk_credential": null,
      "ike_proposal": "aes256-sha256-modp2048",
      "esp_proposal": "aes256-sha256-modp2048",
      "eap_username": null,
      "eap_password_file": null,
      "eap_pool": "10.10.0.0/24",
      "xfrm_if_id": null
    }
  },
  "honeypot": {
    "enabled": false,
    "deployment_profile": "host",
    "host_deployment_confirmed": false,
    "allowed_bind_addresses": [],
    "allowed_ports": [],
    "listeners": []
  },
  "location": {
    "p0_dbm": -40,
    "path_loss_n": 2.5,
    "sensors": []
  },
  "mirror": {
    "enabled": false,
    "interface": "",
    "spool_dir": "/var/lib/wyrm/mirror",
    "rotate_seconds": 300,
    "settle_seconds": 8,
    "snaplen": 0
  },
  "control": {
    "enabled": false,
    "bind": "127.0.0.1",
    "port": 6666,
    "token": null
  },
  "fleet": {
    "enabled": false,
    "manager_url": null,
    "sensor_id": null,
    "token": null,
    "token_file": null,
    "public_key": null,
    "public_key_file": null,
    "interval_seconds": 60,
    "timeout_seconds": 10,
    "ca_file": null,
    "verify_tls": true
  }
}

```

Set `capture.interfaces` to e.g. `["wlan1", "wlan2"]` for multiple adapters.
Set `capture.hop_channels` to e.g. `[1, 6, 11]` to hop. Leave both empty for a
single adapter on one channel. Per-adapter plans in `capture.channel_plans`
override the global list; an interface with an explicit empty plan is a
**fixed-channel sentinel** that stays on `channel` while others hop, e.g.
`"channel_plans": {"wlan1": [], "wlan2": [1, 6, 11]}`.

Capture-loss telemetry: every capture run's libpcap counters (packets
captured, dropped by kernel, dropped by interface, restarts) are appended to
`/var/lib/wyrm/state/capture-stats.json` (0600) and surfaced in
`wyrm health status` under `data.health.capture`. The watchdog sidecars also
record per-pcap frame counts, exposed as `frames_processed_1h`. Per-radio
entries (`data.health.capture.radios`: interface, last channel, hop count,
drops, restarts) make multi-adapter coverage measurable, and alerts for frames
heard by more than one radio are deduped across interfaces
(`detection.cross_radio_dedupe_seconds`, default 2 s; 0 disables).

After editing, restart:

```bash
sudo systemctl restart wyrmd.service   # supervisor model (default)
sudo wyrm doctor
```

### Component/debug mode

The split units are a gated debug mode, not a second service model. Each one
has `ConditionPathExists=/etc/wyrm/component-mode` and
`Conflicts=wyrmd.service`, so they stay inert without the marker and cannot
run beside the supervisor. To switch:

```bash
sudo systemctl disable --now wyrmd.service
sudo touch /etc/wyrm/component-mode
sudo systemctl enable --now wyrm-capture.service wyrm-detector.service wyrm-outbox.service
sudo systemctl enable wyrm-health.timer   # timer-driven; starts on the next tick
```

To return to the supervisor:

```bash
sudo systemctl disable --now wyrm-capture.service wyrm-detector.service \
  wyrm-outbox.service wyrm-health.service wyrm-health.timer
sudo rm -f /etc/wyrm/component-mode
sudo systemctl enable --now wyrmd.service
```

The Oculi control plane (`wyrm-enforcer.service` + `wyrm-control.service`) is
independent of this split and keeps running in either mode.

## Retention and rotation

`wyrm-retention.timer` runs daily and applies these limits:

| Setting | Default | Scope |
|---|---:|---|
| `retention.pcap_days` | 7 | pcap/capture files |
| `retention.alert_days` | 30 | local alert JSONL |
| `retention.outbox_days` | 30 | accepted/duplicate terminal rows |
| `retention.dead_letter_days` | 90 | dead/blocked terminal rows |
| `retention.outbox_max_rows` | 100000 | all terminal outbox rows |
| `retention.outbox_max_pending` | 100000 | pending/inflight rows; oldest pending rows beyond this are promoted to dead letters and counted in `dropped_total` |
| `retention.outbox_replay_max_days` | 90 | events older than this are skipped by `wyrm replay`; must stay below the SIEM's event retention or a replay can be re-accepted |
| `retention.watcher_state_days` | 30 | disconnected watcher peers |
| `retention.watcher_state_max_peers` | 1000 | watcher state entries |
| `retention.devices_days` | 30 | device-timeline entries unseen for this long |
| `retention.devices_max` | 10000 | device-timeline store size cap |
| `retention.mirror_days` | 7 | AP mirror-port / SPAN pcaps |
| `retention.mirror_max_gb` | 20 | Size cap for mirror pcaps, applied after age pruning |

Pending/inflight outbox rows are never pruned by age, but a stuck sink can
never fill the disk: the pending cap promotes the oldest pending rows to dead
letters, `dropped_total` counts them, and the health heartbeat exposes
`outbox_pending`, `outbox_oldest_age_s`, `dropped_total`, and `rate_limited`
so the backlog is visible in the SIEM rather than silently dropped. The
outbox uses SQLite WAL and is group-writable (`0660` for the `wyrm` worker);
watcher state is atomically replaced with mode `0600`. Daily retention
checkpoints and best-effort `VACUUM`s the outbox, and prunes watcher state by
age/count.

Service logs go to journald. The optional file log directory
`/var/log/wyrm/*.log` is rotated by `/etc/logrotate.d/wyrm` (daily, 10 MiB,
7 rotations, `0640 wyrm:wyrm`). Run `sudo wyrm retention` to apply the caps
manually.

## Active response (opt-in IPS slice)

`wyrm respond` turns qualifying alerts into host blocks. It is **off and
dry-run by default**, and it is not a wireless jammer: an nftables block only
works where the traffic actually crosses this host (gateway, bridge or VPN
concentrator). `wyrm respond` itself has no over-the-air containment.

Separately, Oculi can drive enforcement endpoints over a typed action
contract: the local root `wyrm-enforcer.service` (called only by the
unprivileged `wyrm-control.service` over a peer-credential-gated Unix socket)
and the optional OpenWrt router agent (`wyrm-router`, see
`packaging/openwrt/wyrm-router/`), which performs nftables block/unblock and
router-side hostapd deauth with a lockout guard. Oculi owns the approval UI;
the enforcers never run in the UI.

```bash
sudo wyrm respond --since 1h            # dry-run: decide and audit only
sudo wyrm respond --since 1h --apply    # requires response.enabled=true
```

| Setting | Default | Meaning |
|---|---:|---|
| `response.enabled` | false | master switch; `--apply` refuses while false |
| `response.dry_run` | true | decide and audit without touching nftables |
| `response.min_severity` | high | lowest alert severity that may trigger |
| `response.alert_types` | DEAUTH_FLOOD, EVIL_TWIN, ROGUE_AP | eligible detections |
| `response.allowlist` | [] | MACs that are never blocked |
| `response.max_actions_per_minute` | 3 | per-target rate limit |
| `response.block_seconds` | 3600 | nftables element timeout |

Every decision, including refusals, is appended to
`/var/lib/wyrm/state/response-audit.jsonl` (0600); recent actions are kept in
`response-state.json` (0600) so the rate limit survives restarts.

## Enforcement audit chain & TPM sealing (opt-in)

Every enforcement action (block, rate-limit, deauth) is appended to an
HMAC-SHA256 hash chain in `/var/lib/wyrm/state/enforcer-audit.jsonl`. Each row
carries the prior row's hash, so altering or inserting a past record breaks
every later hash. The key lives at `/etc/wyrm/enforcer-audit.key` (0600, root).
Verify the chain with:

```bash
sudo wyrm enforcer verify           # auto-picks the key: runtime-unsealed → file
```

On a host with a TPM 2.0 (and `tpm2-tools`), the key can be *sealed* so its
plaintext never rests on disk — a stolen disk image or a post-compromise disk
read can no longer recover it to forge the chain:

```bash
sudo wyrm tpm status                # report TPM + tpm2-tools availability
sudo wyrm tpm seal-audit-key        # seal the key, then delete the plaintext
sudo wyrm tpm self-test             # seal→unseal→compare (safe inside the sandbox)
```

This is best-effort and opt-in: on a TPM-less host the sensor keeps the
plaintext key and runs unchanged. At service start the enforcer unseals via
`wyrm tpm unseal-audit-key` into `/run/wyrm-enforcer/`, and it **refuses to
re-key an anchored chain** if the unseal fails — a failed unseal is loud, not
a silent chain reset.

## Upgrade, rollback, and uninstall

```bash
sudo wyrm config-migrate --check   # report whether the config needs migration
sudo wyrm config-migrate     # normalize schema, timestamped backup first
sudo wyrm config-migrate --rollback /etc/wyrm/config.json.bak-YYYYmmddTHHMMSSZ
```

`upgrade` preserves the existing config mode and owner, validates before
writing, and is idempotent. The installer runs the same migration. For code and
unit upgrades, rerun `packaging/install.sh`; it preserves config/data and
installs the hardened units. For a `.deb` install, upgrade by installing the
new package: `sudo apt install ./wyrmwood_<version>_all.deb`.

Uninstall keeps config, state, and WireGuard keys by default:

```bash
sudo bash packaging/uninstall.sh          # remove services, keep data
sudo bash packaging/uninstall.sh --purge  # also remove config/state
```

`--purge` intentionally leaves `/etc/wireguard` alone; delete VPN keys
separately only if you are sure they are no longer needed.

All long-running Wyrm units use `NoNewPrivileges=yes`, `PrivateTmp=yes`,
`ProtectSystem=strict`, `ProtectHome=yes`, `UMask=0077`, and explicit
`ReadWritePaths` limited to the spool/alert/state directories they need; the
bundled Suricata units manage their own output directory.

## Integrations: Oculi and Gossamer Web

**Short answer:** Wyrm can feed **Oculi** over its HTTP `/ingest` API. Oculi
serves **Gossamer Web**, so Wyrm alerts appear in Gossamer Web's SIEM tab with
no direct dependency on Gossamer Web.

```text
Wyrm ──POST /ingest──▶ Oculi ──/api/search + /stream──▶ Gossamer Web (SIEM)
  │                       │
  └── local JSONL/EVE     └── SQLite
```

- **Oculi:** optional soft dependency. No Python import; just HTTP. If Oculi
  is down, local alerts still work.
- **Device inventory:** when Oculi is configured, changed Wi-Fi observations
  are also sent as `source: wyrm-devices`, `event_type: inventory` events (one
  per identified device, including APs and clients). The event carries
  `entities.mac` and, for APs, `entities.bssid`, so Oculi can pivot from a
  wireless alert to the observed device timeline. Privacy-randomized (locally
  administered) MACs stay in the local device store and never reach the SIEM
  per-MAC; the health heartbeat exposes only aggregate counts
  (`data.health.devices`: tracked/identified/randomized). Identified devices
  refresh their enrichment snapshot at most every 6 hours, while material
  changes (including vendor enrichment) ship immediately. Inventory events are
  sent only on change or refresh, not as a periodic flood.
- **Gossamer Web:** not an API. It is the dashboard asset package Oculi
  serves. Wyrm should not talk to it directly.
- **Reference UI decision (confirmed by the Oculi maintainers):** Oculi /
  Gossamer Web is the designated UI for Wyrmwood. Wyrmwood stays
  headless/CLI and ships no web UI; alerts appear in Gossamer Web's SIEM tab
  as `event_type: alert`, `source: wyrm-ids`, and Oculi also renders
  `wyrm-vpn`, `wyrm-honeypot`, `wyrm-rf` alerts, `wyrm-health` source
  status, and `wyrm-devices` inventory. Legacy `source: wyrm` remains
  accepted during the migration window.
- **Gossamer Supply Chain tab:** wrong layer. It reads gossamer-suite
  findings from repository scanners; Wyrm is a host sensor, not a repo
  scanner. The suite registry marks Wyrm `repo_audit=False`, so
  `gossamer audit` does not aggregate it, while `gossamer wyrm ...`
  passthrough remains. Wyrm's own `wyrm audit` emits the same finding
  envelope for sensor output (see below); alerts belong in the SIEM tab as
  `event_type: alert`, `source: wyrm-ids`. Legacy `source: wyrm` remains
  accepted during the migration window.

Setup, token creation, and mTLS are driven by `wyrm config oculi`; pass the
bearer token with `--token-file` or `--token-stdin` so it never appears in
process listings. `wyrm doctor` also probes the Oculi TLS channel for
X25519MLKEM768 and warns when the link negotiates classical key exchange.

Other sinks: EVE/EveBox (`eve_file`), webhook, syslog, and Elastic. All are
optional and isolated from the local JSONL write.

### Suite audit adapter (`wyrm audit`)

`wyrm audit` adapts sensor output to the Gossamer Suite finding envelope
(`schema/finding-envelope.schema.json` in the suite checkout). It is a
host-sensor adapter, not a repository scanner: it never reads source code, and
the suite excludes it from `gossamer audit` (`repo_audit=False`);
`gossamer wyrm ...` passthrough remains.

```bash
wyrm audit --json                     # live scan, envelope on stdout
wyrm audit --json --pcap capture.pcap  # audit one capture
wyrm audit --json --since 24h          # audit recent alerts
```

Every mode emits one envelope with `tool: "wyrm"`, findings, a summary and
warnings. A pcap that yields no parsable frames (unsupported linktype,
header-only capture, truncated record) or an unreadable config produces a
`coverage-gap` finding with `non_scored: true` - never a clean report.

Exit codes:

| Command | 0 | 1 | 2 |
|---|---|---|---|
| `wyrm audit` | gate clean: no HIGH+ findings and no non-scored coverage gap | a HIGH+ finding or a coverage gap | usage error; a config error without `--json` (with `--json` a config error emits a coverage-gap envelope and exits 1) |
| `wyrm detect PCAP` | at least one alert | no alerts | error, including zero parsable frames |

The conventions differ on purpose: `detect` answers the forensic question
"did anything fire?", while `audit` is a gate. Both print the reason on
stderr.

Throughput is roughly 1.5 MB/s per core on the reference host, so the suite's
300 s per-tool cap covers about 450 MB of capture. Split or trim larger pcaps,
or run `wyrm detect` on them without the suite timeout.

## Network IDS producers (opt-in)

Wyrm can ingest an existing Suricata/Zeek deployment as first-class producers
instead of leaving it as a separate, unmanaged pipeline. **Disabled by
default.**

```bash
sudo wyrm nids enable --suricata-eve /var/log/suricata/eve.json \
  --zeek-log-dir /var/lib/wyrm/nsm
sudo wyrm nids status --json
```

- Suricata eve alerts become `source: wyrm-nids` events; Zeek notices become
  `source: wyrm-nsm`. They flow through the same outbox as every other alert
  (retry, backoff, stable-id dedupe, retention caps).
- Flow/protocol metadata (Suricata `flow`/`dns`/`tls`/`http`, Zeek
  `conn`/`dns`/`http`/`ssl`) is opt-in with `--include-flows`.
- **Metadata only:** payloads, HTTP bodies, headers, and credentials are never
  copied. JA4/JA4S/JA4X/JA4H fingerprints pass through as `data.fingerprint`.
- Per-file offsets are tracked with rotation handling (inode/size reset). A
  failed enqueue replays safely because event ids are stable.
- Zeek must log JSON (`LogAscii::use_json=T`).

Plaintext-chokepoint presets resolve the Suricata EVE path and turn on flow
metadata in one step:

```bash
sudo wyrm nids enable --source vpn     # wg0-eve.json (strongSwan: xfrmi-eve.json)
sudo wyrm nids enable --source mirror  # /var/log/suricata/eve.json
```

`--source vpn` requires an enabled VPN and fills `vpn.suricata_interface` when
unset; `--source mirror` requires `mirror.enabled` with an interface. An
explicit `--suricata-eve PATH` overrides the preset path. While
`nids.enabled` is true, `wyrmd` supervises `wyrm nids run` as a child; restart
`wyrmd.service` after enabling or disabling.

`packaging/deploy-host.sh --with-vpn-suricata` runs `wyrm nids enable --source
vpn` after installing the tunnel units and warns when
`/var/lib/suricata/rules/suricata.rules` is missing (run `sudo suricata-update`);
it does not download rulesets itself.

## WireGuard VPN (opt-in)

WireGuard is **off by default**. With `vpn.enabled=false`, Wyrm does not create
an interface, open a listener, add routes, change the default interface, or
touch NAT, forwarding, firewall, or DNS state.

`vpn.provider` defaults to `wireguard`. `strongswan` validates configuration
and secret-file permissions; explicit `wyrm vpn apply` writes only a
Wyrm-marked `wyrm.conf` under `strongswan.config_dir` and invokes `swanctl`
— it never enables daemons, writes routes/NAT/firewall/DNS, or touches
unrelated charon config.

```bash
sudo wyrm vpn up                   # default: WARP upstream + downstream + phone peer/QR
sudo wyrm vpn up --peer laptop     # override the auto-created peer name
sudo wyrm vpn list
sudo wyrm vpn status
sudo wyrm vpn down                 # tear down downstream + uplink together
```

`wyrm vpn up` is the unified first-run command: it sets `uplink.enabled=true`,
`vpn.enabled=true` and `vpn.nat=true`, provisions Cloudflare WARP when no
uplink profile is selected, creates a `phone` peer only when no active
WireGuard peer exists (strongSwan never creates a WireGuard peer), applies
both directions once through `wyrm-vpn.service` when installed (or directly
otherwise), and prints the peer config/QR. Re-running it is idempotent and
does not register a fresh WARP device. `wyrm vpn apply` applies both enabled
directions; `wyrm vpn down` tears down/stops both. `wyrm vpn status --json`
and `wyrm vpn verify --json` include an `uplink` health field. Advanced
upstream-only lifecycle remains under `wyrm vpn uplink ...`.

For Oculi-managed enrollment, add `--oculi`:

```bash
sudo wyrm vpn up --oculi
```

This brings up the uplink and downstream server with **no local peer/QR**,
pairs the local control API with Oculi (the same token/pairing flow as
`wyrm control`), starts `wyrm-enforcer`/`wyrm-control` plus the verify and
(strongSwan) per-device secrets timers, and tells the operator to issue the
device profile from the **Oculi VPN panel**. On strongSwan, issuing an IKEv2
PSK profile in Oculi creates that device's per-device identity; the root
`wyrm-vpn-secrets` timer syncs it into swanctl, so the client connects to the
ready downlink without any host-side peer command. `--peer`/`--public-key`
are rejected with `--oculi`; optional `--oculi-config PATH` and
`--oculi-token-file PATH` override Oculi's config/token locations. `--json`
reports the pairing and next-step message without printing it.

- Peer private keys are `0600` inside a `0700` directory. They are never
  printed, passed in argv, sent to Oculi, or included in events.
- Each WireGuard peer gets a 256-bit `PresharedKey` by default, embedded in the
  server config and the client config/QR (never printed). It is mixed into the
  tunnel's ChaCha20 key schedule, so recorded traffic stays confidential as
  long as the symmetric key holds — the pre-v2 post-quantum hedge. Opt out per
  peer with `vpn add-peer --no-psk`.
- `apply` uses explicit `ip` and `wg` operations only. It does not use
  `wg-quick` or change routes/DNS. Assigning the interface address creates
  only the kernel's connected-subnet link route. With `vpn.nat=true`, apply
  additionally enables IPv4 forwarding, installs scoped forward accepts and
  TCP MSS clamping, and masquerades the tunnel client subnets.
- `vpn watch` polls `wg show` (or tails strongSwan's log when
  `vpn.provider=strongswan`) only while `vpn.enabled=true` and sends
  connection events through the existing outbox. In service mode it also
  reconciles the enabled outbound uplink each interval.
- **`auth_failure` is not emitted.** WireGuard does not expose failed
  handshakes through `wg` or a kernel log source. Wyrm will not open a listener
  or capture packets to fabricate one.
- The merged `wyrm-vpn.service` (oneshot `vpn apply` / `vpn down`) and
  `wyrm-vpn-watch.service` (handshake watcher plus uplink reconciler) are
  installed disabled; `vpn up` and `deploy-host.sh` enable both when the VPN
  or uplink is enabled. Legacy `wyrm-uplink*` units are stopped and removed
  on upgrade.

### Stable endpoints and network changes

Client profiles use a **stable endpoint name**, not the sensor's current LAN IP.
The default is automatic mDNS: `wyrm.local` for a single sensor, or
`<sensor_id>.local` for a fleet. It is served by the built-in responder; no
router DNS record, Avahi installation, or per-network user step is required.
Set `vpn.endpoint_name` only for an explicit LAN DNS name (or
`vpn.public_endpoint` for a public address). `wyrm vpn qr` and
`wyrm vpn enable-ikev2` **refuse to generate an IP-pinned profile**;
`--endpoint` is an explicit override for a fixed-address deployment.

Android's built-in IKEv2 editor has no profile import and does not resolve
`.local` names. Per-device Android issuance therefore uses
`vpn.android_endpoint`: set it to a literal same-LAN address or a DNS name the
Android resolver can reach. It is a separate, deliberate exception to the
stable-name rule; Apple and WireGuard profiles still use `endpoint_name`. If
unset, the current LAN IPv4 is used for one-time Android sheets only. The
configured address must actually be assigned to the sensor (DHCP reservation
or a secondary interface address); Wyrmwood issues the sheet but does not
change the host's addressing.

`wyrmd` reconciles the IKE/WireGuard firewall **and** ensures the mDNS name on
every uplink change (15 s poll, first tick forced). The responder follows the
current address, so a DHCP or AP change does not strand the VPN or require a
profile reissue. The firewall accepts RFC1918 ranges. `wyrm doctor` reports
`vpn network`, `vpn endpoint`, and `vpn profile` drift, including the mDNS
backend/state.

The earlier manual `nmcli` switch between Anukh'ite and Inceptus is **not a
sensor-side operating step anymore**: the reconciler handles the firewall and
the stable name. The client still must be on the same LAN; mDNS does not
bridge networks. mDNS is a naming/discovery hint only, never an
authentication or authorization factor: IKEv2 PSK identities, WireGuard keys
and the control bearer token remain the trust anchors. The default deployment is **same-LAN and offline-first**:
there is no bundled public relay, no cloud dependency, and no paid ingress.
`vpn.public_endpoint` remains an optional operator-provided deployment, not a
product default; the `relay` mode is reserved and not implemented.

```json
"vpn": {
  "enabled": true,
  "endpoint_name": "wyrm.local",
  "endpoint_mode": "lan"
}
```

The built-in responder needs no extra system package. Avahi or
systemd-resolved are used only if already active; an explicit
`vpn.endpoint_name` (for example `wyrm.lan` with a local DNS zone) bypasses
mDNS.

Rollback:

```bash
sudo systemctl disable --now wyrm-vpn-watch.service wyrm-vpn.service
sudo wyrm vpn down
sudo wyrm config set vpn.enabled false
sudo wyrm config set uplink.enabled false
```

`vpn down` removes only the configured WireGuard interface; it refuses to
delete a non-WireGuard interface.

### IKEv2 phone VPN (opt-in)

```bash
sudo wyrm vpn enable-ikev2 --psk --install
```

One command sets up the built-in phone VPN: strongSwan installed if missing
(`--install`), a fresh PSK generated and stored **sealed at rest**
(`systemd-creds`, TPM2), the service enabled and started. The PSK is never
printed — a one-time `0600` setup file (plus a scannable QR with `--qr`) is
written to a runtime directory so the phone can be enrolled without copying
secrets from the terminal. Delete the setup file once the phone connects.
Re-provisioning with a new PSK requires `--rotate` so you never silently
break enrolled devices.

**The profile uses the automatic LAN name by default.** `wyrm.local`
(or `<sensor_id>.local` for a fleet) is served by the built-in responder;
set `vpn.endpoint_name` only for an explicit DNS name (or
`vpn.public_endpoint` for a public address). `enable-ikev2` refuses to emit a
profile that pins the sensor's current LAN IP. For a fixed-address lab, pass
`--endpoint` as an explicit override. A client profile is only valid while its
endpoint name resolves to the sensor and the client can route to it. The
default deployment is same-LAN; cross-network native VPN is out of scope and
not implemented as a relay.

**Issue a client profile locally — never print the PSK.**

```bash
sudo wyrm vpn profile issue --name tablet --kind ikev2-psk
# prints id, endpoint, revision, expiry and a 0600 one-time artifact path
sudo wyrm vpn profile list
sudo wyrm vpn profile revoke --id <id>
```

`--kind ikev2-psk` writes an Apple IKEv2 `.mobileconfig`
(iOS/iPadOS/macOS); `--kind ikev2-psk-android` writes a plain-text Android
setup sheet; `--kind wireguard` writes a WireGuard config for an existing
peer. Shortcuts: `wyrm vpn ios <name>`, `wyrm vpn android <name>`,
`wyrm vpn wireguard <name>`. The artifact contains the secret and is mode
`0600`; it is never printed, and the metadata carries only the endpoint,
revision and expiry. Apple and WireGuard profiles use automatic mDNS
(`wyrm.local` or `<sensor_id>.local`) or an explicit `vpn.endpoint_name`, and
the command refuses to issue an IP-pinned profile. Android cannot resolve
`.local`, so its sheet uses `vpn.android_endpoint` (literal or resolvable
address; the current LAN IP when unset) and requires the IPsec identifier to
equal the profile name.
Oculi proxies issue/list/rotate/revoke and one-time artifact delivery for
local profiles.

The default IKE/ESP proposal is `aes256-sha256-modp2048` for compatibility
with native phone clients. Set `vpn.strongswan.ike_proposal` /
`esp_proposal` to a stronger group (for example `ecp256` or `modp3072`) when
every client supports it; `--pq` adds the hybrid ML-KEM proposal.

`--username <name>` switches to EAP with a
self-signed server certificate instead of a PSK. `--pq` opts into the
`aes256-sha256-x25519-ke1_mlkem768` hybrid proposal (RFC 9370; strongSwan
>= 6.0.2 with OpenSSL 3.5+). Native iOS/Android IKEv2 clients do not support
it yet, so use it only for capable clients — the default stays classical.

### WiFi-native full L7 (general public): VPN concentrator + Suricata

On a WiFi-only network, the mirror/SPAN path needs cabling. The no-cable
path for full L7 is to make this box the chokepoint: route device traffic
through the opt-in VPN, where it lands **decrypted**, and point a Suricata
instance at the tunnel:

```bash
sudo wyrm vpn up --l7 --peer phone       # enable + peer + apply + units, all in one
sudo bash packaging/deploy-host.sh --with-vpn-suricata   # install + start the wg0 Suricata instance
```

Client setup without typing anything:

```bash
sudo wyrm vpn qr --peer phone            # prints a QR of the full client config
# phone/tablet: WireGuard app -> + -> Scan from QR code  (no certs, no fields)
```

(`vpn qr` embeds the 0600 peer key, the server public key, the configured
stable endpoint and the allowed IPs; `--full-tunnel` switches to
`AllowedIPs = 0.0.0.0/0, ::/0` so dual-stack clients cannot bypass the tunnel
over native IPv6. The server's `vpn.nat` path is IPv4-only, so IPv6 is
deliberately fail-closed (blackholed) in full-tunnel mode rather than routed
around the VPN.
For client-supplied keys it prints the summary fields instead — nothing private
is stored to embed. Set `vpn.endpoint_name` or pass `--endpoint`; an IP-pinned
profile is refused by default.)

The opt-in VPN Suricata units run as the unprivileged `suricata` user with only
the capture capabilities they need. Their eve output is metadata-only by
default (`payload: no`); flow/DNS/TLS/HTTP metadata is still shipped for
correlation. Enable payload capture explicitly only if your retention and
privacy policy allow it.

The Suricata instances load rules from `/var/lib/suricata/rules/suricata.rules`.
The package does not ship a ruleset; install and refresh one with
`sudo suricata-update` (ET Open is the usual source) before enabling these
opt-in units, or Suricata exits because no rule file matches.

`sudo wyrm vpn enable-l7` (or `wyrm vpn up --l7`) prints the provider-specific
tunnel unit — `suricata-wg0.service` for WireGuard, `suricata-xfrmi.service`
for strongSwan — and the follow-up `sudo wyrm nids enable --source vpn`.
`wyrm doctor` and the health heartbeat check that provider-specific unit.

Wyrmwood's own NIDS producer tails the tunnel EVE file and ships `wyrm-nids`
metadata through the outbox, so with that path no Oculi agent config change is
needed. If you prefer the Oculi agent to tail it directly instead, add the EVE
path as shown below.

The wg0 instance writes its own `/var/log/suricata/wg0-eve.json`
(never the main instance's eve.json) with community-id, event-time
timestamps, and alert/flow/dns/tls/http records. The Oculi agent
(>= `05c0428`) tails multiple paths — add the second path with its sensor
identity in the agent config:

```json
"suricata_eve": [
  "/var/log/suricata/eve.json",
  {"path": "/var/log/suricata/wg0-eve.json", "sensor_id": "sensor-wg0"}
]
```

For the active strongSwan/xfrmi42 path, use
`/var/log/suricata/xfrmi-eve.json` with `sensor_id: sensor-vpn-l7` instead.
Keep the wg0 entry only while that instance is producing events; a static
file otherwise appears as a stale source.

Split-tunnel keeps the failure mode small: instead of full-tunnel
(`AllowedIPs = 0.0.0.0/0, ::/0`), give each peer only the subnets it needs — if
the sensor goes down, VPN devices keep their normal internet path (split-tunnel
clients also keep any unlisted IPv6 path unless it is explicitly included). Doctor
and the health heartbeat verify the tunnel interface and Suricata attachment
(`vpn L7 suricata` check, `data.health.vpn_suricata`), and `wyrm-vpn` auth
events already correlate with Suricata flows in Oculi.

OpenWrt users get the same result with zero VPN by running Suricata **on the
router** (the decrypt chokepoint) and shipping its eve.json to Oculi —
equivalent coverage, different box. The enterprise mirror/SPAN section below
is the wired-core version of the same idea.

### Phone VPN with NO app: built-in IKEv2 (strongSwan)

Phones already speak IPsec: both iOS and Android have an IKEv2 client in
Settings → VPN. The smoothest zero-app mode is **PSK — no certificates at
all**. To use it instead of the WireGuard app:

```bash
# Optional: route clients' traffic through this PC (set before enabling).
sudo wyrm config set vpn.nat true

# PSK mode (recommended): no certificates, no app, one command.
# Configures IKEv2, starts wyrm-vpn.service, and writes the PSK to a
# one-time 0600 setup file (the PSK itself is sealed at rest).
sudo wyrm vpn enable-ikev2 --psk
```

`enable-ikev2` defaults to route-based mode: it creates `xfrmi42`, routes
the client pool to it, and starts the VPN unit, which installs the XFRM
policies plus forwarding/MSS clamping. Add `--l7` to point the dedicated
Suricata instance at `xfrmi42` (deploy with `--with-vpn-suricata`). Use
`--no-start` for config-only setup.

Android (Settings → VPN → + → **IKEv2/IPsec PSK**): Server = this PC's
literal LAN address, **IPsec identifier = the per-device profile name** (a
profile named `tablet` must use `tablet`; the legacy single-PSK `--psk` setup
has no per-device identity, so only there is an arbitrary identifier safe).
The built-in Android client has no profile-import format, so per-device
issuance produces a one-time text sheet (`ikev2-psk-android`) instead of the
Apple `.mobileconfig`; the PSK comes from that sheet, never from a printed
value.
iOS (Settings → VPN → Add Configuration → IKEv2): Server, **Remote ID =
leave blank** (the server identity is its address), User Authentication =
None, Shared Secret = the PSK from the setup file. No apps, no certs.

EAP mode (`sudo wyrm vpn enable-ikev2 --username phone`) gives per-user
passwords instead: it generates a self-signed server cert + password; the
client must install the cert as a user CA (Android: Settings → Security →
Install a certificate → CA certificate, then Advanced → CA certificate in
the VPN dialog; iOS needs a profile) — that extra step is why PSK is the
default recommendation. Supply `--cert`/`--password-file` for your own
CA-signed material.

Clients connect from the LAN and get a virtual IP from
`vpn.strongswan.eap_pool` (default 10.10.0.0/24). The default deployment is
same-LAN/offline-first; cross-network is not part of this build. `wyrm-health`
tracks the `vpn` role like any other. The PSK/EAP secret is rendered into a
wyrm-managed `0600` `wyrm-secrets.conf` (never `wyrm.conf`) and removed on
`vpn down`; swanctl errors are redacted before display. `vpn.nat` enables
`ip_forward` and masquerades the VPN subnets — off by default because it
changes forwarding/NAT state, and doctor warns when enabled VPN has
`ip_forward=0`.

## Outbound VPN uplink (part of `wyrm-vpn`)

The outbound uplink is built into `wyrm-vpn`; the former standalone
`wyrm-uplink` distribution and top-level `wyrm uplink` command were removed in
0.8.0. At the engine level it remains the host's outbound VPN client, separate
from the downstream device-facing VPN, and remains opt-in
(`uplink.enabled=false` by default). `wyrm vpn up` enables both directions in
one command; advanced upstream management lives under `wyrm vpn uplink ...`.
Combined with `vpn.nat=true` and a full-tunnel downstream profile, connected
devices traverse the box and exit through the uplink while wireless/NIDS
events continue through the Oculi outbox and Suricata L7 path. LAN
endpoint/health/monitor-channel detection reads the main routing table so the
policy-routed uplink interface is not mistaken for the Wi-Fi uplink.

Default zero-input upstream: Cloudflare WARP via its **unofficial** client API
(wgcf-style). `sudo wyrm vpn up` checks for a usable WireGuard runtime first;
if missing it installs `wireguard-tools` non-interactively (apt/dnf/pacman),
loads/persists the `wireguard` module, or falls back to `wireguard-go`, prints
a disclosure, registers a WARP device, imports the generated `warp` profile,
applies both directions once and enables `wyrm-vpn.service` +
`wyrm-vpn-watch.service`. No Cloudflare account or prompts are required.
Running it again reuses the selected profile and does not register a fresh
WARP device.

WARP caveats: Cloudflare does not officially support third-party WireGuard
clients, may rate-limit or change the API, and describes WARP as not designed
to hide identity. Treat WARP as best-effort free egress, not an anonymity or
availability guarantee. Manage registration with
`sudo wyrm vpn uplink warp refresh|delete`.

Optional config imports are explicit advanced input only (never needed for
the default first-run path), limited to Proton VPN, OpenVPN, or WireGuard
configs (WireGuard `PresharedKey` is supported and stored in the root-only key
file, never metadata). WireGuard v1 uses classical Curve25519/ChaCha20/BLAKE2s;
optional PresharedKey provides a symmetric additional secret, not a native
hybrid post-quantum handshake (a future WireGuard v2/protocol extension is
required for that):

```bash
sudo wyrm vpn up --uplink-profile proton.conf   # import/select via unified up
sudo wyrm vpn uplink import proton.ovpn --name proton --auth-file /path/auth.txt
sudo wyrm vpn uplink up proton.conf
sudo wyrm vpn uplink use proton
sudo wyrm vpn uplink apply|down|verify|reconcile|status|list|rm NAME
sudo wyrm vpn uplink warp refresh|delete
```

OpenVPN configs pass a strict allowlist: script/hook directives (`up`, `down`,
`route-up`, `plugin`, `script-security`, `management`, `log-append`, ...) are
rejected; weak cipher/auth/TLS-version values are rejected;
`remote-cert-tls server` is required; referenced cert/key files must stay
inside the profile directory; sanitized config, inline material, and auth
files are written `0600` under `/var/lib/wyrm/wyrm-uplink/`. The rendered
config hash is rechecked at apply; OpenVPN runs with a dedicated unprivileged
account (`wyrm-openvpn`, falling back to `nobody`), `--script-security 0`, and
a status file used by `verify`. Auth passwords are never passed in argv.

`uplink.*` config: `enabled` (default `false`), `interface` (`wyrmup0`),
`fwmark` (`0x574d`), `route_table` (`51820`), `rule_priority` (`1000`),
`handshake_timeout` (`180`), `nft_table` (`wyrmuplink`), `kill_switch`
(`false`), `dns_policy` (`unchanged`), `dns_servers` (`[]`). WireGuard routing
installs `table main suppress_prefixlength 0` at priority N then
`not fwmark <mark> lookup <table>` at N+1, plus an owned nft conntrack-mark
table and `src_valid_mark=1`. OpenVPN installs host-route rules to all
configured remotes, the main-suppress rule, then the uplink table lookup. Only
address families present in AllowedIPs are routed (WireGuard AllowedIPs can
therefore select split-tunnel destinations); imported OpenVPN profiles are
full-tunnel by design (`route-nopull`).

`kill_switch=true` adds fail-closed nftables output/forward rules: only
loopback, the tunnel interface, marked WireGuard traffic, configured OpenVPN
remotes, connected main-table networks, and tunnel-forwarded traffic through
the uplink are accepted. It requires `nft`; apply fails if the firewall cannot
be installed.

Host DNS is unchanged by default (`dns_policy="unchanged"`); imported DNS
metadata (for example WARP's `1.1.1.1` or OpenVPN `dhcp-option DNS`) is
descriptive only. With that default, the main-suppress rule and connected
network allows mean a resolver on a connected LAN subnet (for example
`192.168.1.1`) goes directly out the physical interface even while the uplink
is active; a non-local resolver follows the uplink table. No automatic DNS
leak protection is claimed in unchanged mode.

Set `uplink.dns_policy="tunnel"` (opt-in) to route host DNS through the uplink:
`dns_servers` must be explicit IP addresses or the selected profile must carry
DNS IP metadata (WARP does; OpenVPN imports `dhcp-option DNS` as metadata).
Each resolver must resolve to the uplink interface; apply aborts and rolls back
if a server is still reachable over a main-table route. The resolver is
configured per-link with `resolvectl dns <iface> ...` and
`resolvectl domain <iface> ~.` when systemd-resolved is active; otherwise a
regular `/etc/resolv.conf` is backed up under
`/var/lib/wyrm/wyrm-uplink/resolv.conf.orig` (0600) and rewritten in place,
then restored by `wyrm vpn down` (or `wyrm vpn uplink down`), failed apply,
service stop or uninstall. Symlinked `/etc/resolv.conf` requires
systemd-resolved and is refused otherwise. Tunnel mode also creates the owned
nft output chain (even with `kill_switch=false`) and drops UDP/TCP port 53 and
853 that would leave via any non-loopback, non-tunnel interface; this closes
the LAN-resolver bypass while leaving DNS-over-HTTPS on 443 outside this
claim. `wyrm vpn uplink verify`/health report the active `dns_policy` and
configured servers.

Uplink state lives under `/var/lib/wyrm/wyrm-uplink` (`0700`, root-owned),
outside the group-writable service state directory. Failed applies roll back
owned rules/routes/nft/interface and leave no live state. `down`/`verify` use
the recorded `live.json`, not the currently selected profile; `down` refuses
interfaces it did not create. `wyrm-vpn-watch.service` runs the watcher and
reconciles the enabled uplink each interval to verify and re-apply unhealthy
uplinks; `wyrm-vpn.service` applies both directions at boot/restart and tears
both down at stop. `wyrm-health` reports an `uplink` subsystem from a
non-secret status snapshot. Selection stays manual (no automatic failover).
Downstream L7: `sudo wyrm vpn up --l7 --peer PHONE`, then
`sudo wyrm nids enable --source vpn`.

## Honeypot (opt-in)

The passive honeypot is **off by default** (`honeypot.enabled=false`). It
supports SSH-labelled and generic TCP listeners, but does not emulate SSH,
send banners, or capture HTTP credentials. Connections are counted and
discarded; only metadata is emitted.

```json
{
  "honeypot": {
    "enabled": false,
    "deployment_profile": "host",
    "host_deployment_confirmed": false,
    "allowed_bind_addresses": ["127.0.0.1"],
    "allowed_ports": [2222, 2323],
    "listeners": [
      {
        "name": "ssh",
        "service": "ssh",
        "bind": "127.0.0.1",
        "port": 2222,
        "protocol": "tcp"
      },
      {
        "name": "generic",
        "service": "generic-tcp",
        "bind": "127.0.0.1",
        "port": 2323,
        "protocol": "tcp"
      }
    ]
  }
}
```

`bind` must be a concrete unicast address; wildcard binds are rejected. Every
listener bind address and port must also appear in the explicit
`allowed_bind_addresses` and `allowed_ports` allowlists. If those are empty,
`wyrm honeypot enable` fills in the safe loopback defaults
(`127.0.0.1:2222` SSH-labelled and `127.0.0.1:2323` generic TCP). Host-profile
startup requires `host_deployment_confirmed=true`, set by
`wyrm honeypot enable --confirm-host`; add `--yes` to skip the typed
confirmation, and `--no-start` to configure without starting the unit.
There are no firewall, route, NAT, forwarding, default-interface, auto-block,
or redirect changes. Events go through the existing outbox with source
`wyrm-honeypot`; only metadata such as listener, service, port, protocol,
outcome, peer, duration, and byte counts is sent. **Payloads, credentials,
cookies, and private keys are never stored or transmitted.**

Event admission is capped at 10 per listener/source IP per minute and 120 per
listener per minute; excess events produce one `rate_limited` summary per
window with `throttled_count`. `wyrm-health` includes
`data.health.honeypot`, and `wyrm doctor` checks config, unit state, and the
`0600` state file.

```bash
sudo wyrm honeypot enable --confirm-host --yes   # defaults + start
sudo wyrm honeypot status --json
sudo wyrm honeypot disable                       # disable + stop
```

## Canary tripwires (opt-in)

`wyrm-canary` plants unique tokens where they should not be touched and
listens for callbacks. It is safe on a daily-driver host: the listener binds
loopback by default, serves a fixed 404/NXDOMAIN, and records metadata only.

```bash
wyrm canary url                  # print a unique URL tripwire
wyrm canary dns                  # print a unique DNS tripwire
wyrm canary file --out bait.txt   # bait file containing the URL
wyrm canary run                  # serve HTTP 2345 and DNS 2468
wyrm canary list
```

Set `canary.enabled=true` for the service, and `canary.allow_lan=true` plus a
specific `canary.bind` address if the artifacts must be reachable from other
hosts. Events use the `wyrm-canary` source and never carry query strings,
headers, bodies or credentials.

## Location (multi-sensor trilateration)

Wyrmwood is a single-sensor program; trilateration needs observations from
several sensors. Each sensor exports its per-BSSID signal observations from
the device store, and one host solves for positions:

```bash
# on each sensor:
sudo wyrm location export --output /tmp/sensor-north.json

# on one host, with anchor coordinates in the config:
#   location.sensors = [{"name": "north", "x": 0, "y": 20}, ...]
sudo wyrm config set location.sensors '[{"name":"north","x":0,"y":20},{"name":"east","x":20,"y":0},{"name":"south","x":0,"y":-20}]'
wyrm location solve --obs /tmp/sensor-north.json /tmp/sensor-east.json /tmp/sensor-south.json --json
wyrm location gps    # query gpsd for this sensor's position fix
```

RSSI is converted to distance with the log-distance path-loss model
(`location.p0_dbm`, received power at 1 m, default -40; `location.path_loss_n`,
default 2.5) and positions are solved with linearised least squares refined by
Gauss-Newton. Targets seen by fewer than three positioned anchors are reported
with `located: false`, never guessed at. Calibrate `p0_dbm` against a known
position before trusting absolute coordinates; vendor and SSID context ride
along in the export. Sensor exports are `0600` and contain only metadata.

Sensors with a GPS can record `lat`/`lon` in their `location.sensors` entry
(the export includes the position), `wyrm location gps` queries gpsd
(`--host`/`--port`, default 127.0.0.1:2947) for a live fix, and
`wyrm devices` lists the device-timeline store — per-MAC SSIDs, channels,
vendor, PMF state, signal baseline and activity counters (frames, probes,
assocs, beacons, deauth/disassoc sent/received). After upgrading an existing
sensor, backfill the current inventory into Oculi once with
`sudo wyrm devices --emit`; new changes are sent automatically by the
watchdog.

## Enterprise: AP mirror-port / SPAN capture (full L7)

Wyrmwood owns the sensor planes; Oculi owns the platform planes. The
mirror path captures a mirrored Ethernet feed
— AP mirror port or switch SPAN — to a separate spool that the 802.11
detector never parses:

```json
"mirror": {
  "enabled": true,
  "interface": "eth1",
  "spool_dir": "/var/lib/wyrm/mirror",
  "rotate_seconds": 300
}
```

```bash
sudo wyrm mirror enable --interface eth1   # one command instead of two config sets
sudo systemctl restart wyrmd.service       # supervises mirror capture as a child
wyrm mirror check                          # verify the feed end to end
```

Once a Suricata instance is writing EVE JSON on the mirror NIC (the standard
`/var/log/suricata/eve.json`, or pass `--suricata-eve PATH`), enable the
producer and restart the supervisor:

```bash
sudo wyrm nids enable --source mirror
sudo systemctl restart wyrmd.service
```

The mirror NIC must have **no IP, no default route, no DHCP/IPv6 RA, no
bridge**, and be unmanaged by NetworkManager; promiscuous mode is applied by
the supervisor. Suricata remains the recommended live L7 detector on the
same mirror NIC (separate instance from any endpoint wlan0 instance, with
AF_PACKET rings and drop counters); Wyrmwood owns mirror capture, health,
retention and supervision. Enterprise deployments set
`outputs.sensor_id` (a stable name like `sensor-core-span` or
`sensor-wifi-01` — never an IP, never one label for two capture roles),
keep NTP synchronised (doctor checks it), and rely on the host-aware stable
IDs so two sensors never collide in Oculi's dedupe. Edge/lab co-location is
supported; the dedicated-sensor + separate-Oculi split is the airtight
model.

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
journalctl -u wyrmd -n 100 --no-pager
```

Common causes:

| Symptom | Cause | Fix |
|---|---|---|
| `interface is not in monitor mode` | adapter reset or NM grabbed it | `sudo wyrm ensure-monitor`; keep it unmanaged |
| `no pcap files in spool` | capture child failed | check `systemctl status wyrmd` and its journal |
| `alerts: no alert file yet` | no traffic or no findings | run `wyrm test` |
| `capture is empty` | wrong channel/interface | check `iw dev <if> info` |
| adapter disappears | USB power saving | use a powered hub / disable USB autosuspend |

## Development

```bash
python3 -m venv .venv
# install every local workspace package plus the test extras (wyrmtap comes from PyPI)
.venv/bin/pip install -e packages/wyrm-common \
    -e packages/wyrm-ids -e packages/wyrm-vpn -e packages/wyrm-pot -e packages/wyrm-canary -e '.[test]'
# or, for reproducible pinned third-party dependencies:
.venv/bin/pip install -r requirements-dev.lock   # then the -e packages above
.venv/bin/pytest -q
```

With uv, `uv sync --all-packages --all-extras` installs the same workspace set
from `uv.lock`.

Tests use synthetic Scapy frames (a test extra) only; no hardware or root required.
CI (`.github/workflows/ci.yml`) runs the suite on Python 3.11-3.14,
bandit, the package isolation matrix (`.github/workflows/packages.yml`), and a
Docker build + fixture smoke test on every push and PR.
Enable the bundled pre-push checks with `bash scripts/install-hooks.sh`
(pytest, Sigma lint, shell syntax, whitespace; bypass with `SKIP_PREPUSH=1`).

## Security audit

Releases are checked with SAST, dependency scanning, secret scanning,
unit/integration tests, and live validation on the sensor host. Not every
architectural limitation is closed before a release, and the release notes
must not claim otherwise.

Runtime dependencies are pinned to exact versions in `requirements.lock`.
Third-party installs are hash-pinned: `requirements-hashes.txt` (generated from
`uv.lock`) is consumed with pip `--require-hashes`, and
`scripts/check-requirements-hashes.py` fails CI when that file drifts from the
lock. Release artifacts are verified against the signed `SHA256SUMS`, and
`uv.lock` carries hashes for development installs.

## Support

See [SUPPORT.md](SUPPORT.md) for where to ask for help, what is supported, and
how upgrades and rollbacks work. Security reports go through
[SECURITY.md](SECURITY.md), never a public issue.

## Legal and ethical use

This tool is for monitoring networks you own or are explicitly authorised to
test. Sending deauth frames disrupts service. The live test refuses to run
unless you pass `--i-own-this-ap`. Do not use it to attack networks you do not
control.

## Limitations

- 802.11 management frames only; no IP-level IDS.
- Channel hopping visits one channel at a time per adapter; it is not
  concurrent full-band capture. The default plan is regulatory-aware
  (1/6/11 in FCC, 1/5/9/13 in ETSI), but duty cycle is shared across channels.
- Alerts are produced from rotated pcap files; at the default 300 s rotation
  the detection latency is at least one rotation plus watchdog interval.
- PMF/802.11w support is detection-only (`require_pmf`); no bypass/decryption.
- Alert quality depends on thresholds and your environment; tune them.
- Event metadata (MACs, SSIDs, IPs, DNS names, SNI) is cleartext outside the
  encrypted payload. Reports are unredacted unless `--redact-macs` is passed;
  treat exports as sensitive.
- `MAC_ROTATION` detects multi-SSID probe-scanner fingerprints, not all
  privacy-MAC randomization.
- `FINGERPRINT_CHANGE` uses a bounded set of stable IE fingerprints; volatile
  vendor/HT elements are excluded by default.
- The live test requires `aireplay-ng` and root.
- **Not live-validated in 0.4.x:** dual-band/5 GHz capture, cross-radio dedupe
  on real radios, split-LAN/roaming, and the macOS backend. The reference
  sensor has a single 2.4 GHz adapter, one LAN and no Mac; these paths are
  covered by unit tests, emulation or macOS CI only. 0.4.x is claimed for
  Linux same-LAN operation with a validated 2.4 GHz adapter.
- No built-in web UI; use EveBox, Oculi/Gossamer Web, or the Markdown/CSV report.
  The container image is for the parser/capture, not a browser dashboard.
  Oculi/Gossamer Web is the confirmed reference UI (see Integrations); Wyrmwood
  deliberately ships no web UI of its own.

## Roadmap

- signed container images
- richer rogue-AP policy (additional allowlist dimensions)
- channel-hop schedules per band and per-radio coordination
- optional built-in web UI (currently delegated to EveBox/Oculi)
- more PMF/802.11w analytics

## License

Apache-2.0 for code and documentation. See [LICENSE](LICENSE) and
[NOTICE](NOTICE). Releases published before the change remain MIT.

“Wyrmwood” and the logo are trademarks; [TRADEMARK.md](TRADEMARK.md) explains
what forks may and may not call themselves.
