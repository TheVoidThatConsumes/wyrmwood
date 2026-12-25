# Threat model

Wyrmwood is an offline-first 802.11 IDS for Linux. It captures monitor-mode
traffic, detects wireless attacks, and optionally runs a local control API,
VPN/honeypot/canary add-ons, and opt-in nftables host response. Alerts stay
local (JSONL) or go to a local SIEM such as Oculi; no public relay.

## System

- Offline-first sensor: capture (tcpdump/supervisor), detector, watchdog, outbox.
  Packages: `packages/wyrm-ids/src/wyrm_ids/*.py`, `packages/wyrmtap/src/wyrmtap/*.py`.
- Common core: config, contracts, CLI dispatcher, util, platform, alerts.
  `packages/wyrm-common/src/wyrm/{cli,config,contracts,util,iface,platform/*,alerts,events,update,upgrade,sysinstall,wizard,pairing,ui,banner,cliutil}.py`.
- Add-ons (each depends only on common): VPN `packages/wyrm-vpn/src/wyrm_vpn/*.py`,
  honeypot `packages/wyrm-pot/src/wyrm_pot/*.py`, canary `packages/wyrm-canary/src/wyrm_canary/*.py`,
  uplink `packages/wyrm-uplink/src/wyrm_uplink/*.py`.
- Control plane: local authenticated HTTP API `packages/wyrm-ids/src/wyrm_ids/control.py`;
  narrow root enforcer `packages/wyrm-ids/src/wyrm_ids/enforcer.py` (Unix socket).
- Active response: `packages/wyrm-ids/src/wyrm_ids/respond.py` (nftables host blocks).
- Config: `/etc/wyrm/config.json` (schema v2), secrets in 0600 files.
- Sinks: local JSONL, syslog, webhook, Elastic, Oculi outbox (`packages/wyrm-ids/src/wyrm_ids/sinks.py`,
  `packages/wyrm-ids/src/wyrm_ids/outbox.py`).
- Update: Ed25519-signed releases verified by `packages/wyrm-common/src/wyrm/update.py`.

## Principals

- **root / installer**: installs config, monitor mode, services; runs wyrmd and enforcer.
- **wyrm service user**: runs capture/detector children; Unix group `wyrm-control` only for control plane.
- **control API client (Oculi / operator)**: bearer token; drives enforcement and VPN profiles.
- **router enforcer**: SSH-paired OpenWrt host; receives typed actions.
- **local network attackers**: on same L2/radio; can inject/spoof 802.11 frames, mDNS, ARP.
- **same-LAN peers**: other hosts that may hit honeypot/canary/listeners.
- **SIEM (Oculi)**: remote-ish sink receiving event envelopes; bearer token.
- **package/update publisher** (assumed): signs releases with Ed25519 key.

## Assets

- Captured 802.11 frames and pcaps (MACs, SSIDs, management frames) in spool.
- Alert log JSONL and device timeline store (PII-ish wireless metadata).
- Config and secrets: Oculi token, Elastic API key, webhook URL, VPN private keys/PSKs,
  EAP passwords, enforcer audit HMAC key (`/etc/wyrm/enforcer-audit.key`).
- nftables block state and audit chains (`response-audit.jsonl`, `enforcer-audit.jsonl`).
- VPN profiles (PSKs/private keys) issued one-time via control API.
- Fleet config public key and signed config payloads.
- Release trust anchor `/etc/wyrm/wyrm-release-ed25519.pub`.

## Wanted

- Detect wireless attacks (deauth floods, rogue APs, evil twins, PMF downgrades, WPS brute force,
  malformed frames, MAC rotation, RF DoS) from monitor-mode capture.
- Keep data local/offline-first; no cloud relay.
- Enforce typed, audited host blocks only when explicitly enabled and not dry-run.
- Preserve alert integrity via hash-chained audit logs.
- Prevent captured payloads/credentials/keys from crossing the Oculi boundary
  (contracts forbid them; see `HONEYPOT_FORBIDDEN_FIELDS`, `RF_FORBIDDEN_FIELDS`, `CANARY_FORBIDDEN_FIELDS`).
- Validate config strictly (unknown keys rejected; schema v2).

## Not wanted

- Auto-blocking without opt-in (`response.enabled` defaults false, `dry_run` true).
- Blocking management/loopback/gateway targets (enforcer refuses lockout targets).
- Executing shell strings from callers (enforcer applies fixed backends only).
- Cross-network/public forwarding or relay (not implemented; `endpoint_mode` lan/public, relay not implemented).
- Payload/credential leakage into event envelopes or logs.
- Inline secrets in config (`vpn.strongswan` rejects inline secret keys).
- Symlink/path traversal in secret files and config paths (`..` rejected; no symlinks).
- Unauthenticated control API on non-loopback without TLS (token required; loopback default).
- Unverified TLS to Oculi in production (verify by default; CA pinning supported).

## Validation

- Config schema and unknown-key rejection: `packages/wyrm-common/src/wyrm/config.py` `Config.from_dict`/`validate`.
- Interface name validation: `IFACE_PATTERN` / `valid_interface_name` in `packages/wyrm-common/src/wyrm/iface.py`.
- Secret file: absolute path, no `..`, regular file, not symlink, mode 0600-ish, allowed owner:
  `_check_secret_file` in `packages/wyrm-common/src/wyrm/config.py`.
- Enforcer peer auth: SO_PEERCRED uid/gid must match `wyrm` user + `wyrm-control` group
  (`_peer_authorized` in `packages/wyrm-ids/src/wyrm_ids/enforcer.py`).
- Control API: bearer token via `hmac.compare_digest`; per-IP auth failure rate limit
  (`_ControlHandler._authorized` in `packages/wyrm-ids/src/wyrm_ids/control.py`).
- Request body size cap `MAX_BODY = 64*1024`; JSON object required.
- Target classification: MAC or IP; multicast/unspecified refused; lockout targets refused.
- TTL bounds: enforcer 60..86400s; response 1..604800s.
- Envelope validation: MAC format, channel 1..233, severity labels, forbidden fields.
- Architecture import charter enforced by `tests/test_architecture.py` (assumed).
- Update verification: signed SHA256SUMS + Ed25519 key pinned at `/etc/wyrm/wyrm-release-ed25519.pub`
  (no fallback to repo key).

## Surfaces

- Radio/802.11 capture interface and channel hopping: `packages/wyrm-ids/src/wyrm_ids/system.py`,
  `packages/wyrm-ids/src/wyrm_ids/scan.py`, `packages/wyrm-ids/src/wyrm_ids/rf.py`.
- Pcap/pcapng parsing: `packages/wyrmtap/src/wyrmtap/_parser.py` (untrusted file input).
- Config file on disk and env `WYRM_CONFIG`.
- CLI entry point `wyrm` (`packages/wyrm-common/src/wyrm/cli.py`) and component registers
  (`packages/wyrm-ids/src/wyrm_ids/cli.py`, `packages/wyrm-vpn/src/wyrm_vpn/cli.py`,
  `packages/wyrm-pot/src/wyrm_pot/cli.py`, `packages/wyrm-canary/src/wyrm_canary/cli.py`,
  `packages/wyrm-uplink/src/wyrm_uplink/cli.py`).
- Control API HTTP(S) on configurable bind/port (default 127.0.0.1:6666).
- Enforcer Unix socket `/run/wyrm-enforcer/enforcer.sock`.
- VPN profiles endpoint (one-time artifact download, loopback only for artifact).
- Honeypot listeners (`packages/wyrm-pot/src/wyrm_pot/honeypot.py`).
- Canary HTTP/DNS listeners (`packages/wyrm-canary/src/wyrm_canary/canary.py`).
- Sinks: syslog, webhook, Elastic, Oculi (`packages/wyrm-ids/src/wyrm_ids/sinks.py`).
- Fleet agent polling (`packages/wyrm-ids/src/wyrm_ids/fleet.py`).
- mDNS responder (`packages/wyrm-vpn/src/wyrm_vpn/mdns.py`, `mdnsd.py`).
- StrongSwan/WireGuard config and secrets files.
- Update channel (signed tarball).

## Global invariants

- `response.enabled` defaults false and `dry_run` true; no automatic containment.
- Enforcer never executes a shell string; only fixed `nft`/`hostapd_cli` commands with validated targets.
- Enforcer refuses to block management/loopback/gateway IPs and gateway MAC.
- Private keys, PSKs, passwords, payloads, cookies, tokens never enter event envelopes
  (contracts define forbidden fields; validators reject).
- Config rejects unknown keys and inline secrets; secret files must be 0600 and non-symlink.
- Control API requires bearer token; artifact delivery loopback-only.
- Update trust anchor is pinned on disk; no fallback to repo/current-dir key.
- Cross-radio dedupe and capture follow one channel at a time (single-radio limits).
- Active response only affects traffic crossing this host (no over-the-air containment).
- Assumed: deployment follows `packaging/compatibility.json` supported boundary and
  `packaging/advisories.json` disclosure process (assumed).