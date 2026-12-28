# Threat model

Wyrmwood is an offline-first 802.11 IDS for Linux. It captures monitor-mode
traffic, detects wireless attacks, and optionally runs a local control API,
VPN/honeypot/canary add-ons, and opt-in nftables host response. Alerts stay
local (JSONL) or go to a local SIEM such as Oculi; no public relay.

## System

- Offline-first sensor: capture, detector, watchdog, and outbox, split across
  the `wyrmtap` parser, `wyrm-ids` core, and a shared `wyrm-common` core.
- Optional add-ons (each depending only on the common core): VPN (including
  the integrated outbound uplink), honeypot, and canary.
- Control plane: a local authenticated HTTP API plus a narrow root enforcer
  over a Unix socket.
- Active response: opt-in nftables host blocks.
- Config and secrets live in root-owned files; secret files are 0600. Uplink
  keys/configs live in a root-only `0700` directory outside the group-writable
  service state root and are opened without following symlinks.
- Sinks: local JSONL, syslog, webhook, Elastic, and the Oculi outbox.
- Update: Ed25519-signed releases verified against a pinned on-disk key.

## Principals

- **root / installer**: installs config, monitor mode, and services; runs the
  supervisor and enforcer.
- **service user**: runs the capture/detector children; a dedicated group gates
  the control plane.
- **control API client (Oculi / operator)**: bearer token; drives enforcement
  and VPN profiles.
- **router enforcer**: SSH-paired OpenWrt host; receives typed actions.
- **local network attackers**: on the same L2/radio; can inject/spoof 802.11
  frames, mDNS, and ARP.
- **same-LAN peers**: other hosts that may hit honeypot/canary/listeners.
- **SIEM (Oculi)**: sink receiving event envelopes; bearer token.
- **package/update publisher** (assumed): signs releases with the Ed25519 key.

## Assets

- Captured 802.11 frames and pcaps (MACs, SSIDs, management frames).
- Alert log and device timeline store (wireless metadata).
- Config and secrets: SIEM token, Elastic API key, webhook URL, VPN private
  keys/PSKs, EAP passwords, and the enforcer audit HMAC key.
- nftables block state and hash-chained audit logs.
- VPN profiles (PSKs/private keys) issued one-time via the control API.
- Outbound uplink keys, preshared keys, OpenVPN credentials, and WARP account token
  (managed by `wyrm-vpn`) under `/var/lib/wyrm/wyrm-uplink` (root-only `0700`).
- Fleet config public key and signed config payloads.
- Release trust anchor (pinned public key on disk).

## Wanted

- Detect wireless attacks (deauth floods, rogue APs, evil twins, PMF
  downgrades, WPS brute force, malformed frames, MAC rotation, RF DoS).
- Keep data local/offline-first; no cloud relay.
- Enforce typed, audited host blocks only when explicitly enabled and not
  dry-run.
- Preserve alert integrity via hash-chained audit logs.
- Prevent captured payloads/credentials/keys from crossing the Oculi boundary
  (contracts forbid them).
- Validate config strictly (unknown keys rejected).

## Not wanted

- Auto-blocking without opt-in.
- Blocking management/loopback/gateway targets.
- Executing shell strings from callers.
- Cross-network/public forwarding or relay.
- Payload/credential leakage into event envelopes or logs.
- Inline secrets in config.
- Symlink/path traversal in secret files and config paths.
- Unauthenticated control API on non-loopback without TLS.
- Unverified TLS to Oculi in production (verify by default; CA pinning
  supported).

## Validation

- Config schema and unknown-key rejection at load/validate time.
- Interface name validation against an allowlist pattern.
- Secret files must be absolute, regular, non-symlink, 0600, and owned by an
  allowed user.
- Enforcer peer auth checks the connecting peer's credentials against the
  service user and control group.
- Control API requires the bearer token (constant-time compare) and
  per-IP auth-failure rate limiting; request body size is capped and must be a
  JSON object.
- Target classification: MAC or IP; multicast/unspecified refused; lockout
  targets refused; TTLs are bounded.
- Envelope validation: MAC format, channel range, severity labels, forbidden
  fields.
- Architecture import charter enforced by tests.
- Update verification: signed manifest + Ed25519 key pinned on disk (no
  fallback to a repo key).

## Surfaces

- Radio/802.11 capture interface and channel hopping.
- Pcap/pcapng parsing of untrusted files.
- Config file on disk and the `WYRM_CONFIG` environment variable.
- The `wyrm` CLI entry point and component subcommands.
- Control API HTTP(S) on a configurable bind/port (loopback by default).
- Enforcer Unix socket.
- VPN profiles endpoint (one-time artifact download, loopback-only).
- Honeypot and canary HTTP/DNS listeners.
- Sinks: syslog, webhook, Elastic, Oculi.
- Fleet agent polling.
- mDNS responder.
- StrongSwan/WireGuard config and secrets files.
- Outbound VPN uplink config import, runtime bootstrap, and the optional
  Cloudflare WARP client API (third-party service; traffic exits via Cloudflare).
- Update channel (signed tarball).

## Global invariants

- Active response defaults to disabled and dry-run; no automatic containment.
- The enforcer never executes a shell string; only fixed commands with
  validated targets.
- The enforcer refuses to block management/loopback/gateway addresses.
- Private keys, PSKs, passwords, payloads, cookies, and tokens never enter
  event envelopes.
- Config rejects unknown keys and inline secrets; secret files must be 0600
  and non-symlink.
- Control API requires a bearer token; artifact delivery is loopback-only.
- Update trust anchor is pinned on disk; no fallback to a repo/current-dir key.
- Uplink imports reject hooks/scripts and are revalidated by hash before use;
  OpenVPN runs with privilege drop and fixed argv; the optional kill switch is
  fail-closed when enabled.
- WARP is an unofficial convenience upstream and is not described as anonymity
  or availability-guaranteed; host DNS is never silently modified. The opt-in
  `uplink.dns_policy=tunnel` saves and restores a regular `/etc/resolv.conf` or
  uses systemd-resolved per-link config, and its nft output chain rejects
  non-loopback/non-tunnel port 53/853 egress.
- Active response only affects traffic crossing this host (no over-the-air
  containment).
- Deployment follows the supported compatibility boundary and disclosure
  process.
