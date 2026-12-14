# Wyrmwood 0.3.0 release notes (draft)

Status: **0.3.0 for Linux same-LAN operation** with a validated 2.4 GHz
adapter. The scope and evidence are in `docs/EVIDENCE-0.3.0.md`.

## Highlights

- Same-LAN, offline-first edge sensor: built-in mDNS (`wyrm.local`), local
  control API, one-command install/update, and signed offline releases.
- Per-device IKEv2 PSK identities with a root-owned secret-sync timer.
  Rotation and revocation terminate exactly the affected IKE_SA.
- Android support for the built-in IKEv2/IPsec PSK client through a one-time
  text setup sheet; Apple devices keep the `.mobileconfig` path; WireGuard
  remains cross-platform.
- Content pack 1.0.1 with 12 Sigma rules and 4 correlations; every fixture is
  evaluated against its own condition before Ocelli runs it.
- Detection hardening: per-entity throttling, bounded state, mirror retention
  caps, outbox auth circuit breaker, BSSID-aggregated random-MAC floods,
  persisted detector baselines, and ANSI-safe terminal output.
- Scan-only platforms (macOS/Windows) emit health heartbeats and retry instead
  of failing silently.

## Security and privacy

- No public relay, cloud dependency, or public geolocation in this build.
- VPN Suricata instances run unprivileged with capture-only capabilities;
  payload logging is off by default.
- Secret material is sealed or `0600`; setup sheets are one-time and are never
  printed by Wyrmwood.

## Known limitations

- PSK remains a bearer credential; no per-device client certificates yet.
- Android cannot resolve `.local`; use a literal or resolvable
  `vpn.android_endpoint`.
- Single-channel capture; channel hopping is opt-in.
- Offline wheelhouses are interpreter/architecture-specific.
- Not live-validated: dual-band/5 GHz capture, cross-radio dedupe on real
  radios, split-LAN/roaming, and the macOS backend.

## Upgrade

```bash
sudo wyrm update
# or
sudo bash packaging/deploy-host.sh
```

Existing IKEv2 profiles issued before per-device identities may need
reissuance. Back up `/etc/wyrm` before a major upgrade.
