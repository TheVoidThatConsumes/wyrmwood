# Wyrmwood 0.5.0 release notes (draft)

Status: content summary for the 0.5.0 train, collected from the commit range
`0.4.4..0.5.0`. Verification status lives in `docs/VERIFICATION.md`; the 0.3.0
evidence manifest is historical and is not a claim about this release.

## Highlights

- An independent audit's 20 findings (WW-01..WW-20) are fixed: the audit
  surface is hardened and the suite integration is corrected.
- `wyrm audit --pcap` reports honest coverage gaps: a header-only,
  unsupported-linktype, truncated or unreadable capture, an unreadable config,
  or a pcapng record skipped for an unparsable link type now exits non-zero
  with a non-scored `coverage-gap` finding instead of a clean envelope.
- Router pairing validates `[user@]host` strictly, terminates ssh options with
  `--` before the target, and refuses HTTPS redirects so the bearer token
  cannot be forwarded. Aliases containing `_` or `+` remain valid; a leading
  `-` can never be an option.
- Capture inputs are opened non-blocking and must be regular files: FIFOs and
  directories are rejected instead of hanging the process.
- The installer and the config share one IFNAMSIZ interface-name validator,
  with a bash fallback on hosts that have no `python3` before the package step.
- The suite audit envelope's `tool` name is `wyrm` (the suite registry name),
  not `wyrmwood`.
- CI Actions are pinned to commit SHAs, self-hosted jobs skip fork pull
  requests, and Bandit scans shipped source only with triaged inline
  suppressions.

## Versioning

- The product and the product-train components (`wyrm-common`, `wyrm-ids`,
  `wyrm-vpn`, `wyrm-pot`, `wyrm-canary`) moved to 0.5.0 together.
- `wyrm-uplink` is 0.1.2 (renewed for the `wyrm-common~=0.5.0` pin) and
  `wyrmtap` keeps its independent 0.1.x train.
- The meta-package bounds the 0.5.0 components at `>=0.5.0,<0.6`, so
  `pip install --upgrade wyrmwood` upgrades them instead of keeping old ones.

## Behaviour changes to know about

- `audit` exit codes: 0 clean, 1 findings or a coverage gap (including a
  config error in `--json` mode), 2 usage/config error in text mode. The
  `wyrm audit --help` text and `docs/REFERENCE.md` state the same table.
- `detect` exit codes are unchanged: 0 alerts, 1 none, 2 error.
- Mixed-link-type pcapng captures keep parsing and count skipped records; the
  audit reports the count as a coverage gap.

## Documentation and packaging

- `docs/REFERENCE.md` documents Wyrm as a host sensor (not a repo scanner,
  `repo_audit=False`, reachable through `gossamer wyrm ...`), the suite audit
  adapter and its modes, the audit/detect exit-code tables, and the measured
  throughput limit with split/trim guidance.
- `requirements.lock` is documented as an exact version lock without hashes:
  the installer consumes it as a constraint, release artifacts are verified
  against the signed `SHA256SUMS`, and PyPI dependencies rely on HTTPS.
- `PyYAML` is pinned in `requirements-dev.lock`; the README uses the absolute
  shim path for `sudo` installs.

## Known limitations

See `docs/REFERENCE.md` (Limitations) and `docs/VERIFICATION.md` (Not
verified). Unverified is not working.

## Upgrade

```bash
sudo wyrm update
# or
sudo bash packaging/deploy-host.sh
```

Back up `/etc/wyrm` before a major upgrade.
