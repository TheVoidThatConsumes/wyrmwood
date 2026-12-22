# Wyrmwood 0.4.4 release notes (draft)

Status: content summary for the 0.4.4 train, collected from the commit range
`0.4.3..0.4.4`. Verification status lives in `docs/VERIFICATION.md`; the 0.3.0
evidence manifest is historical and is not a claim about this release.

## Highlights

- `wyrm install` now works from an installed wheel, the meta-package exposes
  the `wyrm` dispatcher, and the meta-package dependency floors were advanced
  so `pip install --upgrade wyrmwood` upgrades components.
- Schema-1 configs are migrated instead of refused.
- Friendlier CLI/doctor errors instead of raw failures, and honest
  `detect`/`update` output for edge cases.
- The detector no longer alerts when only undecoded RSN bytes differ.
- `vpn enable-l7` is one-shot and provider-aware; the Apple IKEv2 profile
  embeds the configured CA.
- The install and capture-format verification harnesses are kept in the tree.

## Audit hardening in this tree

- `wyrm audit --pcap` reports a non-scored coverage gap for captures with no
  parsable frames or a truncated record, instead of a clean envelope.
- Router SSH targets are strictly validated as `[user@]host` and every ssh
  argv terminates options with `--`.
- An unreadable config never silently falls back to defaults; `audit --json`
  still emits a coverage-gap envelope.
- Non-regular capture paths (FIFOs) are rejected instead of blocking.
- The installer and config share one interface-name validator (IFNAMSIZ).
- Bandit scans source only with triaged inline suppressions; GitHub Actions
  are pinned to commit SHAs and self-hosted jobs skip fork pull requests.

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
