# Wyrmwood 0.6.0 release notes

Status: content summary for the 0.6.0 train, collected from the commit range
`0.5.0..0.6.0`. Verification status lives in `docs/VERIFICATION.md`.

## Highlights

- A full security audit closed **31 findings** (critical 0 · high 3 · medium 9 ·
  low 19) plus both primitives. The three highs are *revocation* bugs: a
  WireGuard profile delete now revokes the peer and re-applies the interface,
  `peer revoke` re-applies, and a failed `swanctl --load-all` is re-run rather
  than silently dropping the revoke. The enforcer audit chain gains a
  root-only head anchor (truncation can no longer re-seed it), and the control
  token moves out of the group-readable config into a 0600 `token_file`.
- **TPM sealing (opt-in, best-effort).** On a host with a TPM 2.0 and
  `tpm2-tools`, the enforcer audit HMAC key can be sealed so its plaintext
  never rests on disk: `wyrm tpm status|seal-audit-key|unseal-audit-key|self-test`.
  TPM-less hosts keep the plaintext key and run unchanged.
- **strongSwan events are live.** `vpn watch` now tails the charon log via
  `run_strongswan_watch` for `provider=strongswan`, emitting `auth_success` /
  `auth_failure` / `peer_connected` / `peer_disconnected` / key events.
  Peer-lifecycle events are labeled with the active provider (previously they
  were all emitted as `wireguard`).
- **Correctness and cleanup.** `wyrmtap.freq_to_channel` boundaries are fixed
  (2.4 GHz upper 2472 not 2484, which mapped invalid 2473–2483 MHz to channels
  13–15; 5 GHz upper 5900 not 5895). Dead code was removed, including importable
  public names (see Versioning below).
- **Supply chain.** Third-party installs are hash-pinned via
  `requirements-hashes.txt` (generated from `uv.lock`, consumed with
  `pip --require-hashes`) and a CI drift guard. Dockerfile base image is
  digest-pinned.
- Stress and QOL fixes: the enforcer audit append is no longer O(n²), detector
  hot paths no longer rebuild sets per frame, the `scan --once` trap is gone,
  `config show` / `health status` honor `--json`, and several doc/default
  drifts are corrected.

## Versioning

- The product and the product-train components (`wyrm-common`, `wyrm-ids`,
  `wyrm-vpn`, `wyrm-pot`, `wyrm-canary`) moved to **0.6.0**.
- **Breaking:** importable-but-dead public names were removed from
  `wyrm-common` / `wyrm-ids` / `wyrm-vpn` (`alert_event_id`, `ensure_dir`,
  `read_jsonl`, `has_cap_net_raw`, `util.freq_to_channel`,
  `process_pcap_counting`, `iter_pcap`, `has_peers`). They had no consumers
  anywhere; the 0.x minor bump reflects the removal.
- `wyrmtap` is **0.1.3** (freq_to_channel boundary fix). `wyrm-uplink` stays
  0.1.2.
- The meta-package bounds the 0.6.0 components at `>=0.6.0,<0.7`.

## Behaviour changes to know about

- `vpn watch` for `provider=strongswan` now tails the charon log (best-effort:
  a missing or syslog-only log yields no events) instead of exiting "disabled".
- `wyrm tpm` is a new top-level command (opt-in sealing).
- `wyrm enforcer verify` verifies the HMAC-chained enforcement audit;
  `config show` / `health status` print human-readable `key = value` unless
  `--json` is passed.

## Documentation

- `THREAT-MODEL.md` documents the trust boundaries and the audit-key / control-
  token protection. `docs/REFERENCE.md` gains the enforcement-audit/TPM section
  and corrects the dependency-hash description.

## Known limitations

See `docs/REFERENCE.md` (Limitations) and `docs/VERIFICATION.md` (Not
verified). Unverified is not working.

## Upgrade

```bash
sudo wyrm update                      # newest signed release (published bundle)
# from a source checkout, deploy this tree (unsigned):
sudo ./upgrade --unsigned-ref         # git archive HEAD
# or deploy a specific ref:
sudo ./upgrade v0.6.0
```

Bare `sudo ./upgrade` installs the newest *signed* release found in the
standard update locations; use `--unsigned-ref` (or an explicit ref) to deploy
an un-released commit. Back up `/etc/wyrm` before a major upgrade.
