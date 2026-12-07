# Wyrm Sigma Pack

Sigma 2.1 detection rules for Wyrm event envelopes. Ocelli loads this pack to
alert on wireless, network, VPN, honeypot and sensor-health observations that
Wyrm forwards.

## Layout

```text
packaging/sigma/
├── README.md
├── correlations/
│   ├── wyrm_nids_correlations.yml
│   ├── wyrm_vpn_correlations.yml
│   └── wyrm_wireless_correlations.yml
└── rules/
    ├── wyrm_devices.yml
    ├── wyrm_health.yml
    ├── wyrm_honeypot.yml
    ├── wyrm_ids.yml
    ├── wyrm_nids.yml
    ├── wyrm_nsm.yml
    └── wyrm_vpn.yml
```

Each file is a standard Sigma YAML file. A file may hold several documents
separated by `---`. Base rules use `logsource`, `detection` and `condition`.
Correlation rules are separate documents that use `correlation` instead of
`logsource` and `detection`.

## Sources

All base rules use `logsource.product: wyrm`. Ocelli maps
`logsource.service` to the envelope's `source` field.

| Service | Event types | Frequently used envelope fields |
| --- | --- | --- |
| `wyrm-ids` | `alert` | `data.alert.signature_id`, `data.alert.category`, `data.wifi.bssid`, `data.wifi.protected`, `entities.bssid` |
| `wyrm-nids` | `alert`, `flow`, `dns`, `tls`, `http` | `data.alert.signature`, `data.alert.signature_id`, `data.alert.category`, `data.alert.severity`, `data.nids.engine`, `entities.src_ip`, `entities.dst_ip`, `entities.dst_port` |
| `wyrm-nsm` | `alert`, `flow`, `dns`, `tls`, `http` | `data.nids.engine`, `data.flow.proto`, `data.flow.dst_port`, `data.flow.bytes_toserver`, `data.fingerprint.ja4`, `entities.dst_ip` |
| `wyrm-vpn` | `alert` | `data.vpn.event`, `data.vpn.public_key_fingerprint`, `entities.peer`, `entities.session_id` |
| `wyrm-honeypot` | `alert` | `data.honeypot.outcome`, `data.honeypot.peer_ip`, `data.honeypot.throttled_count`, `entities.src_ip` |
| `wyrm-devices` | `inventory` | `data.device.kind`, `data.device.pmf`, `data.device.ssids`, `data.device.channels`, `data.device.vendor`, `entities.mac` |
| `wyrm-health` | `health` | `data.status`, `data.capture_role`, `data.health`, `sensor_id` |

Detection field names are dotted JSON paths into the full Ocelli envelope, so a
rule can select envelope fields such as `event_type` and `entities.bssid` as
well as producer payload fields under `data`.

## Rule inventory

| Rule | Level | Service | Detects |
| --- | --- | --- | --- |
| `wyrm_evil_twin` | high | `wyrm-ids` | Rogue AP or evil-twin BSSID impersonating a managed SSID |
| `wyrm_deauth_flood` | high | `wyrm-ids` | Deauthentication flood above the configured rate |
| `wyrm_pmf_downgrade` | high | `wyrm-ids` | PMF or RSN security capability downgrade |
| `wyrm_client_churn` | medium | `wyrm-ids` | Abnormal client association churn for a BSSID |
| `wyrm_vpn_auth_failure` | high | `wyrm-vpn` | Failed VPN peer authentication |
| `wyrm_vpn_peer_disconnect` | low | `wyrm-vpn` | VPN peer disconnect used as a correlation building block |
| `wyrm_honeypot_rate_limited` | medium | `wyrm-honeypot` | Honeypot listener rate limiting a probing source |
| `wyrm_nids_scan` | medium | `wyrm-nids` | Suricata signature text identifying a network scan |
| `wyrm_nids_exploit` | high | `wyrm-nids` | Suricata exploit, privilege escalation, web attack or malware category |
| `wyrm_nsm_dns_over_tcp` | low | `wyrm-nsm` | Zeek DNS session carried over TCP |
| `wyrm_device_no_pmf` | low | `wyrm-devices` | Access point inventory without protected management frames |
| `wyrm_health_degraded` | medium | `wyrm-health` | Degraded or critical sensor heartbeat |

## Correlation inventory

Correlation rules refer to base rules by `name` (preferred) or `id`. All four
Sigma 2.1 correlation types used by Ocelli are represented.

| Correlation | Type | Rules | Group by | Timespan |
| --- | --- | --- | --- | --- |
| `wyrm_corr_wireless_disruption` | `event_count` | `wyrm_deauth_flood`, `wyrm_client_churn` | `entities.bssid` | 10m, 3 or more events |
| `wyrm_corr_evil_twin_deauth` | `temporal` | `wyrm_evil_twin`, `wyrm_deauth_flood` | `entities.bssid` | 5m |
| `wyrm_corr_vpn_peer_multi_host` | `value_count` | `wyrm_vpn_auth_failure`, `wyrm_vpn_peer_disconnect` | `entities.peer` | 15m, 3 or more hosts |
| `wyrm_corr_nids_scan_then_exploit` | `temporal_ordered` | `wyrm_nids_scan`, `wyrm_nids_exploit` | `entities.dst_ip` | 10m |

`temporal_ordered` is the Sigma 2.1 name for the ordered temporal correlation
type. Some tooling refers to the same semantics as `ordered_temporal`.

## Registry, fixtures and ownership

`pack.json` is the content registry. It pins:

- `pack_id`, `version`, `sigma_version` and `event_schema_version`
- `files[]` with the SHA-256 of every rule/correlation YAML
- `rules[]` / `correlations[]` with UUID, name, title, source/type, file hash,
  owner and fixture reference
- `fixtures/events.json` with a positive and negative envelope for each atomic
  rule and an event sequence for each correlation
- `deprecated[]` entries (`id`, `date`, `reason`, optional `replaced_by`)
- `compatibility` and `pack_sha256` over all files and the fixture file

Ownership is explicit: atomic `wyrm-*` rules are **wyrmwood** content; the
cross-source correlations are **ocelli**-owned evaluation content. The
`duplicate_policy` forbids Ocelli from re-implementing the atomic wireless
rules; it consumes this pack and owns correlation/case workflow.

Regenerate and verify:

```bash
python scripts/sigma-registry.py --write packaging/sigma
python scripts/sigma-registry.py --check packaging/sigma
```

CI runs `--check`, so a rule edit without a regenerated registry fails the
build. Fixtures are event envelopes only; no credentials or raw captures.

## Consumption by Ocelli

Ocelli reads every `.yml` file in this directory recursively:

1. Documents with `logsource` and `detection` are base rules. Ocelli selects
   them for envelopes whose `source` matches `logsource.service`.
2. Documents with `correlation` are meta rules. Ocelli resolves the referenced
   rule names or ids within the loaded pack and evaluates them with the given
   `group-by`, `timespan` and `condition`.
3. Per the Sigma correlation specification, base rules referenced only by a
   correlation are not emitted as standalone alerts unless `generate: true` is
   set. This pack does not set `generate`, so correlation rules control output.

The pack contains metadata only. Wyrm does not forward honeypot payloads,
credentials, private keys or other secret material, and rules must not select
such fields.

## Linting

Run the local linter before changing the pack:

```bash
python scripts/sigma-lint.py packaging/sigma
```

The linter checks YAML syntax, required metadata, unique ids, names and titles,
title length, allowed `wyrm` sources, correlation types and references, and
Sigma level values. It requires PyYAML, which is included in the `test` extra:

```bash
pip install -e ".[test]"
```

CI runs the same command after installing the test extra.

## Adding rules

- Use a new version 4 UUID for `id` and `status: test` until the rule has been
  validated in production.
- Keep `logsource.product: wyrm` and use one of the services listed above.
- Give base rules a stable lowercase `name` when a correlation may reference
  them.
- Include `description`, `author`, `date`, `references`, `tags`,
  `falsepositives` and `level`.
- Use ATT&CK tags where the behavior maps to a technique and tactic. Operational
  rules such as sensor health use the `wyrm.*` tag namespace.
- Add correlation rules as separate YAML documents with `correlation:` and no
  `detection:` or `logsource:` section.
- Run the linter after every edit.
