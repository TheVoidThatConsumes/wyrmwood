# Security policy

Wyrm captures raw 802.11 frames from a monitor-mode interface. Treat captured
pcaps and alert logs as sensitive: they can contain MAC addresses, SSIDs and
unencrypted management frames.

## Reporting a vulnerability

Please use GitHub's private security advisory for this repository. Do not open a
public issue with exploit details.

## Operational safety

- Only monitor networks you own or are explicitly authorised to test.
- The live deauth test requires `--i-own-this-ap`; do not remove that guard.
- Do not run Wyrm on an interface that carries your only network connection.
- Keep `/etc/wyrm/config.json` at `0640` or stricter. It should never contain a
  Wi-Fi password.
- Sink credentials (Oculi bearer token, Elastic API key, webhook URL) live in
  the config. Prefer localhost/VPN transport and TLS; verify Oculi's CA rather
  than disabling verification outside a local lab.

## CVE response

This process covers the Wyrm sensor, the versioned event envelope and the
`wyrmwood-sigma` content pack. Wyrm is a same-LAN/offline-first tool: there is
no Wyrm-operated public relay and no cross-network forwarding. A report that
depends on exposing the sensor directly to the public internet is still
welcome, but the supported deployment boundary is the one recorded in
`packaging/compatibility.json`.

### Private report

Use GitHub's private security advisory for this repository. Include the
affected version, platform, relevant configuration with secrets removed,
reproduction steps and expected impact. Do not attach real pcaps, credentials
or unredacted MAC addresses/SSIDs. Do not open a public issue with exploit
details.

### Triage

Maintainers aim to acknowledge a private report within three business days.
Triage confirms the affected versions, reproduces the issue where possible,
assigns a qualitative severity, and decides whether a CVE is warranted. A CVE
is requested through GitHub's CNA workflow when the issue affects a released
version and users need a stable identifier. Reports outside the security scope
are answered privately with the reasoning; they are not disclosed as
advisories.

### Supported versions

The support window is ratified in `packaging/compatibility.json` and applies
to the Wyrm sensor, the event envelope, the content-pack contract and the
configuration schema:

| Version | Support | Security fixes until |
|---|---|---|
| 0.8.x (current minor) | Full: security, critical and regression fixes | Superseded minor + 6 months |
| 0.7.x (previous minor) | Security fixes only | 2027-06-28 |
| 0.6.x | Security fixes only | 2027-06-28 |
| 0.5.x | Security fixes only | 2027-06-25 |
| 0.4.x | Security fixes only | 2027-06-22 |
| 0.3.x | Security fixes only | 2027-06-07 |
| ≤ 0.2.x | End of life | None guaranteed; advisories and mitigations only |

The latest minor receives full support. When a new minor ships, the previous
minor moves to security-only support for six months, then to end of life.
Patch releases within a minor do not restart that clock. A compatibility
surface (event schema, Sigma/content-pack contract, configuration schema or
public control API) is deprecated with at least **90 days** notice and one
minor release, whichever is longer; security removals follow the advisory
exception. No LTS program or LTS dates are offered. This policy is reviewed
at each minor release (last: 0.8.0) and is not an LTS commitment.

### LAN name discovery is unauthenticated

`wyrm.local` is published over multicast DNS. mDNS has no authentication: a
rogue host on the same L2 can answer for the name, spoof an address, or cause a
name conflict. The built-in responder implements A-record answering only; it
does not implement RFC 6762 probing/conflict resolution. Treat the name as a
convenience, not a trust anchor:

- WireGuard profiles pin the peer public key, so a name-spoofing host cannot
  complete the tunnel without the matching key.
- IKEv2 profiles authenticate with the per-profile PSK; an impostor without it
  can disrupt availability but cannot complete authentication.
- An explicit `wyrm.lan` record inherits the trust of the DNS server that
  serves it.
- No cross-network or public-resolution claim is made.

### IKEv2 credential model

PSK road-warrior mode uses one PSK for all clients. EAP mode uses one shared
username/password with `unique=replace`. Neither provides per-device
revocation; use per-peer public-key connections for that. The generated
self-signed certificate now carries a SAN and `serverAuth` EKU, but clients
must still trust it explicitly or through a local CA.

### Outbound uplink (part of `wyrm-vpn`)

The outbound uplink is part of `wyrm-vpn` (`wyrm vpn up`; advanced controls
under `wyrm vpn uplink ...`). The former standalone `wyrm-uplink`
distribution and top-level `wyrm uplink` command were removed in 0.8.0.
The uplink is opt-in (`uplink.enabled=false` by default). Its keys, WARP
device metadata, rendered OpenVPN profiles, and live state live in a
root-only `0700` directory (`/var/lib/wyrm/wyrm-uplink`) outside the
group-writable service state root. Imported OpenVPN profiles are strictly
allowlisted, revalidated by hash at apply time, and run with privilege
dropping to the dedicated `wyrm-openvpn` account where available.

The zero-input default upstream is Cloudflare WARP through its **unofficial**
client API. Cloudflare does not officially support third-party WireGuard
clients, may rate-limit or change the API, and describes WARP as not designed
to hide identity. WARP is therefore a convenience/free egress default, not an
anonymity or availability guarantee. Host DNS is unchanged by default
(`uplink.dns_policy="unchanged"`); an operator can explicitly opt into
`dns_policy="tunnel"`, which configures systemd-resolved per-link or backs up
and rewrites a regular `/etc/resolv.conf` (restored on down/failure/uninstall)
and drops non-loopback/non-tunnel DNS and DoT in the owned nftables output
chain. This protects port 53/853 resolver paths but is not a claim about
DNS-over-HTTPS on 443. `uplink.kill_switch=true` adds fail-closed nftables
output/forward rules (requires nftables). See `docs/REFERENCE.md` for details.

### Cyber Resilience Act (EU) readiness

Where Regulation (EU) 2024/2847 (Cyber Resilience Act) applies to a
manufacturer placing Wyrmwood on the EU market, actively exploited
vulnerability and severe incident reporting obligations have applied since
11 September 2026 (24-hour early warning, 72-hour notification and follow-up
report through the CRA Single Reporting Platform), with the main obligations
applying from 11 December 2027. This policy uses GitHub private advisories as
the intake path; maintainers should assess whether their distribution model
falls under manufacturer or open-source-steward obligations and route required
notifications to the designated CSIRT/ENISA platform. Open-source projects that
are not market manufacturers should still follow the coordinated-disclosure
and advisory-log process above.

### Forwarding and coverage limits

`vpn.nat` is opt-in. It permits tunnel clients to reach routes the host can
reach; scope destinations with the host firewall. Capture follows one channel
at a time; a single-radio sensor does not cover every channel simultaneously.

### Update trust anchor

`wyrm update` verifies releases with the Ed25519 key pinned at
`/etc/wyrm/wyrm-release-ed25519.pub`. It does not fall back to a key in the
current directory or repository. The 0.3.0 bootstrap operator must verify the
published key fingerprint out of band before installing it; the no-arg
bootstrap also checks the repository key against the fingerprint pinned in
`packaging/deploy-host.sh`. Release checks
cover the signed `SHA256SUMS` manifest and the exact tarball hash.

### Fix and advisory log

Fixes are prepared on a private branch where possible, with a regression test
that fails before the fix. The signed release and verification steps are in
`RELEASING.md`. Every published advisory gets an entry in
`packaging/advisories.json` no later than publication; that log starts empty
and defines the required fields (`id`, `cve`, `title`, `severity`,
`affected_versions`, `fixed_versions`, `reported`, `disclosed`, `credit`,
`references`, `advisory_url`). Private reports that are still embargoed are not
written to the public log.

### Disclosure timeline

The target is coordinated disclosure 90 days after the private report, or
earlier if a fix and advisory are ready and the reporter agrees. The deadline
may be extended for active exploitation, difficult upgrades or coordinated
multi-party fixes; the reason and new target are recorded in the advisory.
Maintainers may publish an out-of-band advisory for a critical issue that is
already being exploited. Reporters are asked to coordinate publication with
the advisory; if maintainers miss the agreed deadline, the reporter may
publish after giving notice.

### Credit

Reporters are credited by name or handle in the advisory unless they ask to
remain anonymous. Co-reporters, affected upstream projects and maintainers who
helped with the fix or verification are credited when they agree. Credit does
not imply endorsement of the report or of the reporter's other work.
