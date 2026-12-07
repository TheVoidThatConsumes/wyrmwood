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
- Sink credentials (Ocelli bearer token, Elastic API key, webhook URL) live in
  the config. Prefer localhost/VPN transport and TLS; verify Ocelli's CA rather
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

Security fixes are issued for the versions listed in
`packaging/compatibility.json`. The support window is explicitly marked there
as undecided: the placeholder is "current minor + previous minor". No LTS
program or LTS dates have been announced, and none should be inferred. Until
the support window is ratified, treat the latest patch release of the current
minor as the supported target. Older releases may receive a mitigation note,
but backports are not guaranteed.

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
