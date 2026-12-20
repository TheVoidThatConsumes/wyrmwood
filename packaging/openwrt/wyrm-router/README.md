# wyrm-router (OpenWrt enforcer agent)

A tiny ucode CGI for uhttpd that exposes the same action contract as the
Wyrmwood host enforcer on an OpenWrt router:

```
GET  /cgi-bin/wyrm-router/actions/capabilities   -> { ok, capabilities: [...], details }
POST /cgi-bin/wyrm-router/actions/block|unblock|deauth|quarantine
GET  /cgi-bin/wyrm-router/actions/<id>
```

Typed actions only: nftables block/unblock with a TTL, hostapd deauth
through `ubus call hostapd.<iface> del_client`, and a lockout guard that
refuses the gateway, DNS, local management addresses and the caller's own
address. Caller data never reaches a shell string; deauth arguments are
built from a validated MAC and a fixed JSON template. Quarantine reports
unsupported until a per-client VLAN/DHCP mechanism exists.

Mutable state (actions, rate-limit stamps, audit) lives in RAM at
`/var/wyrm-router`; only the 0600 bearer token and audit HMAC key live in
flash, so a small overlay never fills up. The audit is an append-only JSONL
with an HMAC-SHA256 chain; `wyrm-router-verify` checks the chain, including
across the 64 KB rotation boundary.

## Requirements

- OpenWrt with `uhttpd` (CGI enabled), `ucode`, `ucode-mod-fs`,
  `ucode-mod-digest`, `nftables`, `ubus`, and either `opkg` or `apk` for the
  packaged install (the reference router had neither package manager exposed
  and used the manual install).
- Root to install. The CGI runs as uhttpd's user (normally root).

## Install

### As an OpenWrt package (preferred)

```sh
scripts/build-router-ipk.sh --ssh root@ROUTER --install
```

This downloads the matching snapshot SDK, builds `wyrm-router_0.1.0-1_*.ipk`
(or `wyrm-router-0.1.0-r1.apk` on apk-based snapshots) into `dist/`, installs
it with the router's package manager (apk or opkg) and prints the bearer
token. On a machine without the router reachable,
`--target <target>/<subtarget>` builds without installing. Set
`WYRM_ROUTER_SSH_OPTS` for extra ssh options (e.g. the router key).

### Manual (no SDK)

```sh
scp files/www/cgi-bin/wyrm-router files/usr/bin/wyrm-router-verify files/usr/bin/wyrm-router-token root@ROUTER:/tmp/
ssh root@ROUTER '
  mkdir -p /www/cgi-bin /etc/wyrm-router
  cp /tmp/wyrm-router /www/cgi-bin/wyrm-router
  cp /tmp/wyrm-router-verify /tmp/wyrm-router-token /usr/bin/
  chmod 0755 /www/cgi-bin/wyrm-router /usr/bin/wyrm-router-verify /usr/bin/wyrm-router-token
  umask 077
  [ -s /etc/wyrm-router/token ] || ucode -e '\''let fs = require("fs"); let f = fs.open("/dev/urandom", "r"); let b = f.read(32); f.close(); print(b64enc(b), "\n");'\'' > /etc/wyrm-router/token
  [ -s /etc/wyrm-router/audit.key ] || ucode -e '\''let fs = require("fs"); let f = fs.open("/dev/urandom", "r"); let b = f.read(32); f.close(); print(b64enc(b), "\n");'\'' > /etc/wyrm-router/audit.key
  chmod 0700 /etc/wyrm-router
  chmod 0600 /etc/wyrm-router/token /etc/wyrm-router/audit.key
'
```

(The token/audit-key generation uses ucode, a hard dependency, instead of the
`base64` applet, which stripped builds lack.)

## Verify

Automated (shims, safe on the router):

```sh
tests/router/test_router_agent.sh /path/to/ucode        # local ucode build
tests/router/test_router_agent_remote.sh root@ROUTER    # real router
```

Live smoke test:

```sh
TOKEN="$(ssh root@ROUTER cat /etc/wyrm-router/token)"
curl -ks -H "Authorization: Bearer $TOKEN" \
  https://ROUTER/cgi-bin/wyrm-router/actions/capabilities
curl -ks -H "Authorization: Bearer $TOKEN" -d '{"target":"192.0.2.50"}' \
  https://ROUTER/cgi-bin/wyrm-router/actions/block
```

Expected on the reference router: `block`/`unblock`/`deauth` supported,
`quarantine` unsupported. `nft list set inet wyrm_router blocked_ips4`
shows the entry with its timeout; the entry is gone after `unblock`.

Audit chain:

```sh
ssh root@ROUTER wyrm-router-verify
```

## Wire Oculi

In Oculi's enforcer configuration:

- base URL: `https://ROUTER/cgi-bin/wyrm-router/actions`
- bearer token: `ssh root@ROUTER wyrm-router-token` (Oculi stores it in a
  0600 `token_file`, never inline in its config)
- TLS: uhttpd's certificate is signed by a local CA, so pin that CA instead
  of using the system trust store. `sudo wyrm router pair` does it in one
  action (reads the token and CA over SSH, writes Oculi's `wyrm` block and
  verifies capabilities). Manually,
  `scripts/build-router-ipk.sh --ssh root@ROUTER --export-ca` writes
  `router-ca.pem` into the output dir: it exports `/etc/uhttpd-ca.crt` when
  present and falls back to the uhttpd certificate. Point Oculi's
  `wyrm.cafile` at it. The certificate must carry `IP:192.168.1.1` plus the
  router hostnames in its SANs, so verification passes with the URL host.
  If you regenerate the router certificate, include the LAN IP as an IP SAN
  and install the CA at `/etc/uhttpd-ca.crt`.

Oculi remains the approval UI; the router enforces. The router speaks the
same contract as the Wyrmwood host enforcer (`capabilities` list,
`action_id`, `state`, `steps[].step`, `expires_at`, `undo`), so the Oculi
device view works against either endpoint.

Rotate the token (e.g. after it was exposed, or when re-pairing):

```sh
ssh root@ROUTER 'umask 077; ucode -e '\''let fs = require("fs"); let f = fs.open("/dev/urandom", "r"); let b = f.read(32); f.close(); print(b64enc(b), "\n");'\'' > /etc/wyrm-router/token.new && mv /etc/wyrm-router/token.new /etc/wyrm-router/token && chmod 0600 /etc/wyrm-router/token'
```

The agent reads the token on every request, so rotation needs no restart.

## Limits

- uhttpd terminates TLS; this CGI does not.
- `deauth` bans the station for 60 s (`ban_time: 60000` in the del_client
  call) so a kicked client cannot instantly rejoin.
- The audit lives in RAM and is capped at 64 KB (rotated to
  `audit.jsonl.1`); after a reboot only the chain boundary pointer's
  absence is noted, and the flash-stored HMAC key still roots every record
  that survives. Oculi keeps its own per-action audit by id.
- No quarantine VLAN/DHCP backend yet.
- Verified end to end on OpenWrt SNAPSHOT r37515, ramips/mt76x8, mipsel_24kc,
  56 MB RAM, 484 KB overlay: capabilities/auth over the real HTTPS endpoint,
  real nftables block with a 2-minute TTL, unblock, and a live deauth of the
  test tablet on all three radios (kicked, banned for 60 s, reassociated
  after the ban); the audit chain verified after each action. The same
  behavior is covered by `tests/router/test_router_agent.sh` (54 checks),
  runnable locally and on the router.
