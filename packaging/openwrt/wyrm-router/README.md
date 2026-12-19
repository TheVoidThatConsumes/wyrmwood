# wyrm-router (OpenWrt enforcer agent)

A tiny ucode CGI for uhttpd that exposes the Wyrmwood action contract on an
OpenWrt router:

```
GET  /cgi-bin/wyrm-router/actions/capabilities
POST /cgi-bin/wyrm-router/actions/block|unblock|deauth|quarantine
GET  /cgi-bin/wyrm-router/actions/<id>
```

It performs typed actions only: nftables block/unblock with a timeout,
hostapd deauth through ubus, and a lockout guard that refuses the gateway,
DNS, local management addresses and the caller's own address. It never runs a
shell string from a caller. Quarantine reports unsupported until a per-client
VLAN/DHCP mechanism exists.

## Requirements

- OpenWrt with `uhttpd` (CGI enabled), `ucode`, `ucode-mod-fs`,
  `ucode-mod-ubus`, `ucode-mod-digest`, `nftables`, `ubus`.
- Root to install. The CGI runs as uhttpd's user (normally root).

## Install (manual)

```sh
scp files/www/cgi-bin/wyrm-router root@ROUTER:/tmp/
ssh root@ROUTER '
  install -m 0755 /tmp/wyrm-router /www/cgi-bin/wyrm-router
  install -d -m 0700 /etc/wyrm-router
  [ -s /etc/wyrm-router/token ] || {
    umask 077; head -c 32 /dev/urandom | base64 > /etc/wyrm-router/token
  }
  chmod 0600 /etc/wyrm-router/token
'
```

Or build it as a package with the included Makefile and the OpenWrt SDK.

## Verify

```sh
TOKEN="$(ssh root@ROUTER cat /etc/wyrm-router/token)"
curl -ks -H "Authorization: Bearer $TOKEN" \
  https://ROUTER/cgi-bin/wyrm-router/actions/capabilities
```

Expected on the reference router: `block`/`unblock`/`deauth` supported,
`quarantine` unsupported.

## Wire Oculi

Configure Oculi's enforcer endpoint with:

- base URL: `https://ROUTER/cgi-bin/wyrm-router/actions`
- bearer token: the contents of `/etc/wyrm-router/token`

Oculi remains the approval UI; the router enforces.

## Limits

- uhttpd terminates TLS; this CGI does not.
- `deauth` uses `hostapd.<iface>` ubus `del_client` (works on the reference
  router; not exercised against a live station during validation).
- Audit is append-only JSONL at `/etc/wyrm-router/audit.jsonl`, not yet
  hash-chained.
- No quarantine VLAN/DHCP backend yet.
- Tested on OpenWrt SNAPSHOT, mipsel_24kc, 56 MB RAM, with a 484 KB overlay:
  keep the install small.
