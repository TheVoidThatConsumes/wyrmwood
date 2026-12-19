# Router agent tests

`test_router_agent.sh` exercises the OpenWrt enforcer CGI end to end without
touching the network: `nft`, `ip` and `ubus` are shimmed with shell scripts
that record their invocations, and the CGI runs under a local `ucode`.

It covers: the action contract shape (capabilities list + details, flattened
action objects with `action_id`/`state`/`steps[].step`/`expires_at`), bearer
auth, JSON/TTL/target validation, the lockout guard (router IP, loopback,
caller IP, gateway MAC), block/unblock nft scripts, deauth via
`ubus call hostapd.<iface> del_client`, the 429 rate limit, and the
HMAC-chained audit: a pristine chain verifies, a tampered record is caught,
and rotation to `audit.jsonl.1` keeps the chain verifiable across the
boundary.

## Local run (needs a ucode interpreter)

Fedora/other distros rarely package ucode. Build one:

```sh
# one-time toolchain setup (json-c, libmd, libubox, ucode) into /tmp/ucode-dist
sudo dnf install -y git gcc make cmake   # or your distro equivalent
git clone --depth 1 https://github.com/jow-/libubox.git /tmp/libubox
# ... build json-c, libmd, libubox, ucode with -DCMAKE_INSTALL_PREFIX=/tmp/ucode-dist
# see scripts/ucode-toolchain.sh for the exact sequence
```

then:

```sh
tests/router/test_router_agent.sh /tmp/ucode-dist/bin/ucode
```

## Remote run (on the router)

```sh
tests/router/test_router_agent_remote.sh root@ROUTER
```

This uploads the CGI, the verifier and the suite to `/tmp/wyrm-router-tests`
and runs the identical checks with the router's own ucode, busybox and PATH.
It does not install anything and does not modify nftables or hostapd state.
