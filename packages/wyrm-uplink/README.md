# wyrm-uplink

Outbound WireGuard uplink profiles for Wyrmwood, with pinned endpoints and
sticky country selection.

The uplink is the connection from this host to an upstream VPN endpoint. It is
separate from the downstream VPN that devices use to connect to Wyrmwood. With
both in place, connected devices can be routed through the host's uplink.

```bash
wyrm uplink import wg0.conf --country DE
wyrm uplink list
wyrm uplink use de-fra-1
wyrm uplink status
```

Import is strict: it accepts one `[Interface]` and one `[Peer]`, rejects
`PreUp`/`PostUp`/`PreDown`/`PostDown`/`SaveConfig` and `PresharedKey`, validates
keys, addresses, CIDRs and the endpoint, and stores the private key in a
separate `0600` file. It never calls `wg-quick` and never re-resolves an
endpoint on every reconnect; the resolved address is pinned at import.

Requires Python 3.11 or newer. Apache-2.0.
