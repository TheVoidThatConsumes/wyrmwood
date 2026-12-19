# wyrm-uplink

Outbound WireGuard uplink profiles for Wyrmwood.

The uplink is the connection from this host to an upstream endpoint, separate from the downstream VPN that devices use to connect to Wyrmwood. With both in place, connected devices can be routed through the host's uplink.

```bash
wyrm uplink import wg0.conf --country DE
wyrm uplink list
wyrm uplink use de-fra-1
wyrm uplink status
```

Import is strict: it accepts one `[Interface]` and one `[Peer]`, rejects
`PreUp`/`PostUp`/`PreDown`/`PostDown`/`SaveConfig` and `PresharedKey`, 
validates keys, addresses, CIDRs and the endpoint, then stores the private key in a
separate file.

Requires Python 3.11 or newer. Apache-2.0.
