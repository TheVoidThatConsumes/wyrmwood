# wyrm-vpn

A same-LAN VPN endpoint for WireGuard or IKEv2/strongSwan, with per-device profiles and live verification. Full standalone capability and optional VPN add-on for Wyrmwood.

It manages a same-LAN VPN endpoint with either WireGuard or IKEv2 via
strongSwan:

- per-device client profiles with one-time Android setup sheets, Apple
  `.mobileconfig` files or WireGuard configs/QR codes.
- per-device PSK identities synced by a root timer, with deliberate rotation
  and revocation that terminates the matching IKE_SA.
- mDNS endpoint advertisement (`wyrm.local`) and stable-name handling.
- live tunnel verification (`wyrm vpn verify`) and handshake watching.
- firewall scoping to RFC1918 LANs, without a public relay.

```bash
sudo wyrm vpn android tablet
sudo wyrm vpn ios tablet
sudo wyrm vpn wireguard tablet
sudo wyrm vpn verify
```

Depends only on `wyrm-common`. Requires Python 3.11 or newer. Apache-2.0.
