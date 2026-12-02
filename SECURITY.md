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
