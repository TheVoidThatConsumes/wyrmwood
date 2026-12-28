# Wyrmwood 0.6.1 release notes

Status: content summary for the 0.6.1 train.

## Highlights

- **One-command plaintext-chokepoint L7 wiring.** `wyrm nids enable --source
  vpn|mirror` resolves the chokepoint's Suricata EVE path (WireGuard
  `wg0-eve.json`, strongSwan `xfrmi-eve.json`, mirror `/var/log/suricata/eve.json`),
  records `vpn.suricata_interface` when unset, and enables flow/DNS/TLS/HTTP
  metadata. Explicit `--suricata-eve` overrides the preset; enabling without
  `outputs.oculi_url` warns that events stay local in the outbox.
- **The NIDS producer is supervised.** When `nids.enabled` is true, `wyrmd`
  runs `wyrm nids run` as a managed child with backoff and status/doctor
  visibility. Enabling or disabling prints the required `systemctl restart
  wyrmd.service`.
- **VPN L7 deployment and checks wired.** `deploy-host.sh --with-vpn-suricata`
  runs `wyrm nids enable --source vpn` and warns when the Suricata rules file
  is missing (`sudo suricata-update` is not run automatically). `wyrm doctor`
  and the `vpn_suricata` health state check the provider's actual unit
  (`suricata-wg0.service` / `suricata-xfrmi.service`) instead of
  `suricata.service`; `wyrm vpn enable-l7` prints the matching unit and the
  `wyrm nids enable --source vpn` follow-up; `wyrm mirror enable` prints the
  `--source mirror` follow-up.

## Versioning

- Product and `wyrm-common`, `wyrm-ids`, `wyrm-vpn` move to 0.6.1 (component
  patch; all other distributions unchanged).
- Meta-package bounds raise `wyrm-common`, `wyrm-ids`, and `wyrm-vpn` to
  `>=0.6.1,<0.7`.

## Upgrade

- Upgrade the packages, then run `sudo wyrm nids enable --source vpn|mirror`
  (or rerun `deploy-host.sh --with-vpn-suricata`) and restart `wyrmd.service`.
