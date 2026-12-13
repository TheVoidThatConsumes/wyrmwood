# Support

Wyrmwood is same-LAN, offline-first software. Support is best effort and
community-based unless a commercial agreement says otherwise.

## Where to get help

- **Bugs and questions:** open an issue in the project repository
  (`TheVoidThatConsumes/wyrmwood` on GitHub).
- **Security vulnerabilities:** do not open a public issue. Use GitHub's
  private security advisory, as described in [SECURITY.md](SECURITY.md).
- **Before asking:** run `sudo wyrm doctor` and include its output (it contains
  no secrets) plus `wyrm --version`, your OS, and the adapter/driver.

## What is supported

- Linux with systemd, the full sensor.
- macOS and Windows scan-only base mode.
- Python 3.11-3.14 for the CLI and offline wheelhouse (x86_64 manylinux).
- Same-LAN deployments only: no public relay, no cross-network forwarding.

Hardware support depends on the adapter and driver; see the hardware matrix in
the README. "Not validated" is not the same as "supported".

## Upgrades and rollback

```bash
sudo wyrm update                 # newest signed release
sudo bash packaging/deploy-host.sh <previous-commit>   # roll back code
```

Config migrations keep a timestamped backup under `/etc/wyrm/`; restore it
before reinstalling an older build. `wyrm config-migrate --check` shows the
pending change and `--rollback` reverts the last migration.

## What is not offered

- Public ingress, relay or cloud hosting of your sensor.
- Guaranteed response times without a support contract.
- Recovery of secrets that were never stored (one-time VPN profile artifacts).
