#!/usr/bin/env bash
# Exercise the deb postrm purge path in a disposable Debian container.
set -euo pipefail
DEB="${1:-}"
[ -n "$DEB" ] && [ -f "$DEB" ] || {
  echo "usage: scripts/deb-purge-check.sh <wyrmwood_<version>_all.deb>" >&2
  exit 2
}
command -v docker >/dev/null 2>&1 || {
  echo "deb-purge-check: docker is required" >&2
  exit 2
}
docker run --rm -v "$(readlink -f "$DEB"):/pkg.deb:ro" debian:12 sh -c '
set -e
dpkg-deb -e /pkg.deb /tmp/control
mkdir -p /opt/wyrm /etc/wyrm /var/lib/wyrm /var/log/wyrm /etc/systemd/system
touch /etc/wyrm/config.json /var/lib/wyrm/state.db /etc/systemd/system/wyrmd.service
printf "#!/bin/sh\nexit 0\n" > /usr/local/bin/systemctl
chmod +x /usr/local/bin/systemctl
sh /tmp/control/postrm purge
test ! -e /opt/wyrm
test ! -e /etc/wyrm
test ! -e /var/lib/wyrm
test ! -e /var/log/wyrm
test ! -e /etc/systemd/system/wyrmd.service
echo purge-cleanup-ok
'
