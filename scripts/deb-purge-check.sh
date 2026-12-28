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
groupadd --system wyrm
useradd --system --gid wyrm --no-create-home --shell /usr/sbin/nologin wyrm
groupadd --system wyrm-openvpn
useradd --system --gid wyrm-openvpn --no-create-home --shell /usr/sbin/nologin wyrm-openvpn
mkdir -p /opt/wyrm /etc/wyrm /var/lib/wyrm /var/log/wyrm /etc/systemd/system \
  /etc/NetworkManager/conf.d /etc/sysctl.d /etc/modules-load.d /etc/logrotate.d \
  /etc/swanctl/conf.d /etc/swanctl/private /etc/credstore.encrypted \
  /etc/suricata /var/lib/systemd/timers /run/wyrm
touch /etc/wyrm/config.json /var/lib/wyrm/state.db /etc/systemd/system/wyrmd.service \
  /etc/systemd/system/wyrm-vpn.service /etc/systemd/system/wyrm-vpn-watch.service \
  /etc/systemd/system/wyrm-uplink.service /etc/systemd/system/wyrm-uplink-watch.timer \
  /etc/NetworkManager/conf.d/99-wyrm.conf /etc/sysctl.d/99-wyrm-capture.conf \
  /etc/modules-load.d/wyrm-wireguard.conf /etc/logrotate.d/wyrm \
  /etc/swanctl/conf.d/wyrm.conf /etc/swanctl/private/wyrm.psk \
  /etc/credstore.encrypted/wyrm-psk.cred /etc/suricata/suricata-xfrmi.yaml \
  /var/lib/systemd/timers/stamp-wyrm-uplink.timer
mkdir -p /usr/local/bin
printf "#!/bin/sh\nexit 0\n" > /usr/local/bin/systemctl
chmod +x /usr/local/bin/systemctl
sh /tmp/control/postrm purge
test ! -e /opt/wyrm
test ! -e /etc/wyrm
test ! -e /var/lib/wyrm
test ! -e /var/log/wyrm
test ! -e /run/wyrm
test ! -e /etc/systemd/system/wyrmd.service
test ! -e /etc/systemd/system/wyrm-vpn.service
test ! -e /etc/systemd/system/wyrm-vpn-watch.service
test ! -e /etc/systemd/system/wyrm-uplink.service
test ! -e /etc/NetworkManager/conf.d/99-wyrm.conf
test ! -e /etc/swanctl/conf.d/wyrm.conf
test ! -e /etc/credstore.encrypted/wyrm-psk.cred
test ! -e /etc/suricata/suricata-xfrmi.yaml
test ! -e /var/lib/systemd/timers/stamp-wyrm-uplink.timer
! id wyrm >/dev/null 2>&1
! id wyrm-openvpn >/dev/null 2>&1
! getent group wyrm >/dev/null
! getent group wyrm-openvpn >/dev/null
echo purge-cleanup-ok
'
