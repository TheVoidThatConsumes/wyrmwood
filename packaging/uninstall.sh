#!/usr/bin/env bash
# Remove wyrm services. Add --purge to delete config, data and the service user.
set -euo pipefail

PURGE=0
if [ "${1:-}" = "--purge" ]; then
  PURGE=1
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "wyrm: run as root: sudo $0 [--purge]" >&2
  exit 1
fi

UNITS=(
  wyrmd.service
  wyrm-control.service
  wyrm-capture.service
  wyrm-detector.service
  wyrm-outbox.service
  wyrm-health.service
  wyrm-health.timer
  wyrm-monitor.service
  wyrm-monitor.timer
  wyrm-retention.service
  wyrm-retention.timer
  wyrm-vpn.service
  wyrm-vpn-watch.service
  wyrm-vpn-verify.service
  wyrm-vpn-verify.timer
  wyrm-vpn-secrets.service
  wyrm-vpn-secrets.timer
  wyrm-uplink.service
  wyrm-uplink-watch.service
  wyrm-uplink-watch.timer
  wyrm-honeypot.service
  wyrm-canary.service
  wyrm-enforcer.service
  suricata-xfrmi.service
  suricata-wg0.service
)

# Wyrm's strongSwan connection lives outside /etc/wyrm. Read the configured
# directory before the CLI/config are removed so custom config_dirs work too.
SWANCTL_DIR="/etc/swanctl/conf.d"
SWANCTL_PSK="/etc/swanctl/private/wyrm.psk"
if [ -f /etc/wyrm/config.json ]; then
  SWANCTL_DIR="$(python3 -c 'import json; print((json.load(open("/etc/wyrm/config.json")).get("vpn", {}).get("strongswan", {}).get("config_dir") or "/etc/swanctl/conf.d"))' 2>/dev/null || echo /etc/swanctl/conf.d)"
  SWANCTL_PSK="$(python3 -c 'import json; print((json.load(open("/etc/wyrm/config.json")).get("vpn", {}).get("strongswan", {}).get("psk_file") or "/etc/swanctl/private/wyrm.psk"))' 2>/dev/null || echo /etc/swanctl/private/wyrm.psk)"
fi

# Remove the opt-in WireGuard interface before deleting the CLI. This is a
# no-op when VPN is disabled and never touches non-WireGuard interfaces.
if [ -x /usr/local/bin/wyrm ] && [ -f /etc/wyrm/config.json ]; then
  /usr/local/bin/wyrm vpn down >/dev/null 2>&1 || true
  /usr/local/bin/wyrm uplink down >/dev/null 2>&1 || true
fi
# If uplink down could not restore a managed resolv.conf, restore its raw
# backup before deleting /var/lib/wyrm so uninstall never leaves DNS pinned
# at an unreachable tunnel resolver.
if [ -f /var/lib/wyrm/wyrm-uplink/resolv.conf.orig ] && [ -f /etc/resolv.conf ] && [ ! -L /etc/resolv.conf ]; then
  cp /var/lib/wyrm/wyrm-uplink/resolv.conf.orig /etc/resolv.conf
fi

systemctl disable --now "${UNITS[@]}" 2>/dev/null || true
for unit in "${UNITS[@]}"; do
  rm -f "/etc/systemd/system/$unit"
done
rm -f /usr/local/bin/wyrm
rm -f /etc/NetworkManager/conf.d/99-wyrm.conf
rm -f /etc/logrotate.d/wyrm
rm -f /etc/sysctl.d/99-wyrm-capture.conf
rm -f /etc/modules-load.d/wyrm-wireguard.conf
rm -f /etc/suricata/suricata-xfrmi.yaml /etc/suricata/suricata-wg0.yaml
rm -f "$SWANCTL_DIR/wyrm.conf" "$SWANCTL_DIR/wyrm-secrets.conf" "$SWANCTL_PSK"
rm -f /etc/credstore.encrypted/wyrm-psk.cred
rm -f /etc/systemd/system/wyrm-vpn.service.d/10-wyrm-psk.conf
rmdir /etc/systemd/system/wyrm-vpn.service.d 2>/dev/null || true
rm -rf /run/wyrm
rm -f /var/lib/systemd/timers/stamp-wyrm-*.timer /var/lib/systemd/timers/stamp-wyrm-*.service
rm -rf /opt/wyrm
systemctl reload NetworkManager 2>/dev/null || true
systemctl daemon-reload
sysctl --system >/dev/null 2>&1 || true

if [ "$PURGE" -eq 1 ]; then
  rm -rf /etc/wyrm /var/lib/wyrm /var/log/wyrm
  if id wyrm >/dev/null 2>&1; then
    userdel wyrm 2>/dev/null || true
  fi
  if getent group wyrm >/dev/null 2>&1; then
    groupdel wyrm 2>/dev/null || true
  fi
  if id wyrm-openvpn >/dev/null 2>&1; then
    userdel wyrm-openvpn 2>/dev/null || true
  fi
  if getent group wyrm-openvpn >/dev/null 2>&1; then
    groupdel wyrm-openvpn 2>/dev/null || true
  fi
  echo "wyrm: removed services, config, data and user"
  echo "wyrm: kept /etc/wireguard (VPN keys are user data)"
else
  echo "wyrm: removed services; kept /etc/wyrm, /var/lib/wyrm and /var/log/wyrm"
  echo "wyrm: use --purge to explicitly delete config and state"
fi
