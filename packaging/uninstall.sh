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
  wyrm-capture.service
  wyrm-detector.service
  wyrm-outbox.service
  wyrm-health.service
  wyrm-health.timer
  wyrm-monitor.service
  wyrm-monitor.timer
  wyrm-retention.service
  wyrm-retention.timer
)

systemctl disable --now "${UNITS[@]}" 2>/dev/null || true
for unit in "${UNITS[@]}"; do
  rm -f "/etc/systemd/system/$unit"
done
rm -f /usr/local/bin/wyrm
rm -f /etc/NetworkManager/conf.d/99-wyrm.conf
systemctl reload NetworkManager 2>/dev/null || true
systemctl daemon-reload

if [ "$PURGE" -eq 1 ]; then
  rm -rf /opt/wyrm /etc/wyrm /var/lib/wyrm /var/log/wyrm
  if id wyrm >/dev/null 2>&1; then
    userdel wyrm 2>/dev/null || true
  fi
  if getent group wyrm >/dev/null 2>&1; then
    groupdel wyrm 2>/dev/null || true
  fi
  echo "wyrm: removed services, config, data and user"
else
  echo "wyrm: removed services (kept /etc/wyrm and /var/lib/wyrm)"
fi
