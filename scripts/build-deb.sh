#!/usr/bin/env bash
# Build a Wyrmwood .deb (wraps packaging/install.sh in postinst).
#
# A convenience package for Debian/Kali/Ubuntu: installing it runs the
# installer, which refuses to take the default uplink into monitor mode.
# Use --interface only when the automatic choice needs help. Airtight
# deployments should prefer signed releases + deploy-host.sh.
set -euo pipefail

SRC_REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$SRC_REPO/dist"

if ! command -v dpkg-deb >/dev/null 2>&1; then
  echo "build-deb: dpkg-deb is required" >&2
  exit 1
fi
if ! git -C "$SRC_REPO" diff --quiet --exit-code; then
  echo "build-deb: working tree is dirty; commit or stash first" >&2
  exit 1
fi

VERSION="$(python3 -c "import tomllib,sys; print(tomllib.load(open('$SRC_REPO/pyproject.toml','rb'))['project']['version'])")"
STAGE="$(mktemp -d /tmp/wyrm-deb.XXXXXX)"
chmod 0755 "$STAGE"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/opt/wyrm/wyrm-src" "$STAGE/DEBIAN"
# Product payload only: never ship research/, tests/, docs/, scripts/, or
# build artifacts inside the .deb.
git -C "$SRC_REPO" archive --format=tar HEAD -- \
  pyproject.toml README.md LICENSE requirements.lock packaging src \
  | tar -x -C "$STAGE/opt/wyrm/wyrm-src"
chmod -R u=rwX,go=rX "$STAGE/opt"
rm -rf "$STAGE/opt/wyrm/wyrm-src/packaging/deb"
if [ -d "$SRC_REPO/dist/wheelhouse" ]; then
  cp -a "$SRC_REPO/dist/wheelhouse" "$STAGE/opt/wyrm/wyrm-src/wheelhouse"
fi
for forbidden in research tests docs scripts build dist; do
  if [ -e "$STAGE/opt/wyrm/wyrm-src/$forbidden" ]; then
    echo "build-deb: refusing to package $forbidden" >&2
    exit 1
  fi
done

cat > "$STAGE/DEBIAN/control" <<EOF
Package: wyrmwood
Version: $VERSION
Section: net
Priority: optional
Architecture: all
Depends: python3, python3-venv, python3-pip, tcpdump, iw, wireless-regdb, libpcap0.8, wireguard-tools, ieee-data
Recommends: tshark
Maintainer: Wyrmwood contributors
Description: 802.11 wireless intrusion detection sensor
 A small, installable 802.11 intrusion detection sensor for Linux:
 monitor-mode capture, management-frame flood/evil-twin/PMF detection,
 device timelines, opt-in WireGuard VPN and passive honeypot, and Ocelli
 SIEM delivery.
EOF

cat > "$STAGE/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
# Never allow the default uplink to be taken into monitor mode implicitly.
# The deb's Depends already installed the system packages; skipping them here
# avoids fighting dpkg for the frontend lock while postinst is still running.
if ! bash /opt/wyrm/wyrm-src/packaging/install.sh --skip-packages; then
  echo "wyrmwood: setup incomplete; use a dedicated monitor adapter and run:"
  echo "          sudo /opt/wyrm/wyrm-src/packaging/install.sh --skip-packages --interface wlan1"
  exit 1
fi
EOF
chmod 0755 "$STAGE/DEBIAN/postinst"

cat > "$STAGE/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
# On upgrade the new package's postinst reinstalls and restarts everything;
# running the uninstaller here would destroy deployment secrets (sealed PSK
# credential, service drop-in, runtime secrets). Only clean up on remove.
if [ "$1" = "upgrade" ]; then
  exit 0
fi
if [ -x /opt/wyrm/wyrm-src/packaging/uninstall.sh ]; then
  if [ "$1" = "purge" ]; then
    bash /opt/wyrm/wyrm-src/packaging/uninstall.sh --purge || true
  else
    bash /opt/wyrm/wyrm-src/packaging/uninstall.sh || true
  fi
fi
exit 0
EOF
chmod 0755 "$STAGE/DEBIAN/prerm"

cat > "$STAGE/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "purge" ]; then
  systemctl disable --now wyrmd.service wyrm-vpn-verify.timer 2>/dev/null || true
  rm -rf /opt/wyrm /etc/wyrm /var/lib/wyrm /var/log/wyrm
  rm -f /etc/systemd/system/wyrm*.service /etc/systemd/system/wyrm*.timer
  rm -f /etc/systemd/system/wyrm-vpn.service.d/10-wyrm-psk.conf
  rmdir /etc/systemd/system/wyrm-vpn.service.d 2>/dev/null || true
  rm -f /etc/NetworkManager/conf.d/99-wyrm.conf
  rm -f /etc/sysctl.d/99-wyrm-capture.conf
  rm -f /etc/logrotate.d/wyrm
  rm -f /etc/swanctl/wyrm.conf /etc/swanctl/wyrm-secrets.conf
  systemctl daemon-reload 2>/dev/null || true
  userdel wyrm 2>/dev/null || true
  groupdel wyrm 2>/dev/null || true
fi
exit 0
EOF
chmod 0755 "$STAGE/DEBIAN/postrm"

mkdir -p "$DIST"
OUT="$DIST/wyrmwood_${VERSION}_all.deb"
dpkg-deb --root-owner-group --build "$STAGE" "$OUT"
cat <<EOF
deb: $OUT
install: sudo apt install "$OUT"
  (the installer picks wlan1 by default; pass --interface if needed)
EOF
