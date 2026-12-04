#!/usr/bin/env bash
# Build a Wyrmwood .deb (wraps packaging/install.sh in postinst).
#
# A convenience package for Debian/Kali/Ubuntu: installing it runs the
# installer with --allow-default-interface (the operator still chooses the
# interface/channel via the installer flags or edits /etc/wyrm/config.json).
# Airtight deployments should prefer signed releases + deploy-host.sh.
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
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/opt/wyrm/wyrm-src" "$STAGE/DEBIAN"
git -C "$SRC_REPO" archive --format=tar HEAD | tar -x -C "$STAGE/opt/wyrm/wyrm-src"

cat > "$STAGE/DEBIAN/control" <<EOF
Package: wyrmwood
Version: $VERSION
Section: net
Priority: optional
Architecture: all
Depends: python3, python3-venv, python3-pip, tcpdump, iw, wireless-regdb, libpcap0.8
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
bash /opt/wyrm/wyrm-src/packaging/install.sh --allow-default-interface || true
EOF
chmod 0755 "$STAGE/DEBIAN/postinst"

mkdir -p "$DIST"
OUT="$DIST/wyrmwood_${VERSION}_all.deb"
dpkg-deb --build "$STAGE" "$OUT"
cat <<EOF
deb: $OUT
install: sudo dpkg -i $OUT
  (then edit /etc/wyrm/config.json for your interface/channel/Ocelli)
EOF
