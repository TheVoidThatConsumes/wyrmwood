#!/usr/bin/env bash
# Wyrmwood host deployment — update-only.
#
# Reinstalls the code into /opt/wyrm/venv, refreshes systemd units, migrates
# the config schema, restarts wyrmd, and verifies. It does NOT:
#   - install apt packages (use packaging/install.sh for first-time installs)
#   - change the service model (wyrmd stays the supervisor; legacy units
#     remain installed but disabled, matching WYRMD-HOST-ACTIVATION.md)
#   - touch Suricata, Ocelli, wlan0, NetworkManager, routes, NAT, firewall,
#     or the honeypot configuration values
#
# Usage (as root):
#   sudo bash scripts/deploy-host.sh [--with-vpn-suricata] [GIT-REF]
#   sudo bash scripts/deploy-host.sh --release dist/wyrmwood-X.tar.gz --verify <minisign.pub> [--verify-openssl <ed25519.pub>] [--with-vpn-suricata]
#
# --with-vpn-suricata also installs and starts the second Suricata instance
# that watches the VPN concentrator tunnel (wg0) for full L7 of VPN peers.
#
# GIT-REF pins the exact tested commit to deploy; default is HEAD. Never
# deploy an in-progress working tree: the script exports the ref with
# git archive, so uncommitted work is never included. --release + --verify
# deploys a signed release tarball instead (scripts/release.sh builds and
# signs them on the offline signing host); when the trusted key exists at
# /etc/wyrm/deploy-minisign.pub, unsigned deploys warn loudly.
#
# --verify-openssl adds the OpenSSL Ed25519 check: after the minisign check,
# SHA256SUMS.sig is verified against SHA256SUMS with the given .pub PEM. The
# manifest is taken from next to the tarball when present (the dist/ layout),
# otherwise from the extracted release root. A mismatch aborts the deploy; a
# missing signature file warns. The optional SHA256SUMS.mldsa.sig (ML-DSA-65)
# is verified manually, not by this script.
set -euo pipefail

REF=""
RELEASE=""
RELEASE_DIR=""
VERIFY_KEY="${WYRM_DEPLOY_PUBKEY:-/etc/wyrm/deploy-minisign.pub}"
OPENSSL_VERIFY_KEY=""
WITH_VPN_SURICATA=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --with-vpn-suricata) WITH_VPN_SURICATA=1; shift ;;
    --release) RELEASE="${2:?missing tarball}"; shift 2 ;;
    --verify) VERIFY_KEY="${2:?missing public key}"; shift 2 ;;
    --verify-openssl) OPENSSL_VERIFY_KEY="${2:?missing public key PEM}"; shift 2 ;;
    -*) echo "unknown argument: $1" >&2; exit 2 ;;
    *) REF="$1"; shift ;;
  esac
done
if [ -z "$REF" ]; then
  REF="HEAD"
fi
if [ -n "$OPENSSL_VERIFY_KEY" ] && [ -z "$RELEASE" ]; then
  echo "wyrm: --verify-openssl requires --release <tarball>" >&2
  exit 2
fi
SRC_REPO="${WYRM_SRC_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
STAGE="$(mktemp -d /tmp/wyrm-deploy.XXXXXX)"
VENV="/opt/wyrm/venv"
CONFIG="/etc/wyrm/config.json"

if [ "$(id -u)" -ne 0 ]; then
  echo "wyrm: run as root: sudo bash $0 [ref]" >&2
  exit 1
fi
if [ -n "$RELEASE" ]; then
  if [ ! -f "$RELEASE" ]; then
    echo "wyrm: release tarball not found: $RELEASE" >&2
    exit 2
  fi
  RELEASE_DIR="$(cd "$(dirname "$RELEASE")" && pwd)"
  if [ ! -f "$VERIFY_KEY" ]; then
    echo "wyrm: --release requires --verify <minisign public key> (got: $VERIFY_KEY)" >&2
    exit 2
  fi
  if ! command -v minisign >/dev/null 2>&1; then
    echo "wyrm: minisign is required for release verification" >&2
    exit 2
  fi
  if [ -n "$OPENSSL_VERIFY_KEY" ]; then
    if [ ! -f "$OPENSSL_VERIFY_KEY" ]; then
      echo "wyrm: OpenSSL public key not found: $OPENSSL_VERIFY_KEY" >&2
      exit 2
    fi
    if ! command -v openssl >/dev/null 2>&1; then
      echo "wyrm: openssl is required for --verify-openssl" >&2
      exit 2
    fi
  fi
else
  if ! git -C "$SRC_REPO" rev-parse --verify "$REF" >/dev/null 2>&1; then
    echo "wyrm: unknown ref: $REF" >&2
    exit 2
  fi
  if [ -f "$VERIFY_KEY" ]; then
    echo "  warning: trusted key at $VERIFY_KEY but deploying unsigned $REF"
    echo "           deploy a signed release with: --release <tarball> --verify $VERIFY_KEY"
  fi
fi
if [ ! -x "$VENV/bin/wyrm" ]; then
  echo "wyrm: $VENV not found; run packaging/install.sh first" >&2
  exit 2
fi

trap 'rm -rf "$STAGE"' EXIT

if [ -n "$RELEASE" ]; then
  echo "[1/6] verifying and extracting signed release $RELEASE"
  minisign -V -x "$RELEASE.minisig" -m "$RELEASE" -p "$VERIFY_KEY"
  mkdir -p "$STAGE"
  tar -xzf "$RELEASE" --strip-components=1 -C "$STAGE"
  if [ -n "$OPENSSL_VERIFY_KEY" ]; then
    SUMS_DIR=""
    if [ -f "$RELEASE_DIR/SHA256SUMS" ]; then
      SUMS_DIR="$RELEASE_DIR"
    elif [ -f "$STAGE/SHA256SUMS" ]; then
      SUMS_DIR="$STAGE"
    fi
    if [ -z "$SUMS_DIR" ]; then
      echo "  warning: SHA256SUMS not found next to the tarball or in the extracted release; OpenSSL signature not checked" >&2
    elif [ ! -f "$SUMS_DIR/SHA256SUMS.sig" ]; then
      echo "  warning: SHA256SUMS.sig not found in $SUMS_DIR; OpenSSL signature not checked" >&2
    else
      echo "  verifying SHA256SUMS.sig (Ed25519) with $OPENSSL_VERIFY_KEY"
      if ! openssl pkeyutl -verify -rawin -pubin -inkey "$OPENSSL_VERIFY_KEY" -in "$SUMS_DIR/SHA256SUMS" -sigfile "$SUMS_DIR/SHA256SUMS.sig"; then
        echo "wyrm: OpenSSL signature verification failed for $SUMS_DIR/SHA256SUMS" >&2
        exit 1
      fi
    fi
  fi
else
  echo "[1/6] exporting ref $REF (uncommitted work is excluded)"
  git -C "$SRC_REPO" archive --format=tar "$REF" | tar -x -C "$STAGE"
fi

echo "[2/6] recording current version for rollback"
"$VENV/bin/pip" show wyrm 2>/dev/null | sed -n 's/^Version: /previous-version: /p' \
  | tee /tmp/wyrm-previous-version.txt || true
"$VENV/bin/pip" freeze > /tmp/wyrm-previous-freeze.txt || true
"$VENV/bin/wyrm" upgrade --check --config "$CONFIG" >/tmp/wyrm-upgrade-check.json || true

echo "[3/6] installing code into $VENV"
"$VENV/bin/pip" install --no-cache-dir --upgrade "$STAGE" | tail -3

echo "[4/6] installing systemd units and reloading"
install -m 0644 "$STAGE"/packaging/*.service "$STAGE"/packaging/*.timer /etc/systemd/system/
install -m 0644 "$STAGE"/packaging/99-wyrm-capture.conf /etc/sysctl.d/99-wyrm-capture.conf
sysctl -p /etc/sysctl.d/99-wyrm-capture.conf >/dev/null 2>&1 || true
# ReadWritePaths in the units must exist or systemd fails namespace setup
# (status=226). The mirror spool is the one directory that may be missing on
# hosts deployed before the mirror feature existed.
install -d -m 0750 -o wyrm -g wyrm /var/lib/wyrm/mirror
systemctl daemon-reload

if [ "$WITH_VPN_SURICATA" = "1" ]; then
  install -m 0644 "$STAGE"/packaging/suricata-wg0.yaml /etc/suricata/suricata-wg0.yaml
  install -m 0644 "$STAGE"/packaging/suricata-wg0.service /etc/systemd/system/
  install -m 0644 "$STAGE"/packaging/suricata-xfrmi.yaml /etc/suricata/suricata-xfrmi.yaml
  install -m 0644 "$STAGE"/packaging/suricata-xfrmi.service /etc/systemd/system/
  systemctl daemon-reload
  # wg0 Suricata is only meaningful for the WireGuard provider. On strongSwan
  # hosts it loads a full ruleset for an unused interface and starves the
  # xfrmi/main capture rings. Keep it disabled there.
  if "$VENV/bin/python" -c 'import json,sys; cfg=json.load(open(sys.argv[1])); sys.exit(0 if cfg.get("vpn", {}).get("provider") == "wireguard" else 1)' "$CONFIG" 2>/dev/null; then
    systemctl enable --now suricata-wg0.service || \
      echo "  warning: suricata-wg0 did not start; check rules and wg0"
  else
    systemctl disable --now suricata-wg0.service >/dev/null 2>&1 || true
  fi
  # xfrmi42 is created by `wyrm vpn apply` in [6/6]; suricata-xfrmi is
  # installed here and started there, once the netdev exists.
fi

echo "[5/6] migrating config (timestamped backup is automatic)"
"$VENV/bin/wyrm" upgrade --config "$CONFIG"

echo "[6/6] restarting wyrmd and verifying"
systemctl restart wyrmd.service
# strongSwan has no WireGuard handshake state to watch; leaving the
# WireGuard-only watcher enabled makes it restart-loop. Disable it for this
# provider (the unit stays installed for WireGuard installs).
if "$VENV/bin/python" -c 'import json,sys; cfg=json.load(open(sys.argv[1])); sys.exit(0 if cfg.get("vpn", {}).get("provider") == "strongswan" else 1)' "$CONFIG" 2>/dev/null; then
  systemctl disable --now wyrm-vpn-watch.service >/dev/null 2>&1 || true
fi
# Restart the standalone opt-in workers too — but only those that are active
# OR enabled (try-restart alone skips a crashed/cleanly-exited unit, which is
# exactly the version-skew failure mode seen on the host).
for unit in wyrm-vpn-watch.service wyrm-vpn.service wyrm-honeypot.service; do
  if systemctl is-active "$unit" >/dev/null 2>&1 || systemctl is-enabled "$unit" >/dev/null 2>&1; then
    systemctl restart "$unit" || true
  fi
done
if [ "$WITH_VPN_SURICATA" = "1" ]; then
  if systemctl is-active suricata-wg0.service >/dev/null 2>&1 || systemctl is-enabled suricata-wg0.service >/dev/null 2>&1; then
    systemctl restart suricata-wg0.service || true
  fi
  # The netdev is created by the vpn apply above; starting earlier makes
  # systemd evaluate ConditionPathExists before the interface exists.
  if [ -d /sys/class/net/xfrmi42 ]; then
    systemctl enable --now suricata-xfrmi.service || \
      echo "  warning: suricata-xfrmi did not start; check rules and xfrmi42"
  else
    echo "  (xfrmi42 not present; suricata-xfrmi installed but not started)"
  fi
fi
sleep 5
echo "---- wyrmd ----"
systemctl is-active wyrmd.service
"$VENV/bin/wyrmd" --config "$CONFIG" status
echo "---- doctor ----"
"$VENV/bin/wyrm" doctor --config "$CONFIG" || true
echo "---- health ----"
"$VENV/bin/wyrm" --config "$CONFIG" health status | head -40 || true
echo "---- outbox ----"
"$VENV/bin/wyrm" outbox status --config "$CONFIG" || true
echo "---- honeypot listeners (expect 2222/2323 on 127.0.0.1) ----"
ss -ltn | grep -E ':(2222|2323)\b' || echo "no honeypot listeners; check wyrm-honeypot.service"
echo "---- Suricata (must be active/untouched) ----"
systemctl is-active suricata.service || true

cat <<EOF

Deploy complete (ref: $REF).
Rollback: restore the config backup from /etc/wyrm/ and reinstall the
previous wheel with:
    sudo bash scripts/deploy-host.sh <previous-commit>
EOF
