#!/usr/bin/env bash
# Wyrmwood host deployment — update-only.
#
# Reinstalls the code into /opt/wyrm/venv, refreshes systemd units, migrates
# the config schema, restarts wyrmd, and verifies. It does NOT:
#   - install apt packages (use packaging/install.sh for first-time installs)
#   - change the service model (wyrmd stays the supervisor; component units
#     remain installed but gated behind /etc/wyrm/component-mode)
#   - touch Suricata, Oculi, wlan0, NetworkManager, routes, NAT, firewall,
#     or the honeypot configuration values
#
# Usage (as root):
#   sudo bash packaging/deploy-host.sh [--with-vpn-suricata] [GIT-REF]
#   sudo bash packaging/deploy-host.sh --release dist/wyrm-X.tar.gz --verify-openssl <ed25519.pub> [--with-vpn-suricata]
#   legacy <= 0.2.x: add --verify <minisign.pub> when the tarball has a .minisig
#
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
# --verify-openssl is the primary release check for 0.3.0+: SHA256SUMS.sig
# (Ed25519) is verified against SHA256SUMS, then the tarball hash is checked
# against the signed manifest. The manifest is taken from next to the tarball
# (the dist/ layout). A mismatch aborts the deploy. --verify <minisign.pub> is
# retained only for legacy releases that carry a .minisig file; new releases
# do not produce one. The optional SHA256SUMS.mldsa.sig is verified manually.
set -euo pipefail

REF=""
RELEASE=""
RELEASE_DIR=""
VERIFY_KEY="${WYRM_DEPLOY_PUBKEY:-/etc/wyrm/deploy-minisign.pub}"
OPENSSL_VERIFY_KEY="${WYRM_DEPLOY_OPENSSL_PUBKEY:-}"
WITH_VPN_SURICATA=0
MINISIGN_EXPLICIT=0
REF_EXPLICIT=0
UNSIGNED_REF=0
# SHA-256 of packaging/wyrm-release-ed25519.pub. The no-arg bootstrap uses the
# repository key only if it matches this pinned fingerprint.
WYRM_RELEASE_ED25519_SHA256="668f67997cdeb23eaa2f81114120d12ad6222d1d8dc0688dad109bbe0848b033"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --with-vpn-suricata) WITH_VPN_SURICATA=1; shift ;;
    --unsigned-ref) UNSIGNED_REF=1; shift ;;
    --release) RELEASE="${2:?missing tarball}"; shift 2 ;;
    --verify) VERIFY_KEY="${2:?missing public key}"; MINISIGN_EXPLICIT=1; shift 2 ;;
    --verify-openssl) OPENSSL_VERIFY_KEY="${2:?missing public key PEM}"; shift 2 ;;
    -*) echo "unknown argument: $1" >&2; exit 2 ;;
    *) REF="$1"; REF_EXPLICIT=1; shift ;;
  esac
done
SRC_REPO="${WYRM_SRC_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
STAGE="$(mktemp -d /tmp/wyrm-deploy.XXXXXX)"
VENV="/opt/wyrm/venv"
CONFIG="/etc/wyrm/config.json"

# QOL default: no arguments means "install the newest signed release found in
# the standard update locations or a mounted offline USB". Only real product
# bundles are considered (never the PyPI sdist), and never a version at or
# below what is already installed.
_version_of() {
  basename "$1" | sed -nE 's/^(wyrm|wyrmwood)-([0-9]+\.[0-9]+\.[0-9]+)\.tar\.gz$/\2/p'
}
_is_product_bundle() {
  _listing="$(tar -tzf "$1" 2>/dev/null)" || return 1
  case "$_listing" in
    *packages/wyrm-common/*) return 0 ;;
  esac
  return 1
}
_installed_version() {
  # Compare product-bundle versions with the installed meta-package, never
  # the wyrm-common component version (components patch independently).
  if [ -x "$VENV/bin/python" ]; then
    "$VENV/bin/python" -c '
import importlib.metadata as m
try:
    print(m.version("wyrmwood"))
except Exception:
    try:
        from wyrm import PRODUCT_VERSION
        print(PRODUCT_VERSION)
    except Exception:
        print("0.0.0")
' 2>/dev/null || echo "0.0.0"
  else
    echo "0.0.0"
  fi
}
_is_not_older() {
  # Equal is allowed so a stale same-version install can be repaired;
  # a lower version is never selected.
  [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -1)" = "$1" ]
}

# --unsigned-ref means "install this tree", so never let release discovery
# silently replace it with a signed bundle.
if [ -z "$RELEASE" ] && [ "$REF_EXPLICIT" = 0 ] && [ "$UNSIGNED_REF" = 0 ]; then
  installed="$(_installed_version)"
  candidates=()
  for dir in /var/lib/wyrm/updates "$SRC_REPO/dist" "$PWD/dist" "$PWD"; do
    [ -d "$dir" ] || continue
    [ -f "$dir/SHA256SUMS" ] && [ -f "$dir/SHA256SUMS.sig" ] || continue
    for tarball in "$dir"/wyrm-*.tar.gz "$dir"/wyrmwood-*.tar.gz; do
      [ -f "$tarball" ] || continue
      version="$(_version_of "$tarball")"
      [ -n "$version" ] || continue
      _is_not_older "$version" "$installed" || continue
      _is_product_bundle "$tarball" || continue
      priority=0
      case "$(basename "$tarball")" in wyrmwood-*) priority=1 ;; esac
      candidates+=("$version $priority $tarball")
    done
  done
  for tarball in /media/*/*/wyrm-*.tar.gz /media/*/*/wyrmwood-*.tar.gz \
                 /run/media/*/*/wyrm-*.tar.gz /run/media/*/*/wyrmwood-*.tar.gz \
                 /mnt/*/wyrm-*.tar.gz /mnt/*/wyrmwood-*.tar.gz; do
    [ -f "$tarball" ] || continue
    dir="$(dirname "$tarball")"
    [ -f "$dir/SHA256SUMS" ] && [ -f "$dir/SHA256SUMS.sig" ] || continue
    version="$(_version_of "$tarball")"
    [ -n "$version" ] || continue
    _is_not_older "$version" "$installed" || continue
    _is_product_bundle "$tarball" || continue
    priority=0
    case "$(basename "$tarball")" in wyrmwood-*) priority=1 ;; esac
    candidates+=("$version $priority $tarball")
  done
  if [ "${#candidates[@]}" -gt 0 ]; then
    best="$(printf '%s\n' "${candidates[@]}" | sort -k1,1V -k2,2n | tail -1)"
    RELEASE="${best#* * }"
    RELEASE="$(cd "$(dirname "$RELEASE")" && pwd)/$(basename "$RELEASE")"
    echo "  discovered signed release: $RELEASE"
  else
    echo "  no signed release at or above $installed found"
  fi
fi
if [ -n "$RELEASE" ] && [ -z "$OPENSSL_VERIFY_KEY" ]; then
  if [ -f /etc/wyrm/wyrm-release-ed25519.pub ]; then
    OPENSSL_VERIFY_KEY="/etc/wyrm/wyrm-release-ed25519.pub"
  elif [ -f "$SRC_REPO/packaging/wyrm-release-ed25519.pub" ]; then
    OPENSSL_VERIFY_KEY="$SRC_REPO/packaging/wyrm-release-ed25519.pub"
  fi
fi
if [ -n "$OPENSSL_VERIFY_KEY" ] && [ "$OPENSSL_VERIFY_KEY" = "$SRC_REPO/packaging/wyrm-release-ed25519.pub" ]; then
  actual="$(sha256sum "$OPENSSL_VERIFY_KEY" | awk '{print $1}')"
  if [ "$actual" != "$WYRM_RELEASE_ED25519_SHA256" ]; then
    echo "wyrm: bootstrap key fingerprint mismatch; verify packaging/wyrm-release-ed25519.pub before deploying" >&2
    exit 2
  fi
fi
if [ -z "$RELEASE" ] && [ -z "$REF" ]; then
  if [ "$UNSIGNED_REF" = 1 ]; then
    REF="HEAD"
  else
    echo "wyrm: no signed release found; pass --release <tarball>, a ref, or --unsigned-ref" >&2
    exit 2
  fi
fi
if [ -n "$OPENSSL_VERIFY_KEY" ] && [ -z "$RELEASE" ]; then
  echo "wyrm: --verify-openssl requires --release <tarball>" >&2
  exit 2
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "wyrm: run as root: sudo bash $0" >&2
  exit 1
fi
if [ -n "$RELEASE" ]; then
  if [ ! -f "$RELEASE" ]; then
    echo "wyrm: release tarball not found: $RELEASE" >&2
    exit 2
  fi
  RELEASE_DIR="$(cd "$(dirname "$RELEASE")" && pwd)"
  # Verify and extract a root-only copy: a user-writable USB/dist path must not
  # be swapped between the checksum check and tar.
  SECURE="$STAGE/secure"
  mkdir -p "$SECURE"
  RELEASE_NAME="$(basename "$RELEASE")"
  cp -- "$RELEASE" "$SECURE/"
  for extra in SHA256SUMS SHA256SUMS.sig SHA256SUMS.mldsa.sig "${RELEASE_NAME}.minisig"; do
    [ -f "$RELEASE_DIR/$extra" ] && cp -- "$RELEASE_DIR/$extra" "$SECURE/"
  done
  RELEASE="$SECURE/$RELEASE_NAME"
  RELEASE_DIR="$SECURE"
  if [ "$MINISIGN_EXPLICIT" = "1" ] && [ ! -f "$VERIFY_KEY" ]; then
    echo "wyrm: --verify minisign public key not found: $VERIFY_KEY" >&2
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
  if [ -z "$OPENSSL_VERIFY_KEY" ] && [ ! -f "$VERIFY_KEY" ]; then
    echo "wyrm: --release requires --verify-openssl <ed25519.pub> (or legacy --verify <minisign.pub>)" >&2
    exit 2
  fi
  if [ -f "$RELEASE.minisig" ] && [ -f "$VERIFY_KEY" ] && ! command -v minisign >/dev/null 2>&1; then
    echo "wyrm: minisign is required to verify this legacy signature" >&2
    exit 2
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
  if [ -n "$OPENSSL_VERIFY_KEY" ]; then
    SUMS_DIR="$RELEASE_DIR"
    if [ ! -f "$SUMS_DIR/SHA256SUMS" ]; then
      echo "wyrm: SHA256SUMS not found next to $RELEASE" >&2
      exit 1
    fi
    if [ ! -f "$SUMS_DIR/SHA256SUMS.sig" ]; then
      echo "wyrm: SHA256SUMS.sig not found next to $RELEASE" >&2
      exit 1
    fi
    echo "  verifying SHA256SUMS.sig (Ed25519) with $OPENSSL_VERIFY_KEY"
    if ! openssl pkeyutl -verify -rawin -pubin -inkey "$OPENSSL_VERIFY_KEY" -in "$SUMS_DIR/SHA256SUMS" -sigfile "$SUMS_DIR/SHA256SUMS.sig"; then
      echo "wyrm: OpenSSL signature verification failed for $SUMS_DIR/SHA256SUMS" >&2
      exit 1
    fi
    TARBALL_LINE="$(awk -v f="$(basename "$RELEASE")" '$2 == f' "$SUMS_DIR/SHA256SUMS")"
    if [ -z "$TARBALL_LINE" ]; then
      echo "wyrm: $RELEASE is not covered by $SUMS_DIR/SHA256SUMS" >&2
      exit 1
    fi
    if ! printf '%s\n' "$TARBALL_LINE" | (cd "$SUMS_DIR" && sha256sum -c -); then
      echo "wyrm: tarball checksum does not match SHA256SUMS" >&2
      exit 1
    fi
  fi
  if [ -f "$RELEASE.minisig" ]; then
    if [ -f "$VERIFY_KEY" ]; then
      echo "  verifying legacy minisign signature with $VERIFY_KEY"
      minisign -V -x "$RELEASE.minisig" -m "$RELEASE" -p "$VERIFY_KEY"
    elif [ -n "$OPENSSL_VERIFY_KEY" ]; then
      echo "  legacy minisign signature present; skipping (Ed25519 manifest verified)"
    else
      echo "wyrm: legacy minisign signature present but --verify <minisign.pub> was not provided" >&2
      exit 2
    fi
  elif [ -z "$OPENSSL_VERIFY_KEY" ]; then
    echo "wyrm: no minisign signature and no --verify-openssl key" >&2
    exit 2
  fi
  mkdir -p "$STAGE"
  tar -xzf "$RELEASE" --strip-components=1 -C "$STAGE"
else
  echo "[1/6] exporting ref $REF (uncommitted work is excluded)"
  git -C "$SRC_REPO" archive --format=tar "$REF" | tar -x -C "$STAGE"
fi

if [ ! -d "$STAGE/packages/wyrm-common" ]; then
  echo "wyrm: extracted release has no packages/; use the Wyrmwood product bundle (wyrm-<version>.tar.gz), not the PyPI sdist" >&2
  exit 2
fi

echo "[2/6] recording current version for rollback"
"$VENV/bin/pip" show wyrmwood 2>/dev/null | sed -n 's/^Version: /previous-version: /p' \
  | tee /tmp/wyrm-previous-version.txt || true
"$VENV/bin/pip" freeze > /tmp/wyrm-previous-freeze.txt || true
"$VENV/bin/wyrm" config-migrate --check --config "$CONFIG" >/tmp/wyrm-upgrade-check.json || true

echo "[3/6] installing code into $VENV"
# A monolithic wyrm distribution from <=0.3.0 must be removed first: pip
# would leave its orphaned modules behind and a later uninstall could delete
# files owned by the split packages.
if "$VENV/bin/pip" show wyrm >/dev/null 2>&1; then
  echo "  removing the legacy monolithic wyrm distribution"
  "$VENV/bin/pip" uninstall -y wyrm >/dev/null
fi
PIP_INSTALL=(--no-cache-dir --upgrade --force-reinstall)
if [ -f "$STAGE/requirements.lock" ]; then
  PIP_INSTALL+=(--constraint "$STAGE/requirements.lock")
fi
OFFLINE=0
if [ -d "$STAGE/wheelhouse" ]; then
  # A deploy must work offline. The bundled wheelhouse supplies the build
  # backend (setuptools/wheel) as well as runtime wheels; never contact PyPI.
  PIP_INSTALL+=(--no-index --find-links "$STAGE/wheelhouse")
  OFFLINE=1
fi
# Keep a full copy of the venv: a failed pip transaction is not atomic, and
# an offline host may have no index to reinstall the previous versions from.
BACKUP="$VENV.rollback.$$"
cp -a "$VENV" "$BACKUP"
rollback() {
  echo "wyrm: install failed; restoring the previous environment" >&2
  rm -rf "$VENV"
  mv "$BACKUP" "$VENV"
  systemctl restart wyrmd.service >/dev/null 2>&1 || true
  exit 1
}
if [ "$OFFLINE" = 1 ]; then
  "$VENV/bin/pip" install "${PIP_INSTALL[@]}" \
    "$STAGE/packages/wyrm-common" \
    "$STAGE/packages/wyrm-ids" \
    "$STAGE/packages/wyrm-vpn" \
    "$STAGE/packages/wyrm-pot" \
    "$STAGE/packages/wyrm-canary" \
    "$STAGE" || rollback
else
  # Online: pin third-party dependencies by artifact hash before installing
  # the local packages with --no-deps (older releases without the hash lock
  # fall back to the version-only constraint already in PIP_INSTALL).
  if [ -f "$STAGE/requirements-hashes.txt" ]; then
    "$VENV/bin/pip" install --no-cache-dir --require-hashes \
      -r "$STAGE/requirements-hashes.txt" || rollback
  fi
  "$VENV/bin/pip" install "${PIP_INSTALL[@]}" --no-deps \
    "$STAGE/packages/wyrm-common" \
    "$STAGE/packages/wyrm-ids" \
    "$STAGE/packages/wyrm-vpn" \
    "$STAGE/packages/wyrm-pot" \
    "$STAGE/packages/wyrm-canary" \
    "$STAGE" || rollback
fi
rm -rf "$BACKUP"
for project in "" packages/wyrm-common packages/wyrm-ids \
               packages/wyrm-vpn packages/wyrm-pot packages/wyrm-canary; do
  expected="$(python3 -c 'import sys,tomllib; print(tomllib.load(open(sys.argv[1],"rb"))["project"]["version"])' "$STAGE/$project/pyproject.toml")"
  name="$(python3 -c 'import sys,tomllib; print(tomllib.load(open(sys.argv[1],"rb"))["project"]["name"])' "$STAGE/$project/pyproject.toml")"
  installed="$("$VENV/bin/pip" show "$name" 2>/dev/null | sed -n 's/^Version: //p')"
  if [ "$installed" != "$expected" ]; then
    echo "wyrm: $name is $installed, expected $expected" >&2
    exit 1
  fi
done
if ! "$VENV/bin/wyrm" config-migrate --help >/dev/null 2>&1; then
  echo "wyrm: installed CLI is missing config-migrate; refusing to continue" >&2
  exit 1
fi

echo "[4/6] installing systemd units and reloading"
# Migrate from the standalone wyrm-uplink units (<=0.7.x): stop/remove them
# and clean any leftover uplink state before installing the merged unit.
systemctl disable --now wyrm-uplink.service wyrm-uplink-watch.service wyrm-uplink-watch.timer 2>/dev/null || true
"$VENV/bin/wyrm" --config "$CONFIG" vpn uplink down >/dev/null 2>&1 || true
rm -f /etc/systemd/system/wyrm-uplink.service /etc/systemd/system/wyrm-uplink-watch.service /etc/systemd/system/wyrm-uplink-watch.timer
install -m 0644 "$STAGE"/packaging/*.service "$STAGE"/packaging/*.timer /etc/systemd/system/
# The enforcer socket gate and wyrm-control.service need this group.
getent group wyrm-control >/dev/null 2>&1 || groupadd -r wyrm-control || true
install -m 0644 "$STAGE"/packaging/99-wyrm-capture.conf /etc/sysctl.d/99-wyrm-capture.conf
sysctl -p /etc/sysctl.d/99-wyrm-capture.conf >/dev/null 2>&1 || true
# Pin public release keys for future `wyrm update`; never overwrite a
# different pinned key silently.
install -d -m 0750 -o root -g wyrm /etc/wyrm
for key in wyrm-release-ed25519.pub wyrm-release-mldsa.pub; do
  src="$STAGE/packaging/$key"
  dst="/etc/wyrm/$key"
  if [ -f "$src" ]; then
    if [ -f "$dst" ] && ! cmp -s "$src" "$dst"; then
      echo "  warning: $dst differs; keeping the existing pinned key" >&2
    else
      install -m 0644 "$src" "$dst"
    fi
  fi
done
# ReadWritePaths in the units must exist or systemd fails namespace setup
# (status=226). Also repair legacy ownership on upgrade: the parent must be
# root:wyrm (not service-owned wyrm:wyrm), or the uplink store rejects it as
# an unexpected owner.
install -d -m 0750 -o root -g wyrm /var/lib/wyrm
install -d -m 0750 -o wyrm -g wyrm /var/lib/wyrm/spool
install -d -m 0750 -o wyrm -g wyrm /var/lib/wyrm/alerts
install -d -m 0750 -o wyrm -g wyrm /var/lib/wyrm/mirror
install -d -m 2770 -o wyrm -g wyrm /var/lib/wyrm/state
install -d -m 0700 -o root -g root /etc/wireguard
install -d -m 0755 -o root -g root /etc/swanctl
install -d -m 0700 -o root -g root /var/lib/wyrm/wyrm-uplink
systemctl daemon-reload
systemctl enable --now wyrm-vpn-verify.timer >/dev/null 2>&1 || true
systemctl enable --now wyrm-vpn-secrets.timer >/dev/null 2>&1 || true

if [ "$WITH_VPN_SURICATA" = "1" ]; then
  if ! getent group suricata >/dev/null 2>&1; then
    groupadd --system suricata
  fi
  if ! id suricata >/dev/null 2>&1; then
    useradd --system --gid suricata --no-create-home \
      --shell /usr/sbin/nologin suricata
  fi
  install -d -m 0750 -o suricata -g suricata /var/log/suricata
  install -d -m 0750 -o suricata -g suricata /var/run/suricata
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
if ! "$VENV/bin/wyrm" config-migrate --config "$CONFIG"; then
  echo "wyrm: the existing config is incompatible with this version" >&2
  echo "      back up /etc/wyrm, then migrate it to schema 2 or run:" >&2
  echo "      sudo wyrm install --yes" >&2
  exit 2
fi

if [ "$WITH_VPN_SURICATA" = "1" ]; then
  # Wire Wyrmwood's NIDS producer to the VPN-concentrator Suricata EVE path
  # so flow/DNS/TLS/HTTP metadata reaches Oculi through the normal outbox.
  if "$VENV/bin/wyrm" --config "$CONFIG" nids enable --source vpn >/dev/null 2>&1; then
    echo "  nids: wired to the VPN-concentrator Suricata EVE path"
  else
    echo "  warning: nids producer not wired; run 'wyrm vpn enable-l7' then 'wyrm nids enable --source vpn'" >&2
  fi
  if [ ! -s /var/lib/suricata/rules/suricata.rules ]; then
    echo "  warning: no Suricata rules at /var/lib/suricata/rules/suricata.rules; run: sudo suricata-update" >&2
  fi
fi

echo "[6/6] restarting services and verifying"
if [ -f /etc/wyrm/component-mode ]; then
  echo "  component mode marker present; restarting separate capture/detector/outbox units"
  systemctl disable --now wyrmd.service >/dev/null 2>&1 || true
  for unit in wyrm-detector.service wyrm-outbox.service wyrm-capture.service; do
    systemctl enable "$unit" >/dev/null 2>&1 || true
    systemctl restart "$unit" || echo "  warning: $unit did not restart"
  done
  systemctl try-restart wyrm-health.timer >/dev/null 2>&1 || true
else
  # Supervisor mode: component units must stay inert even if a previous
  # debug session left them enabled.
  systemctl disable --now wyrm-capture.service wyrm-detector.service \
    wyrm-outbox.service wyrm-health.service wyrm-health.timer >/dev/null 2>&1 || true
  systemctl restart wyrmd.service
fi
# Restart the opt-in workers too — but only those that are active OR enabled
# (try-restart alone skips a crashed/cleanly-exited unit, which is exactly the
# version-skew failure mode seen on the host). The merged VPN apply/watch pair
# starts when either the downstream VPN or the outbound uplink is enabled.
if "$VENV/bin/python" -c 'import json,sys; cfg=json.load(open(sys.argv[1])); sys.exit(0 if (cfg.get("vpn", {}).get("enabled") or cfg.get("uplink", {}).get("enabled")) else 1)' "$CONFIG" 2>/dev/null; then
  systemctl enable --now wyrm-vpn.service || true
  systemctl enable --now wyrm-vpn-watch.service || true
fi
if "$VENV/bin/python" -c 'import json,sys; cfg=json.load(open(sys.argv[1])); sys.exit(0 if cfg.get("honeypot", {}).get("enabled") else 1)' "$CONFIG" 2>/dev/null; then
  systemctl enable --now wyrm-honeypot.service || true
fi
if "$VENV/bin/python" -c 'import json,sys; cfg=json.load(open(sys.argv[1])); sys.exit(0 if cfg.get("canary", {}).get("enabled") else 1)' "$CONFIG" 2>/dev/null; then
  systemctl enable --now wyrm-canary.service || true
fi
if "$VENV/bin/python" -c 'import json,sys; cfg=json.load(open(sys.argv[1])); sys.exit(0 if cfg.get("control", {}).get("enabled") else 1)' "$CONFIG" 2>/dev/null; then
  systemctl enable --now wyrm-enforcer.service || true
  systemctl enable --now wyrm-control.service || true
fi
for unit in wyrm-vpn-watch.service wyrm-vpn.service wyrm-honeypot.service wyrm-canary.service wyrm-enforcer.service wyrm-control.service; do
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
echo "---- sensor units ----"
if [ -f /etc/wyrm/component-mode ]; then
  for unit in wyrm-capture.service wyrm-detector.service wyrm-outbox.service; do
    printf '%s: ' "$unit"
    systemctl is-active "$unit" || true
  done
else
  systemctl is-active wyrmd.service
  "$VENV/bin/wyrmd" --config "$CONFIG" status
fi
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
    sudo bash packaging/deploy-host.sh <previous-commit>
EOF
