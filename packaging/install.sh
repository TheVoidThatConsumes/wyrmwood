#!/usr/bin/env bash
# Wyrm installer for Debian/Kali/Ubuntu, Fedora and Arch.
# Usage:
#   sudo ./packaging/install.sh --interface wlan1 --channel 6
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

IFACE="${WYRM_INTERFACE:-wlan1}"
# An apt upgrade reruns this installer with no flags; it must keep the
# interface the sensor is already configured for.
IFACE_EXPLICIT=0
[ -n "${WYRM_INTERFACE:-}" ] && IFACE_EXPLICIT=1
CHANNEL="${WYRM_CHANNEL:-6}"
ALLOW_DEFAULT=0
# Offensive tooling (aireplay-ng) is only installed when the operator asks
# for the live own-AP test: defensive defaults, audit W-9.
WITH_LIVE_TEST="${WYRM_LIVE_TEST:-0}"
# Built-in phone VPN (IKEv2/EAP): install strongSwan when asked.
WITH_IKEV2="${WYRM_IKEV2:-0}"
# The .deb postinst already holds the dpkg lock; never run apt/dnf/pacman from
# there. The deb's Depends field supplies the required system packages.
SKIP_PACKAGES="${WYRM_SKIP_PACKAGES:-0}"
# The supervisor (wyrmd) is the default service model; --component-units
# opts into the split capture/detector/outbox/health model for debugging.
# Component units refuse to start without /etc/wyrm/component-mode.
COMPONENT_UNITS=0
# Optional one-shot wiring: Oculi sink and sensor identity can be provided
# here so a fresh install needs no post-install config commands.
OCULI_URL="${WYRM_OCULI_URL:-}"
OCULI_TOKEN=""
OCULI_TOKEN_STDIN=0
OCULI_HOST="${WYRM_OCULI_HOST:-}"
OCULI_CA="${WYRM_OCULI_CA:-}"
SENSOR_ID="${WYRM_SENSOR_ID:-}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --interface) IFACE="${2:?missing value}"; IFACE_EXPLICIT=1; shift 2 ;;
    --channel)   CHANNEL="${2:?missing value}"; shift 2 ;;
    --allow-default-interface) ALLOW_DEFAULT=1; shift ;;
    --with-live-test) WITH_LIVE_TEST=1; shift ;;
    --with-ikev2) WITH_IKEV2=1; shift ;;
    --skip-packages) SKIP_PACKAGES=1; shift ;;
    --component-units) COMPONENT_UNITS=1; shift ;;
    --oculi-url) OCULI_URL="${2:?missing value}"; shift 2 ;;
    --oculi-token-stdin) OCULI_TOKEN_STDIN=1; shift ;;
    --oculi-host) OCULI_HOST="${2:?missing value}"; shift 2 ;;
    --oculi-ca) OCULI_CA="${2:?missing value}"; shift 2 ;;
    --sensor-id) SENSOR_ID="${2:?missing value}"; shift 2 ;;
    -h|--help)
      echo "usage: sudo $0 [--interface wlan1] [--channel 6] [--allow-default-interface] [--with-live-test] [--with-ikev2] [--skip-packages] [--component-units] [--oculi-url URL] [--oculi-token-stdin] [--oculi-host HOST] [--oculi-ca CA] [--sensor-id NAME]"
      exit 0
      ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [ "$OCULI_TOKEN_STDIN" = 1 ]; then
  if [ -t 0 ]; then
    printf "Oculi token: " >&2
    IFS= read -rs OCULI_TOKEN
    printf "\n" >&2
  else
    IFS= read -r OCULI_TOKEN
  fi
fi
if [ -n "$OCULI_URL" ] && [ -z "$OCULI_TOKEN" ]; then
  if [ -t 0 ]; then
    printf "Oculi token: " >&2
    IFS= read -rs OCULI_TOKEN
    printf "\n" >&2
  else
    echo "wyrm: --oculi-url requires --oculi-token-stdin in non-interactive installs" >&2
    exit 2
  fi
fi

CONFIG="/etc/wyrm/config.json"
# On an upgrade (the .deb postinst runs this with no flags) keep the
# configured monitor interface instead of falling back to wlan1. An explicit
# --interface or WYRM_INTERFACE always wins.
if [ "$IFACE_EXPLICIT" -eq 0 ] && [ -r "$CONFIG" ]; then
  CONFIGURED_IFACE="$(python3 - "$CONFIG" 2>/dev/null <<'PY' || true
import json, sys
data = json.load(open(sys.argv[1]))
value = data.get("interface") or ""
if not value:
    interfaces = (data.get("capture") or {}).get("interfaces") or []
    value = interfaces[0] if interfaces else ""
print(value)
PY
)"
  if [ -n "$CONFIGURED_IFACE" ]; then
    IFACE="$CONFIGURED_IFACE"
    echo "  keeping the configured interface: $IFACE"
  fi
fi

# One canonical rule for both languages: wyrm.iface enforces IFNAMSIZ (16
# bytes including the NUL). python3 may not exist yet on a fresh host (the
# package step below installs it), so fall back to the same regex in bash.
if command -v python3 >/dev/null 2>&1; then
  if ! PYTHONPATH="$SCRIPT_DIR/packages/wyrm-common/src${PYTHONPATH:+:$PYTHONPATH}" \
    python3 - "$IFACE" <<'PY'
import sys
from wyrm.iface import valid_interface_name
sys.exit(0 if valid_interface_name(sys.argv[1]) else 1)
PY
  then
    echo "wyrm: invalid interface name: $IFACE" >&2
    exit 2
  fi
elif ! [[ "$IFACE" =~ ^[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}$ ]]; then
  # Mirrors IFACE_PATTERN; tests/test_m8_packaging.py asserts they match.
  echo "wyrm: invalid interface name: $IFACE" >&2
  exit 2
fi
if ! [[ "$CHANNEL" =~ ^[0-9]+$ ]] || [ "$CHANNEL" -lt 1 ] || [ "$CHANNEL" -gt 233 ]; then
  echo "wyrm: channel must be 1..233" >&2
  exit 2
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "wyrm: run as root: sudo $0" >&2
  exit 1
fi

VENV="/opt/wyrm/venv"
TMP_TOKEN=""
TMP_UPGRADE=""
cleanup() {
  rm -f "${TMP_TOKEN:-}" "${TMP_UPGRADE:-}"
}
trap cleanup EXIT

echo "[1/7] installing system packages"
if [ "$SKIP_PACKAGES" -eq 1 ]; then
  echo "  skipped (deb dependencies already installed)"
  if [ "$WITH_IKEV2" = "1" ] && ! command -v swanctl >/dev/null 2>&1; then
    echo "wyrm: --with-ikev2 needs strongswan-swanctl; install it before using --skip-packages" >&2
    exit 2
  fi
else
  if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -y
  apt-get install -y python3 python3-venv python3-pip tcpdump iw wireless-regdb libpcap0.8 wireguard-tools
  apt-get install -y ieee-data || echo "  (ieee-data optional; vendor names fall back to the curated table)"
  if [ "$WITH_IKEV2" = "1" ]; then
    apt-get install -y strongswan-swanctl charon-systemd
  fi
  apt-get install -y tshark || echo "  (tshark optional; continuing)"
  if [ "$WITH_LIVE_TEST" = "1" ]; then
    apt-get install -y aircrack-ng || echo "  (aircrack-ng optional; live test needs it)"
  fi
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y python3 python3-pip tcpdump iw wireless-regdb libpcap wireguard-tools
  dnf install -y ieee-data || echo "  (ieee-data optional; vendor names fall back to the curated table)"
  if [ "$WITH_IKEV2" = "1" ]; then
    dnf install -y strongswan
  fi
  dnf install -y wireshark-cli || echo "  (tshark optional; continuing)"
  if [ "$WITH_LIVE_TEST" = "1" ]; then
    dnf install -y aircrack-ng || echo "  (aircrack-ng optional; live test needs it)"
  fi
elif command -v pacman >/dev/null 2>&1; then
  pacman -Sy --noconfirm python python-pip tcpdump iw wireless-regdb libpcap wireguard-tools
  pacman -S --noconfirm ieee-data || echo "  (ieee-data optional; vendor names fall back to the curated table)"
  if [ "$WITH_IKEV2" = "1" ]; then
    pacman -S --noconfirm strongswan
  fi
  pacman -S --noconfirm wireshark-cli || echo "  (tshark optional; continuing)"
  if [ "$WITH_LIVE_TEST" = "1" ]; then
    pacman -S --noconfirm aircrack-ng || echo "  (aircrack-ng optional; live test needs it)"
  fi
else
  echo "wyrm: unsupported distro; install python3, tcpdump, iw and scapy manually" >&2
  exit 1
  fi
fi

if ! command -v systemctl >/dev/null 2>&1; then
  echo "wyrm: systemd is required by this installer" >&2
  exit 1
fi

echo "[2/7] creating service user and directories"
if ! getent group wyrm >/dev/null 2>&1; then
  groupadd --system wyrm
fi
if ! id wyrm >/dev/null 2>&1; then
  useradd --system --gid wyrm --home-dir /var/lib/wyrm \
    --shell /usr/sbin/nologin --no-create-home wyrm
fi
# Dedicated unprivileged account for imported OpenVPN uplinks. Keeping it
# separate from the shared `nobody` account avoids collateral privilege-drop
# exposure across unrelated daemons.
if ! getent group wyrm-openvpn >/dev/null 2>&1; then
  groupadd --system wyrm-openvpn
fi
if ! id wyrm-openvpn >/dev/null 2>&1; then
  useradd --system --gid wyrm-openvpn --no-create-home \
    --shell /usr/sbin/nologin wyrm-openvpn
fi

install -d -m 0755 /opt/wyrm
# Parent directory is root-owned so service users cannot rename top-level
# entries such as the private uplink store. Service-owned subdirs still write.
install -d -m 0750 -o root -g wyrm /var/lib/wyrm
# Root-only uplink state (keys, WARP account, rendered OpenVPN configs, live state).
install -d -m 0700 -o root -g root /var/lib/wyrm/wyrm-uplink
install -d -m 0750 -o wyrm -g wyrm /var/lib/wyrm/spool
install -d -m 0750 -o wyrm -g wyrm /var/lib/wyrm/alerts
install -d -m 0750 -o wyrm -g wyrm /var/lib/wyrm/mirror
# setgid so root-run CLI replays create outbox/WAL files group-writable by wyrm
install -d -m 2770 -o wyrm -g wyrm /var/lib/wyrm/state
if [ -f /var/lib/wyrm/state/outbox.db ]; then
  chown wyrm:wyrm /var/lib/wyrm/state/outbox.db* 2>/dev/null || true
  chmod 0660 /var/lib/wyrm/state/outbox.db* 2>/dev/null || true
fi
install -d -m 0750 -o wyrm -g wyrm /var/log/wyrm
install -d -m 0750 -o root -g wyrm /etc/wyrm
# Pin public release keys for `wyrm update`. Public material only; a
# pre-existing key is never overwritten silently. The Ed25519 key is checked
# against the fingerprint pinned in the source tree.
WYRM_RELEASE_ED25519_SHA256="668f67997cdeb23eaa2f81114120d12ad6222d1d8dc0688dad109bbe0848b033"
for key in wyrm-release-ed25519.pub wyrm-release-mldsa.pub; do
  src="$SCRIPT_DIR/packaging/$key"
  dst="/etc/wyrm/$key"
  if [ -f "$src" ]; then
    if [ "$key" = "wyrm-release-ed25519.pub" ]; then
      actual="$(sha256sum "$src" | awk '{print $1}')"
      if [ "$actual" != "$WYRM_RELEASE_ED25519_SHA256" ]; then
        echo "wyrm: release key fingerprint mismatch: $src" >&2
        exit 1
      fi
    fi
    if [ -f "$dst" ] && ! cmp -s "$src" "$dst"; then
      echo "  warning: $dst differs; keeping the existing pinned key" >&2
    else
      install -m 0644 "$src" "$dst"
    fi
  fi
done
# WireGuard keys/config live here when the opt-in VPN is enabled.
install -d -m 0700 -o root -g root /etc/wireguard
# strongSwan's default config root. The merged wyrm-vpn unit lists it in
# ReadWritePaths, and systemd fails namespace setup (226/NAMESPACE) if a
# listed path is absent, even on WireGuard-only hosts.
install -d -m 0755 -o root -g root /etc/swanctl

# Keep NetworkManager away from the monitor interface. If this is your only
# Wi-Fi card, monitor mode will disconnect it; use a second adapter.
DEFAULT_IFACE="$(ip route 2>/dev/null | awk '/default/ {print $5; exit}' || true)"
# This guard must not depend on NetworkManager; minimal images and iwd servers
# do not have nmcli but still disconnect if the uplink is put in monitor mode.
if [ -n "$DEFAULT_IFACE" ] && [ "$IFACE" = "$DEFAULT_IFACE" ]; then
  if [ "$ALLOW_DEFAULT" -ne 1 ]; then
    echo "wyrm: $IFACE carries the default route; monitor mode will disconnect you." >&2
    echo "      Use a second adapter, or re-run with --allow-default-interface." >&2
    exit 1
  fi
  echo "  warning: $IFACE carries the default route; monitor mode will disconnect it"
fi
if command -v nmcli >/dev/null 2>&1; then
  install -d -m 0755 /etc/NetworkManager/conf.d
  cat > /etc/NetworkManager/conf.d/99-wyrm.conf <<EOF
[keyfile]
unmanaged-devices=interface-name:$IFACE
EOF
  systemctl reload NetworkManager 2>/dev/null || true
  echo "  marked $IFACE unmanaged in NetworkManager"
fi

echo "[3/7] creating Python virtualenv"
python3 -m venv "$VENV"
WHEELHOUSE="${WYRM_WHEELHOUSE:-}"
if [ -z "$WHEELHOUSE" ]; then
  if [ -d "$SCRIPT_DIR/wheelhouse" ]; then
    WHEELHOUSE="$SCRIPT_DIR/wheelhouse"
  elif [ -d "$SCRIPT_DIR/dist/wheelhouse" ]; then
    WHEELHOUSE="$SCRIPT_DIR/dist/wheelhouse"
  fi
fi
# A bundled wheelhouse means an offline install; do not try to upgrade pip
# from PyPI (the venv already has a working pip from ensurepip).
if [ -z "$WHEELHOUSE" ]; then
  "$VENV/bin/pip" install --upgrade pip
fi
# requirements.lock is a version lock; requirements-hashes.txt is the hash
# lock (generated from uv.lock) used to pin third-party dependencies by
# artifact hash on the online path. A bundled wheelhouse is offline and
# already covered by the signed release SHA256SUMS.
PIP_INSTALL=(--no-cache-dir --force-reinstall)
if [ -n "$WHEELHOUSE" ]; then
  PIP_INSTALL+=(--no-index --find-links "$WHEELHOUSE")
  "$VENV/bin/pip" install "${PIP_INSTALL[@]}" \
    "$SCRIPT_DIR/packages/wyrm-common" \
    "$SCRIPT_DIR/packages/wyrm-ids" \
    "$SCRIPT_DIR/packages/wyrm-vpn" \
    "$SCRIPT_DIR/packages/wyrm-pot" \
    "$SCRIPT_DIR/packages/wyrm-canary" \
    "$SCRIPT_DIR"
else
  # Online: install third-party dependencies from the hash-pinned lock first,
  # then the local packages with --no-deps (their declared ranges resolve to
  # the already-installed pinned versions).
  "$VENV/bin/pip" install --no-cache-dir --require-hashes \
    -r "$SCRIPT_DIR/requirements-hashes.txt"
  "$VENV/bin/pip" install "${PIP_INSTALL[@]}" --no-deps \
    "$SCRIPT_DIR/packages/wyrm-common" \
    "$SCRIPT_DIR/packages/wyrm-ids" \
    "$SCRIPT_DIR/packages/wyrm-vpn" \
    "$SCRIPT_DIR/packages/wyrm-pot" \
    "$SCRIPT_DIR/packages/wyrm-canary" \
    "$SCRIPT_DIR"
fi

echo "[4/7] writing config"
if [ ! -f "$CONFIG" ]; then
  "$VENV/bin/wyrm" init --interface "$IFACE" --channel "$CHANNEL" --output "$CONFIG"
  # A fresh sensor should follow the active uplink rather than sit on the
  # installer's placeholder channel.
  "$VENV/bin/wyrm" --config "$CONFIG" config set capture.follow_uplink true >/dev/null
else
  echo "  keeping existing $CONFIG"
fi
chown root:wyrm "$CONFIG"
chmod 0640 "$CONFIG"
# Normalize old configs in place; upgrade keeps a timestamped backup and
# preserves the existing mode/owner.
TMP_UPGRADE="$(mktemp /tmp/wyrm-upgrade.XXXXXX.json)"
if ! "$VENV/bin/wyrm" config-migrate --config "$CONFIG" >"$TMP_UPGRADE" 2>&1; then
  echo "wyrm: the existing config is incompatible with this version" >&2
  echo "      back it up, then either migrate it to schema 2 or run:" >&2
  echo "      sudo wyrm install --yes" >&2
  exit 2
fi
# Optional one-shot wiring: Oculi sink + stable sensor identity.
if [ -n "$OCULI_URL" ] && [ -n "$OCULI_TOKEN" ]; then
  # The bearer token never goes through argv: write it to a 0600 temp file
  # and hand the path to `config oculi` (process listings/history safe).
  TMP_TOKEN="$(mktemp /tmp/wyrm-oculi-token.XXXXXX)"
  printf '%s\n' "$OCULI_TOKEN" > "$TMP_TOKEN"
  chmod 0600 "$TMP_TOKEN"
  OCULI_ARGS=(--url "$OCULI_URL" --token-file "$TMP_TOKEN")
  if [ -n "$OCULI_HOST" ]; then
    OCULI_ARGS+=(--host "$OCULI_HOST")
  fi
  if [ -n "$OCULI_CA" ]; then
    if [ ! -r "$OCULI_CA" ]; then
      echo "wyrm: Oculi CA is not readable: $OCULI_CA" >&2
      exit 1
    fi
    install -m 0640 -o root -g wyrm "$OCULI_CA" /etc/wyrm/oculi-ca.crt
    OCULI_ARGS+=(--ca /etc/wyrm/oculi-ca.crt)
  fi
  "$VENV/bin/wyrm" --config "$CONFIG" config oculi "${OCULI_ARGS[@]}" >/dev/null
  echo "  wired Oculi sink: $OCULI_URL"
fi
if [ -n "$SENSOR_ID" ]; then
  "$VENV/bin/wyrm" --config "$CONFIG" config set outputs.sensor_id "$SENSOR_ID" >/dev/null
  echo "  sensor identity: $SENSOR_ID"
fi

echo "[5/7] installing systemd units"
# Migrate from the standalone wyrm-uplink units (<=0.7.x): stop/remove them
# and clean any leftover up-link state before installing the merged unit.
systemctl disable --now wyrm-uplink.service wyrm-uplink-watch.service wyrm-uplink-watch.timer 2>/dev/null || true
"$VENV/bin/wyrm" --config "$CONFIG" vpn uplink down >/dev/null 2>&1 || true
rm -f /etc/systemd/system/wyrm-uplink.service /etc/systemd/system/wyrm-uplink-watch.service /etc/systemd/system/wyrm-uplink-watch.timer
# The supervisor (wyrmd) is the default service model; the component
# capture/detector/outbox/health units are installed but only enabled
# with --component-units (and they stay inert without the marker).
install -m 0644 "$SCRIPT_DIR"/packaging/wyrmd.service /etc/systemd/system/
install -m 0644 "$SCRIPT_DIR"/packaging/wyrm-control.service /etc/systemd/system/
install -m 0644 "$SCRIPT_DIR"/packaging/wyrm-capture.service /etc/systemd/system/
install -m 0644 "$SCRIPT_DIR"/packaging/wyrm-detector.service /etc/systemd/system/
install -m 0644 "$SCRIPT_DIR"/packaging/wyrm-outbox.service /etc/systemd/system/
install -m 0644 "$SCRIPT_DIR"/packaging/wyrm-health.service /etc/systemd/system/
install -m 0644 "$SCRIPT_DIR"/packaging/wyrm-health.timer /etc/systemd/system/
# Installed but deliberately not enabled. WireGuard is opt-in via vpn.enabled.
install -m 0644 "$SCRIPT_DIR"/packaging/wyrm-vpn.service /etc/systemd/system/
install -m 0644 "$SCRIPT_DIR"/packaging/wyrm-vpn-watch.service /etc/systemd/system/
# Installed but deliberately not enabled. Honeypot is opt-in via honeypot.enabled.
install -m 0644 "$SCRIPT_DIR"/packaging/wyrm-honeypot.service /etc/systemd/system/
install -m 0644 "$SCRIPT_DIR"/packaging/wyrm-canary.service /etc/systemd/system/
install -m 0644 "$SCRIPT_DIR"/packaging/wyrm-enforcer.service /etc/systemd/system/
install -m 0644 "$SCRIPT_DIR"/packaging/wyrm-monitor.service /etc/systemd/system/
install -m 0644 "$SCRIPT_DIR"/packaging/wyrm-monitor.timer /etc/systemd/system/
install -m 0644 "$SCRIPT_DIR"/packaging/wyrm-retention.service /etc/systemd/system/
install -m 0644 "$SCRIPT_DIR"/packaging/wyrm-retention.timer /etc/systemd/system/
install -m 0644 "$SCRIPT_DIR"/packaging/wyrm-vpn-verify.service /etc/systemd/system/
install -m 0644 "$SCRIPT_DIR"/packaging/wyrm-vpn-verify.timer /etc/systemd/system/
install -m 0644 "$SCRIPT_DIR"/packaging/wyrm-vpn-secrets.service /etc/systemd/system/
install -m 0644 "$SCRIPT_DIR"/packaging/wyrm-vpn-secrets.timer /etc/systemd/system/
ln -sf "$VENV/bin/wyrm" /usr/local/bin/wyrm
install -d -m 0755 /etc/logrotate.d
install -m 0644 "$SCRIPT_DIR"/packaging/wyrm.logrotate /etc/logrotate.d/wyrm
install -m 0644 "$SCRIPT_DIR"/packaging/99-wyrm-capture.conf /etc/sysctl.d/99-wyrm-capture.conf
sysctl -p /etc/sysctl.d/99-wyrm-capture.conf >/dev/null 2>&1 || true
systemctl daemon-reload

echo "[6/7] starting services"
# The enforcer socket gate and wyrm-control.service need this group.
getent group wyrm-control >/dev/null 2>&1 || groupadd -r wyrm-control || true
systemctl enable --now wyrm-monitor.timer
systemctl start wyrm-monitor.service || true
systemctl enable --now wyrm-retention.timer
systemctl enable --now wyrm-vpn-verify.timer
systemctl enable --now wyrm-vpn-secrets.timer
if [ "$COMPONENT_UNITS" = "1" ]; then
  echo "  starting component mode (capture/detector/outbox/health run separately)"
  touch /etc/wyrm/component-mode
  systemctl disable --now wyrmd.service 2>/dev/null || true
  systemctl enable wyrm-detector.service
  systemctl start wyrm-detector.service || true
  systemctl enable wyrm-outbox.service
  systemctl start wyrm-outbox.service || true
  # Enable the heartbeat timer but do not start it until Oculi accepts health.
  systemctl enable wyrm-health.timer
  systemctl enable wyrm-capture.service
  systemctl start wyrm-capture.service || \
    echo "  warning: capture did not start; check: sudo wyrm doctor"
else
  echo "  starting supervisor model (wyrmd supervises capture/detector/outbox/health)"
  rm -f /etc/wyrm/component-mode
  systemctl disable --now wyrm-capture.service wyrm-detector.service \
    wyrm-outbox.service wyrm-health.service wyrm-health.timer 2>/dev/null || true
  systemctl enable --now wyrmd.service || \
    echo "  warning: wyrmd did not start; check: sudo wyrm doctor"
fi
# The control plane is independent of the capture split: Oculi keeps working
# in component/debug mode too. The enforcer is root and gates its socket on
# the wyrm-control group, so enable both together.
if "$VENV/bin/python" -c 'import json,sys; cfg=json.load(open(sys.argv[1])); sys.exit(0 if cfg.get("control", {}).get("enabled") else 1)' "$CONFIG" 2>/dev/null; then
  systemctl enable --now wyrm-enforcer.service || true
  systemctl enable --now wyrm-control.service || true
fi

echo "[7/7] checking the sensor"
/usr/local/bin/wyrm doctor --config "$CONFIG" || true

cat <<EOF

Wyrm installed.

Next:
  1. sudo wyrm doctor
  2. sudo wyrm status
  3. sudo wyrm report --since 24h --format markdown

Config:   $CONFIG
Spool:    /var/lib/wyrm/spool
Alerts:   /var/lib/wyrm/alerts/alerts.jsonl
Report:   wyrm report --since 24h --format markdown
EOF
