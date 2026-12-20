#!/usr/bin/env bash
# Build the wyrm-router OpenWrt package with the official SDK and, when a
# router is reachable over SSH, match the SDK to the router's own target and
# optionally install the result.
#
# usage:
#   build-router-ipk.sh --ssh root@ROUTER [--install] [--output-dir DIR]
#   build-router-ipk.sh --target ath79/generic [--output-dir DIR]
#   build-router-ipk.sh --sdk-url URL.tar.xz|URL.tar.zst [--output-dir DIR]
#
# --export-ca (with --ssh) also fetches the router's uhttpd certificate to
# DIR/router-ca.pem so a console can pin it (wyrm.cafile) instead of using
# the system trust store.
#
# The snapshot SDK is downloaded once into DIR/.sdk and cached. The artifact
# is a .apk on apk-based snapshots, a .ipk otherwise; both are looked for.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
PKG_DIR="$ROOT/packaging/openwrt/wyrm-router"
OUT_DIR="$ROOT/dist"
SSH_TARGET=
TARGET=
SDK_URL=
INSTALL=0
EXPORT_CA=0
# Extra ssh/scp options, e.g. WYRM_ROUTER_SSH_OPTS="-i ~/.ssh/id_rsa_router".
SSH_OPTS=${WYRM_ROUTER_SSH_OPTS:-}

while [ $# -gt 0 ]; do
	case "$1" in
		--ssh) SSH_TARGET=$2; shift 2 ;;
		--target) TARGET=$2; shift 2 ;;
		--sdk-url) SDK_URL=$2; shift 2 ;;
		--install) INSTALL=1; shift ;;
		--export-ca) EXPORT_CA=1; shift ;;
		--output-dir) OUT_DIR=$2; shift 2 ;;
		*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done

mkdir -p "$OUT_DIR"

if [ -n "$SSH_TARGET" ]; then
	echo "reading target from $SSH_TARGET"
	RELEASE=$(ssh $SSH_OPTS "$SSH_TARGET" 'cat /etc/openwrt_release 2>/dev/null' || true)
	DISTRIB_TARGET=$(printf '%s\n' "$RELEASE" | sed -n 's/^DISTRIB_TARGET='\''\([^'\'']*\)'\''.*/\1/p')
	DISTRIB_RELEASE=$(printf '%s\n' "$RELEASE" | sed -n 's/^DISTRIB_RELEASE='\''\([^'\'']*\)'\''.*/\1/p')
	OPENWRT_VERSION=$(ssh $SSH_OPTS "$SSH_TARGET" 'cat /etc/openwrt_version 2>/dev/null' || true)
	[ -n "$DISTRIB_TARGET" ] || { echo "cannot read DISTRIB_TARGET from $SSH_TARGET" >&2; exit 1; }
	TARGET=$DISTRIB_TARGET
	echo "router target: $TARGET ($DISTRIB_RELEASE${OPENWRT_VERSION:+ $OPENWRT_VERSION})"
fi

if [ -z "$TARGET" ] && [ -z "$SDK_URL" ]; then
	echo "one of --ssh, --target or --sdk-url is required" >&2
	exit 2
fi

CACHE="$OUT_DIR/.sdk"
mkdir -p "$CACHE"

if [ -z "$SDK_URL" ]; then
	BASE="https://downloads.openwrt.org/snapshots/targets/$TARGET"
	case "$TARGET" in */*) ;; *) echo "target must be <target>/<subtarget>" >&2; exit 2 ;; esac
	echo "listing $BASE"
	INDEX=$(curl -fsSL "$BASE/" || true)
	SDK_NAME=$(printf '%s\n' "$INDEX" | grep -o 'openwrt-sdk-[^"]*Linux-x86_64\.tar\.\(xz\|zst\)' | head -n 1)
	[ -n "$SDK_NAME" ] || { echo "no snapshot SDK found for $TARGET" >&2; exit 1; }
	SDK_URL="$BASE/$SDK_NAME"
	if [ -n "${OPENWRT_VERSION:-}" ]; then
		SDK_REV=$(printf '%s\n' "$INDEX" | grep -o 'r[0-9]\+-[a-f0-9]\+' | head -n 1 || true)
		if [ -n "$SDK_REV" ] && [ "$SDK_REV" != "$OPENWRT_VERSION" ]; then
			echo "warning: SDK snapshot ($SDK_REV) differs from the router ($OPENWRT_VERSION); userspace packages should still install"
		fi
	fi
fi

SDK_TARBALL="$CACHE/$(basename "$SDK_URL")"
if [ ! -s "$SDK_TARBALL" ]; then
	echo "downloading $SDK_URL"
	curl -fL -o "$SDK_TARBALL.part" "$SDK_URL"
	mv "$SDK_TARBALL.part" "$SDK_TARBALL"
fi

SDK_DIR=${SDK_TARBALL%.tar.xz}
SDK_DIR=${SDK_DIR%.tar.zst}
if [ ! -d "$SDK_DIR" ]; then
	echo "extracting SDK"
	tar -xf "$SDK_TARBALL" -C "$CACHE" 2>/dev/null || {
		case "$SDK_TARBALL" in
			*.zst) tar --zstd -xf "$SDK_TARBALL" -C "$CACHE" ;;
			*) tar -xf "$SDK_TARBALL" -C "$CACHE" ;;
		esac
	}
	[ -d "$SDK_DIR" ] || { echo "SDK extraction failed" >&2; exit 1; }
fi

echo "staging the package"
rm -rf "$SDK_DIR/package/wyrm-router"
cp -r "$PKG_DIR" "$SDK_DIR/package/wyrm-router"

# Some snapshot SDKs ship without a .config; a bare make would then open the
# interactive menuconfig and hang. Generate the default config first, then
# enable the package so its ipk/apk target is built.
if [ ! -f "$SDK_DIR/.config" ]; then
	echo "generating the default SDK config"
	make -C "$SDK_DIR" defconfig </dev/null >/dev/null 2>&1
fi
if ! grep -q '^CONFIG_PACKAGE_wyrm-router=' "$SDK_DIR/.config"; then
	echo 'CONFIG_PACKAGE_wyrm-router=m' >> "$SDK_DIR/.config"
fi

echo "building (this can take a while on first run)"
make -C "$SDK_DIR" -j"$(nproc)" package/wyrm-router/compile V=sc </dev/null

ARTIFACT=$(find "$SDK_DIR/bin" \( -name 'wyrm-router_*.ipk' -o -name 'wyrm-router-*.apk' \) | head -n 1)
[ -n "$ARTIFACT" ] || { echo "no package produced" >&2; exit 1; }

cp "$ARTIFACT" "$OUT_DIR/"
ARTIFACT_NAME=$(basename "$ARTIFACT")
echo "built: $OUT_DIR/$ARTIFACT_NAME"
(cd "$OUT_DIR" && sha256sum "$ARTIFACT_NAME")

echo "package contents:"
case "$ARTIFACT_NAME" in
	*.ipk) ar p "$ARTIFACT" data.tar.gz | tar -tzf - | grep -v '^\./$' ;;
	*.apk) tar -tzf "$ARTIFACT" 2>/dev/null | grep -v '^\./$' || true ;;
esac

if [ -n "$SSH_TARGET" ] && [ "$INSTALL" = 1 ]; then
	echo "installing on $SSH_TARGET"
	scp -O $SSH_OPTS "$OUT_DIR/$ARTIFACT_NAME" "$SSH_TARGET:/tmp/$ARTIFACT_NAME"
	HAS_APK=$(ssh $SSH_OPTS "$SSH_TARGET" 'command -v apk || true')
	HAS_OPKG=$(ssh $SSH_OPTS "$SSH_TARGET" 'command -v opkg || true')
	if [ -n "$HAS_APK" ]; then
		ssh $SSH_OPTS "$SSH_TARGET" "apk add --allow-untrusted /tmp/$ARTIFACT_NAME && rm /tmp/$ARTIFACT_NAME"
	elif [ -n "$HAS_OPKG" ]; then
		ssh $SSH_OPTS "$SSH_TARGET" "opkg install /tmp/$ARTIFACT_NAME && rm /tmp/$ARTIFACT_NAME"
	else
		echo "no package manager on the router; use the manual install from the README" >&2
		exit 1
	fi
	echo "token for Oculi:"
	ssh $SSH_OPTS "$SSH_TARGET" 'cat /etc/wyrm-router/token'
fi

if [ -n "$SSH_TARGET" ] && [ "$INSTALL" != 1 ]; then
	echo "to install: $0 --ssh $SSH_TARGET --install"
fi

if [ -n "$SSH_TARGET" ] && [ "$EXPORT_CA" = 1 ]; then
	# Prefer the CA certificate installed beside uhttpd; fall back to the
	# configured leaf certificate for self-signed setups. Use ssh+cat
	# because stripped OpenWrt images may lack scp/sftp.
	ssh $SSH_OPTS "$SSH_TARGET" '
		if [ -r /etc/uhttpd-ca.crt ]; then
			cat /etc/uhttpd-ca.crt
		else
			cert=$(uci get uhttpd.main.cert 2>/dev/null || echo /etc/uhttpd.crt)
			cat "$cert"
		fi' > "$OUT_DIR/router-ca.pem"
	echo "router CA exported to $OUT_DIR/router-ca.pem (pin it as wyrm.cafile)"
fi
