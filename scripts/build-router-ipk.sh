#!/usr/bin/env bash
# Build the wyrm-router OpenWrt package with the official SDK and, when a
# router is reachable over SSH, match the SDK to the router's own target and
# optionally install the result.
#
# usage:
#   build-router-ipk.sh --ssh root@ROUTER [--install] [--output-dir DIR]
#   build-router-ipk.sh --target ath79/generic [--output-dir DIR]
#   build-router-ipk.sh --sdk-url URL.tar.xz [--output-dir DIR]
#
# The SDK (~300 MB) is downloaded once into DIR/.sdk and cached.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
PKG_DIR="$ROOT/packaging/openwrt/wyrm-router"
OUT_DIR="$ROOT/dist"
SSH_TARGET=
TARGET=
SDK_URL=
INSTALL=0

while [ $# -gt 0 ]; do
	case "$1" in
		--ssh) SSH_TARGET=$2; shift 2 ;;
		--target) TARGET=$2; shift 2 ;;
		--sdk-url) SDK_URL=$2; shift 2 ;;
		--install) INSTALL=1; shift ;;
		--output-dir) OUT_DIR=$2; shift 2 ;;
		*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done

mkdir -p "$OUT_DIR"

if [ -n "$SSH_TARGET" ]; then
	echo "reading target from $SSH_TARGET"
	RELEASE=$(ssh "$SSH_TARGET" 'cat /etc/openwrt_release 2>/dev/null' || true)
	DISTRIB_TARGET=$(printf '%s\n' "$RELEASE" | sed -n 's/^DISTRIB_TARGET='\''\([^'\'']*\)'\''.*/\1/p')
	DISTRIB_RELEASE=$(printf '%s\n' "$RELEASE" | sed -n 's/^DISTRIB_RELEASE='\''\([^'\'']*\)'\''.*/\1/p')
	OPENWRT_VERSION=$(ssh "$SSH_TARGET" 'cat /etc/openwrt_version 2>/dev/null' || true)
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
		SDK_REV=$(printf '%s\n' "$INDEX" | grep -o 'r[0-9]\+-[a-f0-9]\+' | head -n 1)
		if [ -n "$SDK_REV" ] && [ "$SDK_REV" != "$OPENWRT_VERSION" ]; then
			echo "warning: SDK snapshot ($SDK_REV) differs from the router ($OPENWRT_VERSION); userspace ipk should still install"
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

echo "building (this can take a while on first run)"
make -C "$SDK_DIR" -j"$(nproc)" package/wyrm-router/compile V=sc

IPK=$(find "$SDK_DIR/bin" -name 'wyrm-router_*.ipk' | head -n 1)
[ -n "$IPK" ] || { echo "no ipk produced" >&2; exit 1; }

cp "$IPK" "$OUT_DIR/"
IPK_NAME=$(basename "$IPK")
echo "built: $OUT_DIR/$IPK_NAME"
(cd "$OUT_DIR" && sha256sum "$IPK_NAME")

echo "package contents:"
ar p "$IPK" data.tar.gz | tar -tzf - | grep -v '^\./$'

if [ -n "$SSH_TARGET" ] && [ "$INSTALL" = 1 ]; then
	echo "installing on $SSH_TARGET"
	scp "$OUT_DIR/$IPK_NAME" "$SSH_TARGET:/tmp/$IPK_NAME"
	ssh "$SSH_TARGET" "opkg install /tmp/$IPK_NAME && rm /tmp/$IPK_NAME"
	echo "token for Oculi:"
	ssh "$SSH_TARGET" 'cat /etc/wyrm-router/token'
fi

if [ -n "$SSH_TARGET" ] && [ "$INSTALL" != 1 ]; then
	echo "to install: $0 --ssh $SSH_TARGET --install"
fi
