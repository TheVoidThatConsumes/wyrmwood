#!/usr/bin/env bash
# Build a local wheelhouse for offline installs.
#
# Usage: scripts/build-wheelhouse.sh [OUTPUT_DIR]
#
# Host-only (default): builds for the interpreter running this script.
#
# Multi-Python matrix (all deps must have compatible wheels):
#   WHEELHOUSE_PYTHONS="3.10 3.11 3.12 3.13 3.14" \
#   WHEELHOUSE_PLATFORM="manylinux_2_34_x86_64 manylinux2014_x86_64" \
#   scripts/build-wheelhouse.sh
#
# The wheel set is Python- and architecture-specific; build it for the exact
# target(s) you will deploy to, or install online for other targets.
set -euo pipefail
SRC_REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="${PYTHON:-python3}"
OUT="${1:-$SRC_REPO/dist/wheelhouse}"
PYTHONS="${WHEELHOUSE_PYTHONS:-}"
PLATFORM="${WHEELHOUSE_PLATFORM:-}"
rm -rf "$OUT"
mkdir -p "$OUT"

if [ -n "$PYTHONS" ]; then
  if [ -z "$PLATFORM" ]; then
    echo "build-wheelhouse: WHEELHOUSE_PLATFORM is required with WHEELHOUSE_PYTHONS" >&2
    exit 2
  fi
  platform_args=()
  for tag in $PLATFORM; do
    platform_args+=(--platform "$tag")
  done
  for version in $PYTHONS; do
    abi="cp${version//./}"
    echo "  resolving for Python $version ($abi, $PLATFORM)"
    "$PYTHON" -m pip download --dest "$OUT" --only-binary=:all: \
      --python-version "$version" --implementation cp --abi "$abi" \
      "${platform_args[@]}" -r "$SRC_REPO/requirements.lock"
  done
else
  "$PYTHON" -m pip download --dest "$OUT" --only-binary=:all: \
    -r "$SRC_REPO/requirements.lock"
fi
"$PYTHON" -m pip download --dest "$OUT" --only-binary=:all: \
  "setuptools>=68" wheel

# Our own pure-Python wheels: the meta-package plus every component.
echo "  building wyrm wheels"
for project in \
  "$SRC_REPO/packages/wyrmtap" \
  "$SRC_REPO/packages/wyrm-common" \
  "$SRC_REPO/packages/wyrm-ids" \
  "$SRC_REPO/packages/wyrm-vpn" \
  "$SRC_REPO/packages/wyrm-pot" \
  "$SRC_REPO/packages/wyrm-canary" \
  "$SRC_REPO"; do
  "$PYTHON" -m pip wheel --no-deps --wheel-dir "$OUT" "$project" >/dev/null
done
cat <<EOF
wheelhouse: $OUT
python:     $("$PYTHON" -c 'import platform; print(platform.python_version())')
platform:   $("$PYTHON" -c 'import sysconfig; print(sysconfig.get_platform())')
targets:    ${PYTHONS:-host interpreter} ${PLATFORM:+($PLATFORM)}
files:      $(find "$OUT" -type f | wc -l)
EOF
