#!/usr/bin/env bash
# Build a local wheelhouse for offline installs.
#
# Usage: scripts/build-wheelhouse.sh [OUTPUT_DIR]
# The wheel set is Python- and architecture-specific; build it on the target
# interpreter/arch (or with pip's --platform/--python-version for a matrix).
set -euo pipefail
SRC_REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="${PYTHON:-python3}"
OUT="${1:-$SRC_REPO/dist/wheelhouse}"
rm -rf "$OUT"
mkdir -p "$OUT"
"$PYTHON" -m pip download --dest "$OUT" --only-binary=:all: \
  -r "$SRC_REPO/requirements.lock"
"$PYTHON" -m pip download --dest "$OUT" --only-binary=:all: \
  "setuptools>=68" wheel
cat <<EOF
wheelhouse: $OUT
python:     $("$PYTHON" -c 'import platform; print(platform.python_version())')
platform:   $("$PYTHON" -c 'import sysconfig; print(sysconfig.get_platform())')
files:      $(find "$OUT" -type f | wc -l)
EOF
