#!/usr/bin/env bash
# Build every Wyrmwood distribution into one directory so release.sh can sign
# them all: the meta-package plus each component.
#
# Usage: scripts/build-packages.sh [OUTPUT_DIR]
set -euo pipefail
SRC_REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-$SRC_REPO/dist}"
mkdir -p "$OUT"
build_args=()
if [ -d "$SRC_REPO/dist/wheelhouse" ]; then
  # Offline-capable: the build backend comes from the bundled wheelhouse.
  build_args+=(--no-index --find-links "$SRC_REPO/dist/wheelhouse")
fi
for project in "$SRC_REPO" "$SRC_REPO"/packages/*; do
  [ -f "$project/pyproject.toml" ] || continue
  echo "building $(basename "$project")"
  uv build "${build_args[@]}" --out-dir "$OUT" "$project" >/dev/null
done
echo "packages: $(find "$OUT" -maxdepth 1 -name 'wyrm*' | wc -l) artifacts in $OUT"
