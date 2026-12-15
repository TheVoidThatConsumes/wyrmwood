#!/usr/bin/env bash
# Build every Wyrmwood distribution into one directory so release.sh can sign
# them all: the meta-package plus each component.
#
# Usage: scripts/build-packages.sh [OUTPUT_DIR]
set -euo pipefail
SRC_REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-$SRC_REPO/dist}"
mkdir -p "$OUT"
for project in "$SRC_REPO" "$SRC_REPO"/packages/*; do
  [ -f "$project/pyproject.toml" ] || continue
  echo "building $(basename "$project")"
  uv build --out-dir "$OUT" "$project" >/dev/null
done
echo "packages: $(find "$OUT" -maxdepth 1 -name 'wyrm*' | wc -l) artifacts in $OUT"
